//! Values a program hands back to 1Password (`codemode-mcp op write`),
//! approved and written on a Mac: this one while the owner is at it, or a
//! companion Mac
//!
//! The race is a program read's: this Mac's own Touch ID prompt first, the
//! companion Macs [`PHONE_GRACE`] later (at once while the owner is away),
//! and the first Mac that writes everything wins. Phones are never asked,
//! since 1Password on iOS has no way to write. Each Mac refuses vaults it
//! does not list under `write_vaults` before asking anyone. Once a Mac's
//! owner approves, its write runs to the end even when another Mac won, so
//! two Macs may both write; setting the same values twice only adds an item
//! history entry. A write whose answer is lost is reported as unconfirmed,
//! never as refused

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use tokio::{sync::watch, task::JoinSet, time::Instant};

use super::{
    ASK_TIMEOUT, CompanionErrorCode, CompanionFailure, Companions, MALFORMED_REQUEST,
    program::clean_reason,
    wire::{CompanionWriteRequest, CompanionWriteResponse, WriteBatch, WrittenReference},
};
use crate::{
    config::CompanionPeer,
    mac::TouchId,
    prompt,
    secrets::{
        OnePassword, PHONE_GRACE,
        write::{Append, WriteError, Writes},
    },
};

/// Cancel button of this Mac's prompt
const CANCEL_TITLE: &str = "Deny";

/// Longest a write runs once its Mac's owner approved it; the caller, whose
/// wait began before the prompt, has stopped waiting by then
pub const WRITE_DEADLINE: Duration = Duration::from_secs(300);

/// How much longer than its sources the race waits, so a companion that
/// gives up reports why before the race does
const RACE_SLACK: Duration = Duration::from_secs(5);

/// What a program writes, as the admin route and the hub pass it on
#[derive(Debug, Clone)]
pub struct WriteAsk {
    /// The values, checked
    pub writes: Writes,
    /// Why, shown quoted as the program's claim
    pub reason: Option<String>,
    /// Ask only this companion Mac, and not this Mac
    pub companion: Option<String>,
}

/// The references a program wrote and the Mac that wrote them; never the
/// values
#[derive(Debug, Clone)]
pub struct ProgramWritten {
    /// `this Mac`, or the companion that wrote them
    pub source: String,
    /// One entry per reference, in the order given
    pub written: Vec<WrittenReference>,
}

/// Why a program's write did not finish; none of the text holds a value
#[derive(Debug, Clone, thiserror::Error)]
pub enum ProgramWriteError {
    /// The request was refused before anyone was asked
    #[error("{0}")]
    Invalid(String),
    /// The owner said no, and nothing was written
    #[error("{0}")]
    Denied(String),
    /// Nothing was written, or, as the message says, only part of it
    #[error("{0}")]
    Failed(String),
    /// The values may have been written; the items need checking
    #[error("{0}")]
    Unconfirmed(String),
}

/// Why one Mac did not write
enum Miss {
    Denied(String),
    Failed(String),
    Unconfirmed(String),
}

impl Miss {
    /// Why this Mac's own `op` did not write
    fn here(error: WriteError) -> Self {
        match error {
            WriteError::Failed(message) => Self::Failed(format!("this Mac: {message}")),
            WriteError::Unconfirmed(message) => Self::Unconfirmed(format!("this Mac: {message}")),
        }
    }

    fn from_failure(source: &str, failure: CompanionFailure) -> Self {
        match failure {
            CompanionFailure::Refused {
                code: CompanionErrorCode::Denied,
                message,
            } => Self::Denied(format!("{source}: {message}")),
            failure @ CompanionFailure::WriteUnconfirmed { .. } => {
                Self::Unconfirmed(format!("{source}: {failure}"))
            }
            other => Self::Failed(format!("{source}: {other}")),
        }
    }
}

impl OnePassword {
    /// Writes `ask.writes` on behalf of a program, approved on this Mac or
    /// a companion Mac (see the module docs), or, on a spoke, on the hub
    ///
    /// Whatever happens past the checks, every value this process holds for
    /// the references is forgotten afterwards, so the next read asks
    /// 1Password again rather than handing out what was there before
    ///
    /// The write and the forget run in a task of their own, so a caller that
    /// hangs up once the owner approved does not skip the forget
    pub async fn write_for_program(
        &self,
        ask: &WriteAsk,
    ) -> Result<ProgramWritten, ProgramWriteError> {
        let onepassword = self.clone();
        let ask = ask.clone();
        let task = tokio::spawn(async move {
            let answer = match onepassword.hub() {
                Some(hub) => hub.write_for_program(&ask).await,
                None => onepassword.write_on_a_mac(&ask).await,
            };
            if !matches!(answer, Err(ProgramWriteError::Invalid(_))) {
                onepassword.forget_written(&ask.writes.references()).await;
            }

            answer
        });

        task.await.unwrap_or_else(|_| {
            Err(ProgramWriteError::Unconfirmed(
                "the write stopped unexpectedly; check the items in 1Password".to_owned(),
            ))
        })
    }

    async fn write_on_a_mac(&self, ask: &WriteAsk) -> Result<ProgramWritten, ProgramWriteError> {
        let reason = clean_reason(ask.reason.as_deref());
        let companions = self.companions().cloned();
        let mut peers = companions
            .as_ref()
            .map(|companions| companions.peers())
            .unwrap_or_default();

        // why this Mac does not write, when it does not
        let skipped = match &ask.companion {
            Some(name) => {
                peers.retain(|peer| peer.name == *name);
                if peers.is_empty() {
                    let phone = companions.as_ref().is_some_and(|companions| {
                        companions.phones().iter().any(|phone| phone.name == *name)
                    });
                    let message = if phone {
                        format!("{name} is a phone, and a phone cannot write to 1Password")
                    } else {
                        format!("no companion Mac is named {name}")
                    };

                    return Err(ProgramWriteError::Invalid(message));
                }

                Some(format!("this Mac: skipped, {name} was asked for"))
            }
            None => self.why_not_here(&ask.writes.vaults()).await,
        };
        let local = skipped.is_none();
        if !local && peers.is_empty() {
            return Err(ProgramWriteError::Failed(format!(
                "nobody can write this: {}, and no companion Mac is paired \
                 (`codemode-mcp companion invite`); phones cannot write to 1Password",
                skipped.unwrap_or_default()
            )));
        }

        let batch = WriteBatch {
            values: ask.writes.to_wire(),
            reason: reason.clone(),
        };
        let mut sources: JoinSet<(String, Result<Vec<WrittenReference>, Miss>)> = JoinSet::new();
        // set once this Mac has failed, so the others need not sit out the
        // rest of the grace
        let (local_failed, grace_over) = watch::channel(!local);
        let local_failed = Arc::new(local_failed);
        if local {
            let local_failed = Arc::clone(&local_failed);
            let onepassword = self.clone();
            let writes = ask.writes.clone();
            let reason = reason.clone();
            sources.spawn(async move {
                let written = onepassword.write_here(&writes, reason.as_deref()).await;
                if written.is_err() {
                    local_failed.send_replace(true);
                }

                ("this Mac".to_owned(), written)
            });
        }
        let grace = if local { PHONE_GRACE } else { Duration::ZERO };
        if let Some(companions) = &companions {
            for peer in peers {
                let companions = Arc::clone(companions);
                let batch = batch.clone();
                let mut grace_over = grace_over.clone();
                sources.spawn(async move {
                    let _ =
                        tokio::time::timeout(grace, grace_over.wait_for(|failed| *failed)).await;
                    let written = companions
                        .write_mac(&peer, batch)
                        .await
                        .map_err(|failure| Miss::from_failure(&peer.name, failure));

                    (peer.name, written)
                });
            }
        }

        // dropping the set on any exit takes the other prompts down; a Mac
        // already writing finishes in its own task
        let won = first_written(&mut sources, ASK_TIMEOUT + grace + RACE_SLACK, skipped).await;
        drop(sources);
        drop(local_failed);
        let (source, written) = won?;
        tracing::info!(
            source = %source,
            references = ?ask.writes.references(),
            "program write approved and done"
        );

        Ok(ProgramWritten { source, written })
    }

    /// Why this Mac cannot write to `vaults` without asking anyone, if it
    /// cannot: no Touch ID, a vault not in `[secrets] write_vaults`, or the
    /// owner away
    async fn why_not_here(&self, vaults: &BTreeSet<&str>) -> Option<String> {
        let Some(on_mac) = self.on_mac() else {
            return Some("this Mac: no Touch ID".to_owned());
        };
        if !on_mac.config.touch_id {
            return Some("this Mac: Touch ID is off".to_owned());
        }
        let refused: Vec<&str> = vaults
            .iter()
            .copied()
            .filter(|vault| !self.allows_write(vault))
            .collect();
        if !refused.is_empty() {
            return Some(format!(
                "this Mac: {} not in [secrets] write_vaults",
                listed_vaults(&refused)
            ));
        }
        if !on_mac.mac.present(on_mac.config.idle()).await {
            return Some("this Mac: the owner is away".to_owned());
        }

        None
    }

    /// Asks on this Mac: its own Touch ID prompt naming every reference,
    /// then the local `op`, which finishes even if another Mac wins
    async fn write_here(
        &self,
        writes: &Writes,
        reason: Option<&str>,
    ) -> Result<Vec<WrittenReference>, Miss> {
        let text = prompt::write_prompt_text(&writes.references(), "this Mac", reason);
        self.approve_here(&text).await?;

        self.write_detached(writes, WRITE_DEADLINE)
            .await
            .map_err(Miss::here)
    }

    /// Appends text to a field on behalf of a program once this Mac's owner
    /// approves with Touch ID
    ///
    /// No companion is raced: two Macs that both write a batch end the same,
    /// but two that both append would add the text twice, and a companion
    /// from before appends would replace the field. A spoke leaves it to the
    /// hub's own command
    pub async fn append_for_program(
        &self,
        append: &Append,
        reason: &str,
    ) -> Result<ProgramWritten, ProgramWriteError> {
        if self.hub().is_some() {
            return Err(ProgramWriteError::Invalid(
                "text is appended on the hub Mac only; run the command there".to_owned(),
            ));
        }
        let vaults = BTreeSet::from([append.target().vault()]);
        if let Some(why) = self.why_not_here(&vaults).await {
            return Err(ProgramWriteError::Failed(format!(
                "nobody can append this: {why}, and no other Mac is asked"
            )));
        }

        let reason = clean_reason(Some(reason));
        let text = prompt::append_prompt_text(append.target().reference(), reason.as_deref());
        let appended = match self.approve_here(&text).await {
            Ok(()) => self
                .append_detached(append, WRITE_DEADLINE)
                .await
                .map_err(Miss::here),
            Err(miss) => Err(miss),
        };

        match appended {
            Ok(written) => Ok(ProgramWritten {
                source: "this Mac".to_owned(),
                written,
            }),
            Err(Miss::Denied(message)) => Err(ProgramWriteError::Denied(message)),
            Err(Miss::Failed(message)) => Err(ProgramWriteError::Failed(message)),
            Err(Miss::Unconfirmed(message)) => Err(ProgramWriteError::Unconfirmed(message)),
        }
    }

    /// Asks the owner to approve `text` with this Mac's own Touch ID
    async fn approve_here(&self, text: &str) -> Result<(), Miss> {
        let Some(on_mac) = self.on_mac() else {
            return Err(Miss::Failed("this Mac: no Touch ID".to_owned()));
        };
        match on_mac.mac.touch_id(text, CANCEL_TITLE).await {
            TouchId::Approved => Ok(()),
            TouchId::Review => Err(Miss::Denied("this Mac: not approved".to_owned())),
            TouchId::Away => Err(Miss::Failed(
                "this Mac: the prompt was taken down, the owner seems away".to_owned(),
            )),
            TouchId::Unavailable => {
                Err(Miss::Failed("this Mac: Touch ID is unavailable".to_owned()))
            }
        }
    }
}

/// `Personal is` or `Personal, Work are`, for saying which vaults a Mac
/// does not write to
pub(super) fn listed_vaults(vaults: &[&str]) -> String {
    match vaults {
        [one] => format!("{one} is"),
        several => format!("{} are", several.join(", ")),
    }
}

/// The first Mac in `sources` to write everything, waiting at most `limit`
///
/// A Deny takes only its own Mac out, so the owner can turn a prompt down on
/// one Mac and approve on another. With nobody writing, the write is
/// unconfirmed when any Mac may have written, denied when any Mac denied it
/// and failed otherwise, naming what each said
async fn first_written(
    sources: &mut JoinSet<(String, Result<Vec<WrittenReference>, Miss>)>,
    limit: Duration,
    skipped: Option<String>,
) -> Result<(String, Vec<WrittenReference>), ProgramWriteError> {
    let deadline = Instant::now() + limit;
    let mut unconfirmed = Vec::new();
    let mut denials = Vec::new();
    let mut failures: Vec<String> = skipped.into_iter().collect();
    loop {
        match tokio::time::timeout_at(deadline, sources.join_next()).await {
            Ok(Some(Ok((source, Ok(written))))) => return Ok((source, written)),
            Ok(Some(Ok((_, Err(Miss::Unconfirmed(message)))))) => unconfirmed.push(message),
            Ok(Some(Ok((_, Err(Miss::Denied(message)))))) => denials.push(message),
            Ok(Some(Ok((_, Err(Miss::Failed(message)))))) => failures.push(message),
            Ok(Some(Err(error))) => {
                unconfirmed.push(format!("a write stopped unexpectedly: {error}"));
            }
            Ok(None) => break,
            // a Mac still asking may have been approved and be writing
            Err(_) => {
                unconfirmed.push(format!("no Mac finished within {limit:?}"));
                break;
            }
        }
    }

    let message = unconfirmed
        .iter()
        .chain(&denials)
        .chain(&failures)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if !unconfirmed.is_empty() {
        Err(ProgramWriteError::Unconfirmed(message))
    } else if !denials.is_empty() {
        Err(ProgramWriteError::Denied(message))
    } else {
        Err(ProgramWriteError::Failed(message))
    }
}

impl Companions {
    /// Asks the companion Mac `peer` to write a program's batch
    ///
    /// Once the request is out, a timeout, a broken connection or an
    /// unreadable answer says nothing about whether the companion went on
    /// to write, so each is [`CompanionFailure::WriteUnconfirmed`]
    pub(super) async fn write_mac(
        &self,
        peer: &CompanionPeer,
        batch: WriteBatch,
    ) -> Result<Vec<WrittenReference>, CompanionFailure> {
        let expected = batch.values.len();
        let unconfirmed = |detail: String| CompanionFailure::WriteUnconfirmed {
            name: peer.name.clone(),
            detail,
        };
        let request =
            serde_json::to_vec(&CompanionWriteRequest { write: batch }).map_err(|error| {
                CompanionFailure::Exchange {
                    name: peer.name.clone(),
                    detail: error.to_string(),
                }
            })?;
        let body = match tokio::time::timeout(ASK_TIMEOUT, self.send(peer, &request)).await {
            Ok(Ok(body)) => body,
            // nothing was sent
            Ok(Err(failure @ CompanionFailure::Connect { .. })) => return Err(failure),
            Ok(Err(failure @ CompanionFailure::Identity(_))) => return Err(failure),
            Ok(Err(failure)) => return Err(unconfirmed(failure.to_string())),
            Err(_) => return Err(unconfirmed(format!("no answer within {ASK_TIMEOUT:?}"))),
        };

        match serde_json::from_slice(&body) {
            Ok(CompanionWriteResponse::Written(written)) if written.len() == expected => {
                Ok(written)
            }
            Ok(CompanionWriteResponse::Written(_)) => Err(unconfirmed(
                "answered with the wrong number of references".to_owned(),
            )),
            // a companion from before writes cannot read the request and
            // says so the way it says any unreadable request
            Ok(CompanionWriteResponse::Error(fault))
                if fault.code == CompanionErrorCode::NotAllowed
                    && fault.message == MALFORMED_REQUEST =>
            {
                Err(CompanionFailure::WriteUnsupported {
                    name: peer.name.clone(),
                })
            }
            Ok(CompanionWriteResponse::Error(fault))
                if fault.code == CompanionErrorCode::WriteUnconfirmed =>
            {
                Err(unconfirmed(fault.message))
            }
            Ok(CompanionWriteResponse::Error(fault)) => Err(CompanionFailure::Refused {
                code: fault.code,
                message: fault.message,
            }),
            Err(error) => Err(unconfirmed(format!("malformed answer: {error}"))),
        }
    }
}

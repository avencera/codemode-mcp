//! The gateway's side: asking companions to read a reference

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, OnceLock, PoisonError, RwLock},
    time::Duration,
};

use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};
use tokio::{
    sync::{Mutex, OnceCell},
    task::{JoinHandle, JoinSet},
};

use super::{
    ALPN, ASK_TIMEOUT, CompanionCreateRequest, CompanionCreateResponse, CompanionErrorCode,
    CompanionRequest, CompanionResponse, CreatedItem, Hangup, IdentityError, MALFORMED_REQUEST,
    MAX_BODY_BYTES, NewItem, Reach, Relays, Role,
    apns::Apns,
    bind_endpoint,
    invite::Invites,
    load_or_create,
    phone::Links,
    trust::{Device, DeviceTrust},
};
use crate::{
    config::{CompanionPeer, PhonePeer, SecretsConfig},
    mac::OnMac,
    store::Store,
};

/// Why a companion did not send a value; none of the messages holds a value
#[derive(Debug, thiserror::Error)]
pub enum CompanionFailure {
    /// The name is not in `secrets.companions`
    #[error("no companion named {0}")]
    Unknown(String),
    /// The gateway's own key or endpoint could not be set up
    #[error("this gateway's identity is unavailable: {0}")]
    Identity(String),
    /// The companion could not be reached
    #[error("cannot reach {name}: {detail}")]
    Connect {
        /// Companion name
        name: String,
        /// What failed
        detail: String,
    },
    /// The exchange broke off or the answer was unreadable
    #[error("{name} sent no usable answer: {detail}")]
    Exchange {
        /// Companion name
        name: String,
        /// What failed
        detail: String,
    },
    /// The companion answered with a refusal
    #[error("{code}: {message}", code = .code.as_str())]
    Refused {
        /// Category the companion gave
        code: CompanionErrorCode,
        /// Its text
        message: String,
    },
    /// No answer within [`ASK_TIMEOUT`]
    #[error("{name} did not answer within {timeout:?}")]
    TimedOut {
        /// Companion name
        name: String,
        /// Limit that elapsed
        timeout: Duration,
    },
    /// The companion predates creating items
    #[error("{name} does not support creating items; update codemode-mcp on that Mac")]
    CreateUnsupported {
        /// Companion name
        name: String,
    },
    /// A create got no answer, so the item may exist
    #[error(
        "{name} gave no confirmation ({detail}); the item may have been created, check the vault \
         in 1Password before trying again"
    )]
    CreateUnconfirmed {
        /// Companion name
        name: String,
        /// What went wrong
        detail: String,
    },
    /// The companion predates program writes
    #[error("{name} does not support writing; update codemode-mcp there")]
    WriteUnsupported {
        /// Companion name
        name: String,
    },
    /// A write got no answer, so the values may be written
    #[error(
        "gave no confirmation ({detail}); the values may have been written, check the items in \
         1Password"
    )]
    WriteUnconfirmed {
        /// Companion name
        name: String,
        /// What went wrong
        detail: String,
    },
    /// No single companion could be picked to create an item
    #[error("{0}")]
    Choose(String),
    /// An invite could not be opened
    #[error("{0}")]
    Invite(String),
    /// The owner did not approve with Touch ID at the gateway Mac
    #[error("{0}")]
    NotApproved(String),
    /// A device could not be trusted
    #[error("{0}")]
    Trust(String),
    /// No phone could be offered a handoff
    #[error("{0}")]
    Handoff(String),
}

/// What a companion said to `companion check`; never the value itself
#[derive(Debug)]
pub struct CheckOutcome {
    /// Companion name
    pub name: String,
    /// Byte length of the value it read, or why it did not
    pub result: Result<usize, CompanionFailure>,
}

/// The companions of one gateway and the iroh endpoint that reaches them
///
/// The key is loaded and the endpoint bound on first use and kept, so a
/// gateway without companions never touches the keychain unless asked for
/// its id. A companion registering with an invite joins the list while the
/// daemon runs
///
/// Only devices with a trust record are used (see [`super::trust`]); the
/// others the config lists are kept apart until the owner trusts them
pub struct Companions {
    peers: RwLock<Vec<CompanionPeer>>,
    pub(super) phones: RwLock<Vec<PhonePeer>>,
    /// Listed devices without a valid trust record: never asked, sealed to
    /// or let in
    pub(super) untrusted: RwLock<Vec<Device>>,
    pub(super) trust: DeviceTrust,
    /// Where pairing and trusting a device are approved
    pub(super) on_mac: Option<OnMac>,
    /// Where values sealed to the phones and their push tokens are kept;
    /// without one no phone is asked
    pub(super) store: Option<Store>,
    pub(super) apns: Option<Apns>,
    pub(super) links: Links,
    /// The reader's cache of values, shared so a newly paired phone gets
    /// copies of what was read before it
    pub(super) known: OnceLock<Arc<Mutex<HashMap<String, String>>>>,
    pub(super) discovery: bool,
    /// The relays the endpoint uses with discovery
    relays: Relays,
    listen: Option<SocketAddr>,
    identity_file: Option<PathBuf>,
    /// The config file a registered companion is appended to
    pub(super) config_path: Option<PathBuf>,
    secret_key: Mutex<Option<SecretKey>>,
    pub(super) endpoint: OnceCell<Endpoint>,
    pub(super) invites: Invites,
    /// One registration at a time, so two cannot pick the same name
    pub(super) registering: Mutex<()>,
    /// Accepts the pairing protocol; started by the first invite
    pub(super) accepting: OnceLock<JoinHandle<()>>,
    /// Runs the takeovers phones open; held weakly, since it reads values
    /// through the reader that holds these companions
    pub(super) takeovers: std::sync::RwLock<Option<std::sync::Weak<dyn super::TakeoverHost>>>,
    /// The spokes whose browser sessions the phones may take over
    pub(super) browser_machines: super::takeover::BrowserMachines,
}

impl Companions {
    /// The companions and phones named in `config` that `trust` vouches
    /// for, reached through `relays` with discovery; one registering with an
    /// invite is appended to `config_path`.
    /// Values sealed to the phones are kept in `store`, and pairing is
    /// approved on `on_mac`
    pub fn new(
        config: &SecretsConfig,
        relays: Relays,
        config_path: Option<PathBuf>,
        store: Option<Store>,
        trust: DeviceTrust,
        on_mac: Option<OnMac>,
    ) -> Self {
        let (peers, untrusted_peers): (Vec<_>, Vec<_>) = config
            .companions
            .iter()
            .cloned()
            .partition(|peer| trust.is_trusted(&Device::Mac(peer.clone())));
        let (phones, untrusted_phones): (Vec<_>, Vec<_>) = config
            .phones
            .iter()
            .cloned()
            .partition(|phone| trust.is_trusted(&Device::Phone(phone.clone())));
        let untrusted: Vec<Device> = untrusted_peers
            .into_iter()
            .map(Device::Mac)
            .chain(untrusted_phones.into_iter().map(Device::Phone))
            .collect();
        if !untrusted.is_empty() && !trust.has_key() {
            tracing::warn!(
                count = untrusted.len(),
                "without the device trust key no companion or phone is used"
            );
        } else {
            for device in &untrusted {
                tracing::warn!(
                    device = %device.name(),
                    kind = device.kind(),
                    "listed in the config but not trusted, so not used; approve it with \
                     `codemode-mcp companion trust {}`",
                    device.name()
                );
            }
        }

        Self {
            peers: RwLock::new(peers),
            phones: RwLock::new(phones),
            untrusted: RwLock::new(untrusted),
            trust,
            on_mac,
            store,
            apns: config.apns.clone().map(Apns::new),
            links: Links::default(),
            known: OnceLock::new(),
            discovery: config.discovery,
            relays,
            listen: config.listen,
            identity_file: config.identity_file.clone(),
            config_path,
            secret_key: Mutex::new(None),
            endpoint: OnceCell::new(),
            takeovers: std::sync::RwLock::new(None),
            browser_machines: super::takeover::BrowserMachines::default(),
            invites: Invites::default(),
            registering: Mutex::new(()),
            accepting: OnceLock::new(),
        }
    }

    /// Shares the reader's cache, so pairing a phone seals what was read
    /// before it
    pub fn share_cache(&self, known: Arc<Mutex<HashMap<String, String>>>) {
        let _ = self.known.set(known);
    }

    /// The companions, as configured plus any registered since
    pub fn peers(&self) -> Vec<CompanionPeer> {
        self.peers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Starts using a newly registered or trusted companion
    pub(super) fn add_peer(&self, peer: CompanionPeer) {
        self.drop_untrusted(peer.id);
        self.peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(peer);
    }

    /// Closes the iroh endpoint, if it was bound, hanging up on phones and
    /// companions and freeing its port
    pub async fn close(&self) {
        if let Some(endpoint) = self.endpoint.get() {
            endpoint.close().await;
        }
    }

    /// Addresses this gateway's endpoint is bound to, once it is; empty
    /// before the first read or invite
    pub fn bound_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint
            .get()
            .map(Endpoint::bound_sockets)
            .unwrap_or_default()
    }

    /// This gateway's endpoint id, creating its key when there is none
    pub async fn id(&self) -> Result<EndpointId, IdentityError> {
        Ok(self.key().await?.public())
    }

    async fn key(&self) -> Result<SecretKey, IdentityError> {
        // held across the load so concurrent callers share one load-or-create
        let mut stored = self.secret_key.lock().await;
        if let Some(key) = stored.as_ref() {
            return Ok(key.clone());
        }

        // the keychain call can block on a prompt
        let file = self.identity_file.clone();
        let loaded =
            tokio::task::spawn_blocking(move || load_or_create(Role::Gateway, file.as_deref()))
                .await
                .map_err(|error| IdentityError::Keychain(error.to_string()))??;
        *stored = Some(loaded.clone());

        Ok(loaded)
    }

    pub(super) async fn endpoint(&self) -> Result<&Endpoint, CompanionFailure> {
        self.endpoint
            .get_or_try_init(|| async {
                let key = self
                    .key()
                    .await
                    .map_err(|error| CompanionFailure::Identity(error.to_string()))?;

                bind_endpoint(
                    Role::Gateway,
                    key,
                    &Reach::new(self.discovery, self.relays.clone()),
                    self.listen,
                )
                .await
                .map_err(CompanionFailure::Identity)
            })
            .await
    }

    /// Asks the companion called `name` to read `reference`
    pub async fn read(&self, name: &str, reference: &str) -> Result<String, CompanionFailure> {
        let peer = self
            .peers()
            .into_iter()
            .find(|peer| peer.name == name)
            .ok_or_else(|| CompanionFailure::Unknown(name.to_owned()))?;

        self.read_from(&peer, reference).await
    }

    /// Asks `peer`, listed or not, to read `reference`
    pub(super) async fn read_from(
        &self,
        peer: &CompanionPeer,
        reference: &str,
    ) -> Result<String, CompanionFailure> {
        tokio::time::timeout(ASK_TIMEOUT, self.exchange(peer, reference))
            .await
            .unwrap_or_else(|_| {
                Err(CompanionFailure::TimedOut {
                    name: peer.name.clone(),
                    timeout: ASK_TIMEOUT,
                })
            })
    }

    /// The names of the companions, then the phones; they share one
    /// namespace
    pub fn names(&self) -> Vec<String> {
        let phones = self.phones();

        self.peers()
            .into_iter()
            .map(|peer| peer.name)
            .chain(phones.into_iter().map(|phone| phone.name))
            .collect()
    }

    /// Asks every companion, then every phone, or only the one called
    /// `only`, and reports how each answered, in configuration order,
    /// without keeping or returning a value
    ///
    /// With `only`, the others are not asked and the report is ready as soon
    /// as that device answers
    pub async fn check(self: &Arc<Self>, reference: &str, only: Option<&str>) -> Vec<CheckOutcome> {
        let wanted = |name: &str| only.is_none_or(|only| only == name);
        let mut answers = JoinSet::new();
        let first_phone = self.peers().len();
        for (index, phone) in self
            .phones()
            .into_iter()
            .enumerate()
            .filter(|(_, phone)| wanted(&phone.name))
        {
            let companions = Arc::clone(self);
            let reference = reference.to_owned();
            answers.spawn(async move {
                let result = companions
                    .read_phone(&phone.name, &reference, ASK_TIMEOUT)
                    .await
                    .map(|value| value.len());

                (
                    first_phone + index,
                    CheckOutcome {
                        name: phone.name,
                        result,
                    },
                )
            });
        }
        for (index, peer) in self
            .peers()
            .iter()
            .enumerate()
            .filter(|(_, peer)| wanted(&peer.name))
        {
            let companions = Arc::clone(self);
            let name = peer.name.clone();
            let reference = reference.to_owned();
            answers.spawn(async move {
                let result = companions
                    .read(&name, &reference)
                    .await
                    .map(|value| value.len());

                (index, CheckOutcome { name, result })
            });
        }

        let mut outcomes = Vec::new();
        while let Some(finished) = answers.join_next().await {
            if let Ok(outcome) = finished {
                outcomes.push(outcome);
            }
        }
        outcomes.sort_by_key(|(index, _)| *index);

        outcomes.into_iter().map(|(_, outcome)| outcome).collect()
    }

    async fn exchange(
        &self,
        peer: &CompanionPeer,
        reference: &str,
    ) -> Result<String, CompanionFailure> {
        let request = serde_json::to_vec(&CompanionRequest {
            reference: reference.to_owned(),
        })
        .map_err(|error| CompanionFailure::Exchange {
            name: peer.name.clone(),
            detail: error.to_string(),
        })?;
        let body = self.send(peer, &request).await?;

        match serde_json::from_slice(&body) {
            Ok(CompanionResponse::Value(value)) => Ok(value),
            Ok(CompanionResponse::Error(fault)) => Err(CompanionFailure::Refused {
                code: fault.code,
                message: fault.message,
            }),
            Ok(CompanionResponse::Values(_)) => Err(CompanionFailure::Exchange {
                name: peer.name.clone(),
                detail: "answered one read with several values".to_owned(),
            }),
            Err(error) => Err(CompanionFailure::Exchange {
                name: peer.name.clone(),
                detail: format!("malformed answer: {error}"),
            }),
        }
    }

    /// Asks the companion called `name`, or the only one when `name` is
    /// `None`, to create `item`; returns that companion's name and the new
    /// item, never the value
    ///
    /// Only Mac companions create items, and one that refuses (vault not
    /// allowed, title taken, Touch ID not approved) leaves nothing behind.
    /// The answer waits at most [`ASK_TIMEOUT`]
    pub async fn create(
        &self,
        name: Option<&str>,
        item: &NewItem,
    ) -> Result<(String, CreatedItem), CompanionFailure> {
        let peers = self.peers();
        let peer = match (name, peers.as_slice()) {
            (Some(name), _) => peers
                .iter()
                .find(|peer| peer.name == name)
                .ok_or_else(|| CompanionFailure::Unknown(name.to_owned()))?,
            (None, [only]) => only,
            (None, []) => {
                return Err(CompanionFailure::Choose(
                    "no companion Mac is listed under [secrets]".to_owned(),
                ));
            }
            (None, several) => {
                let names: Vec<&str> = several.iter().map(|peer| peer.name.as_str()).collect();

                return Err(CompanionFailure::Choose(format!(
                    "several companions are listed ({}); name one with --companion",
                    names.join(", ")
                )));
            }
        };

        let created = tokio::time::timeout(ASK_TIMEOUT, self.create_on(peer, item))
            .await
            .unwrap_or_else(|_| {
                Err(CompanionFailure::TimedOut {
                    name: peer.name.clone(),
                    timeout: ASK_TIMEOUT,
                })
            })
            // once the request is out, a timeout or a broken connection says
            // nothing about whether the companion went on to write the item
            .map_err(|failure| match failure {
                CompanionFailure::TimedOut { name, timeout } => {
                    CompanionFailure::CreateUnconfirmed {
                        name,
                        detail: format!("no answer within {timeout:?}"),
                    }
                }
                CompanionFailure::Exchange { name, detail } => {
                    CompanionFailure::CreateUnconfirmed { name, detail }
                }
                other => other,
            })?;

        Ok((peer.name.clone(), created))
    }

    async fn create_on(
        &self,
        peer: &CompanionPeer,
        item: &NewItem,
    ) -> Result<CreatedItem, CompanionFailure> {
        let request = serde_json::to_vec(&CompanionCreateRequest {
            create: item.clone(),
        })
        .map_err(|error| CompanionFailure::Exchange {
            name: peer.name.clone(),
            detail: error.to_string(),
        })?;
        let body = self.send(peer, &request).await?;

        match serde_json::from_slice(&body) {
            Ok(CompanionCreateResponse::Created(created)) => Ok(created),
            // a companion from before creating existed cannot read the
            // request and says so the way it says any unreadable request
            Ok(CompanionCreateResponse::Error(fault))
                if fault.code == CompanionErrorCode::NotAllowed
                    && fault.message == MALFORMED_REQUEST =>
            {
                Err(CompanionFailure::CreateUnsupported {
                    name: peer.name.clone(),
                })
            }
            Ok(CompanionCreateResponse::Error(fault))
                if fault.code == CompanionErrorCode::CreateUnconfirmed =>
            {
                Err(CompanionFailure::CreateUnconfirmed {
                    name: peer.name.clone(),
                    detail: fault.message,
                })
            }
            Ok(CompanionCreateResponse::Error(fault)) => Err(CompanionFailure::Refused {
                code: fault.code,
                message: fault.message,
            }),
            Err(error) => Err(CompanionFailure::Exchange {
                name: peer.name.clone(),
                detail: format!("malformed answer: {error}"),
            }),
        }
    }

    /// Sends one request to `peer` on a new connection and returns the
    /// unparsed answer
    pub(super) async fn send(
        &self,
        peer: &CompanionPeer,
        request: &[u8],
    ) -> Result<Vec<u8>, CompanionFailure> {
        let connect = |detail: String| CompanionFailure::Connect {
            name: peer.name.clone(),
            detail,
        };
        let exchange = |detail: String| CompanionFailure::Exchange {
            name: peer.name.clone(),
            detail,
        };

        let endpoint = self.endpoint().await?;
        let address =
            EndpointAddr::from_parts(peer.id, peer.addrs.iter().copied().map(TransportAddr::Ip));
        let connection = Hangup(
            endpoint
                .connect(address, ALPN)
                .await
                .map_err(|error| connect(error.to_string()))?,
        );

        let (mut send, mut receive) = connection
            .0
            .open_bi()
            .await
            .map_err(|error| exchange(error.to_string()))?;
        send.write_all(request)
            .await
            .map_err(|error| exchange(error.to_string()))?;
        send.finish().map_err(|error| exchange(error.to_string()))?;

        receive
            .read_to_end(MAX_BODY_BYTES)
            .await
            .map_err(|error| exchange(error.to_string()))
    }
}

impl std::fmt::Debug for Companions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Companions")
            .field("peers", &self.peers().len())
            .field("phones", &self.phones().len())
            .finish_non_exhaustive()
    }
}

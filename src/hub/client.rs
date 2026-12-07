//! The spoke's side: its identity, its registration with the hub, and every
//! request it sends there
//!
//! The spoke's id is a random UUID kept in its state directory, so the hub's
//! trust outlives restarts and reinstalls that keep the state. It is sent
//! only to the hub, which answers it only from the tailnet address the owner
//! trusted it at; Tailscale vouches for that address, so a copied id is not
//! enough from another machine

use std::{
    io::Write,
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{Arc, Mutex, PoisonError, Weak},
    time::Duration,
};

use companion_wire::takeover::FillOffer;
use iroh::EndpointId;
use reqwest::StatusCode;
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Notify, watch};
use zeroize::Zeroizing;

use super::{
    API, BrowserEndpoint, CATALOG_HEADER, CATALOG_WAIT, CallAnswer, ConfigAnswer, ConfigRead,
    FillGrant, FillSource, FillValue, FillValueAnswer, ForwardedCall, GateAnswer, GateCall,
    HandoffCall, HandoffReply, HubCatalog, OffersAnswer, OffersCall, ProgramReadCall, Refusal,
    Register, Registration, SPOKE_HEADER, VouchedPhones, WaitAnswer, WaitFor,
};
use crate::{
    admin::{
        OpFindRequest, OpFindResponse, OpReadRequest, OpReadResponse, OpWriteRequest,
        OpWriteResponse,
    },
    approvals::{GateRequest, Remote, RemoteGate, Unreachable, Verdict},
    companion::{
        self, FindAsk, ProgramAsk, ProgramFound, ProgramRead, ProgramReadError, ProgramWriteError,
        ProgramWritten, WriteAsk,
    },
    config::HubConfig,
    gateway::Gateway,
    notify::BoxFuture,
    secrets::approved::Consumer,
    usage::Machine,
};

/// File in the state directory holding the spoke's id
pub const ID_FILE: &str = "spoke.id";
/// How long a request that needs no person may take
const QUICK: Duration = Duration::from_secs(30);
/// The longest call timeout a forwarded call is waited out for
const LONGEST_CALL: Duration = Duration::from_secs(24 * 60 * 60);
/// How long a request that may wait for the owner may take: a long poll,
/// or a read the owner approves on a device
const PATIENT: Duration = Duration::from_secs(15 * 60);
/// How often a spoke the owner has not answered yet asks again
const PENDING_POLL: Duration = Duration::from_secs(5);
/// How often a trusted spoke checks the catalog of a hub that answers at
/// once instead of holding the request until it changes
const CATALOG_POLL: Duration = Duration::from_secs(60);
/// Longest pause between attempts to reach a hub that does not answer
const UNREACHABLE_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// How long a read of a server's `op://` references waits for the owner
/// to trust this spoke before it fails; a failed read waits out the
/// upstream's long retry for secrets
const TRUST_WAIT: Duration = Duration::from_secs(10 * 60);
/// How long a takeover waits for its page's fill offers, which it asks for
/// between reads of the page
const OFFERS_WAIT: Duration = Duration::from_secs(5);

/// Resolves the hub's name to its IPv4 addresses when it has any, so every
/// request leaves from this spoke's IPv4 tailnet address: the hub answers a
/// spoke only from the address it was trusted at, and MagicDNS names have
/// both kinds
///
/// Only tailnet and loopback addresses are kept, the only ones the hub
/// answers on, so a name that resolves to a LAN host while Tailscale is down
/// never receives a request, which may carry values to write
struct PreferIpv4;

/// Whether the hub may be reached at `address`: a Tailscale node, which
/// Tailscale authenticates, or this machine
fn is_hub_address(address: std::net::IpAddr) -> bool {
    // `::ffff:127.0.0.1` is loopback too
    address.to_canonical().is_loopback() || crate::host::is_tailnet_address(address)
}

impl reqwest::dns::Resolve for PreferIpv4 {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| is_hub_address(address.ip()))
                .collect();
            if found.is_empty() {
                return Err(format!(
                    "{host} resolves to no Tailscale or loopback address; is Tailscale up?"
                )
                .into());
            }
            let ipv4: Vec<SocketAddr> = found.iter().copied().filter(SocketAddr::is_ipv4).collect();
            let chosen = if ipv4.is_empty() { found } else { ipv4 };

            Ok(Box::new(chosen.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Why a request to the hub failed
#[derive(Debug, Clone, thiserror::Error)]
pub enum HubClientError {
    /// No connection to the hub was made, so nothing was sent, e.g. its
    /// name resolves to no tailnet address
    #[error("could not connect to the hub at {base}: {reason}")]
    NotSent {
        /// The hub's address
        base: String,
        /// What went wrong
        reason: String,
        /// Whether the connection attempt ran out of time, which callers
        /// that tell timeouts apart still see as one
        timed_out: bool,
    },
    /// The hub could not be reached or sent something unreadable
    #[error("could not reach the hub at {base}: {reason}")]
    Unreachable {
        /// The hub's address
        base: String,
        /// What went wrong
        reason: String,
    },
    /// The hub did not answer in time
    #[error("the hub did not answer within {0:?}")]
    TimedOut(Duration),
    /// The hub has not trusted this spoke, or no longer does
    #[error("the hub has not trusted this machine yet; the owner is asked when it registers")]
    Untrusted,
    /// The hub refused the request
    #[error("the hub refused: {0}")]
    Refused(String),
}

impl HubClientError {
    /// Whether the hub, or the connection to it, ran out of time
    pub fn timed_out(&self) -> bool {
        matches!(
            self,
            Self::TimedOut(_)
                | Self::NotSent {
                    timed_out: true,
                    ..
                }
        )
    }
}

/// A spoke's link to its hub
pub struct HubClient {
    http: reqwest::Client,
    base: String,
    machine: Machine,
    filter: HubConfig,
    /// The hub's approval pages, once it said where they are
    public_base: Mutex<Option<String>>,
    /// The catalog version the hub last sent
    catalog_version: Mutex<Option<String>>,
    /// Woken when an answer carries a catalog version other than the one
    /// this spoke holds
    catalog_changed: Arc<Notify>,
    /// Whether the hub trusts this spoke, as of its last answer
    trusted: watch::Sender<bool>,
}

impl HubClient {
    /// The link to the hub `config` names, with this spoke's id from
    /// `state_dir`, created on first use
    pub fn new(hub: &HubConfig, state_dir: &Path) -> Result<Arc<Self>, String> {
        let id = load_or_create_id(state_dir)?;
        // the hub answers only on the tailnet, never through a proxy
        let http = reqwest::Client::builder()
            .no_proxy()
            // a redirect could carry a write's values to another host
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(PreferIpv4)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|error| error.to_string())?;

        Ok(Arc::new(Self {
            http,
            base: hub.base_url(),
            machine: Machine {
                id,
                name: companion::short_hostname(),
            },
            filter: hub.clone(),
            public_base: Mutex::new(None),
            catalog_version: Mutex::new(None),
            catalog_changed: Arc::new(Notify::new()),
            trusted: watch::Sender::new(false),
        }))
    }

    /// This spoke, as the hub knows it
    pub fn machine(&self) -> &Machine {
        &self.machine
    }

    /// The hub's address
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Whether the hub has trusted this spoke, as of the last answer
    pub fn is_trusted(&self) -> bool {
        *self.trusted.borrow()
    }

    /// Whether the hub's server `name` reaches this spoke
    pub fn includes(&self, name: &str) -> bool {
        self.filter.includes(name)
    }

    async fn send<R: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        timeout: Duration,
    ) -> Result<R, HubClientError> {
        // a timeout keeps its kind, so a script's timeout handling sees it
        let unreachable = |error: reqwest::Error| {
            // a connect timeout is checked before other timeouts: no request
            // left this machine, which a write must report as nothing sent
            if error.is_connect() {
                HubClientError::NotSent {
                    base: self.base.clone(),
                    reason: error.to_string(),
                    timed_out: error.is_timeout(),
                }
            } else if error.is_timeout() {
                HubClientError::TimedOut(timeout)
            } else {
                HubClientError::Unreachable {
                    base: self.base.clone(),
                    reason: error.to_string(),
                }
            }
        };
        let response = request
            .header(SPOKE_HEADER, &self.machine.id)
            .timeout(timeout)
            .send()
            .await
            .map_err(unreachable)?;
        self.saw_catalog(
            response
                .headers()
                .get(CATALOG_HEADER)
                .and_then(|value| value.to_str().ok()),
        );

        let status = response.status();
        if status.is_success() {
            return response.json().await.map_err(unreachable);
        }
        let reason = response
            .json::<Refusal>()
            .await
            .map_or_else(|_| status.to_string(), |refusal| refusal.error);
        if status == StatusCode::FORBIDDEN && reason.contains("not trusted") {
            self.trusted.send_replace(false);

            return Err(HubClientError::Untrusted);
        }

        Err(HubClientError::Refused(reason))
    }

    async fn post<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        timeout: Duration,
    ) -> Result<R, HubClientError> {
        let request = self
            .http
            .post(format!("{}{API}{path}", self.base))
            .json(body);

        self.send(request, timeout).await
    }

    fn saw_catalog(&self, version: Option<&str>) {
        let Some(version) = version else {
            return;
        };
        let changed = self
            .catalog_version
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            != Some(version);
        if changed {
            self.catalog_changed.notify_one();
        }
    }

    /// Registers with the hub, which asks the owner to trust a new spoke
    pub async fn register(&self) -> Result<Registration, HubClientError> {
        let registration: Registration = self
            .post(
                "/register",
                &Register {
                    id: self.machine.id.clone(),
                    name: self.machine.name.clone(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
                QUICK,
            )
            .await?;
        if let Registration::Trusted { public_base } = &registration {
            self.trusted.send_replace(true);
            *self
                .public_base
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(public_base.clone());
        }

        Ok(registration)
    }

    /// The hub's servers this spoke may call, as the hub lists them
    ///
    /// With `after`, the hub holds the request until its catalog's version
    /// is another one, answering `None` if it stays `after` for
    /// [`CATALOG_WAIT`]. A hub from before held requests answers at once
    pub async fn catalog(&self, after: Option<&str>) -> Result<Option<HubCatalog>, HubClientError> {
        let (request, timeout) = match after {
            // versions are the hub's hex digests, so they need no escaping
            Some(after) => (
                self.http
                    .get(format!("{}{API}/catalog?after={after}", self.base)),
                CATALOG_WAIT + QUICK,
            ),
            None => (self.http.get(format!("{}{API}/catalog", self.base)), QUICK),
        };
        let catalog: Option<HubCatalog> = self.send(request, timeout).await?;
        if let Some(catalog) = &catalog {
            *self
                .catalog_version
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(catalog.version.clone());
        }

        Ok(catalog)
    }

    /// Asks the hub whether a call may run now
    pub async fn gate(&self, call: &GateCall) -> Result<GateAnswer, HubClientError> {
        self.post("/gate", call, QUICK).await
    }

    /// Runs a call of the hub's tool there; `tool_timeout` is the longer of
    /// the spoke's limit and the one the hub lists for the server
    ///
    /// The hub may first queue the call behind the server's
    /// `max_concurrent` for up to that timeout, so the wait covers that too
    pub async fn call(
        &self,
        call: &ForwardedCall,
        tool_timeout: Duration,
    ) -> Result<CallAnswer, HubClientError> {
        // the hub names its own timeout, so a huge one is held to a day
        // rather than overflowing the deadline
        let wait = tool_timeout.min(LONGEST_CALL).saturating_mul(2) + QUICK;

        self.post("/call", call, wait).await
    }

    /// The hub's verdict on request `id`, after a long poll; `None` while it
    /// is pending
    pub async fn wait(&self, id: &str) -> Result<Option<Verdict>, HubClientError> {
        let answer: WaitAnswer = self
            .post(
                "/approvals/wait",
                &WaitFor { id: id.to_owned() },
                QUICK + QUICK,
            )
            .await?;

        Ok(answer.verdict)
    }

    /// How this hub is named in spoke-facing sources and errors, instead of
    /// the hub's own `this Mac`
    fn hub_label(&self) -> String {
        format!("hub {}", self.filter.host)
    }

    /// A program's read, approved and read on the hub; the values come back
    /// over the tailnet
    pub async fn read_for_program(
        &self,
        ask: &ProgramAsk,
    ) -> Result<ProgramRead, ProgramReadError> {
        let call = ProgramReadCall {
            request: OpReadRequest {
                targets: ask.targets.clone(),
                reason: ask.reason.clone(),
                destination: ask.destination.clone(),
                keep_secs: ask.keep.map(|keep| keep.as_secs()),
            },
            phones_only: ask.phones_only,
        };
        let answer: OpReadResponse = self
            .post("/op/read", &call, PATIENT)
            .await
            .map_err(|error| ProgramReadError::Failed(error.to_string()))?;
        let hub = self.hub_label();

        match answer.into_program_read() {
            Ok(ProgramRead::Values(mut values)) => {
                values.source = relabel_hub_source(values.source, &hub);
                Ok(ProgramRead::Values(values))
            }
            Ok(ProgramRead::Found(mut found)) => {
                found.source = relabel_hub_source(found.source, &hub);
                Ok(ProgramRead::Found(found))
            }
            Err(ProgramReadError::Denied(message)) => {
                Err(ProgramReadError::Denied(relabel_hub_message(message, &hub)))
            }
            Err(ProgramReadError::Failed(message)) => {
                Err(ProgramReadError::Failed(relabel_hub_message(message, &hub)))
            }
            Err(other) => Err(other),
        }
    }

    /// A program's find, approved and run on the hub
    pub async fn find_for_program(&self, ask: &FindAsk) -> Result<ProgramFound, ProgramReadError> {
        let request = OpFindRequest {
            query: ask.query.clone(),
            reason: ask.reason.clone(),
        };
        let answer: OpFindResponse = self
            .post("/op/find", &request, PATIENT)
            .await
            .map_err(|error| ProgramReadError::Failed(error.to_string()))?;
        let hub = self.hub_label();

        match answer.into_program_found() {
            Ok(mut found) => {
                found.source = relabel_hub_source(found.source, &hub);
                Ok(found)
            }
            Err(ProgramReadError::Denied(message)) => {
                Err(ProgramReadError::Denied(relabel_hub_message(message, &hub)))
            }
            Err(ProgramReadError::Failed(message)) => {
                Err(ProgramReadError::Failed(relabel_hub_message(message, &hub)))
            }
            Err(other) => Err(other),
        }
    }

    /// A program's write, approved and written on the hub, which forgets
    /// what it held for the references
    ///
    /// The hub's refusals say nothing was written; any other failure once
    /// the request may have reached it is unconfirmed, since the hub may
    /// have gone on to write
    pub async fn write_for_program(
        &self,
        ask: &WriteAsk,
    ) -> Result<ProgramWritten, ProgramWriteError> {
        // a literal address skips the resolver's check
        let literal = reqwest::Url::parse(&self.base).ok().and_then(|url| {
            url.host_str()?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .ok()
        });
        if literal.is_some_and(|address| !is_hub_address(address)) {
            return Err(ProgramWriteError::Failed(format!(
                "the hub at {} is not a Tailscale or loopback address, so no values were sent \
                 to it",
                self.base
            )));
        }
        let request = OpWriteRequest {
            values: ask.writes.to_wire(),
            reason: ask.reason.clone(),
            companion: ask.companion.clone(),
        };
        let answer: OpWriteResponse =
            self.post("/op/write", &request, PATIENT)
                .await
                .map_err(|error| match error {
                    // a hub from before writes has no such route
                    HubClientError::Refused(reason) if reason.starts_with("404") => {
                        ProgramWriteError::Failed(
                            "the hub does not support writing; update codemode-mcp there"
                                .to_owned(),
                        )
                    }
                    HubClientError::Untrusted
                    | HubClientError::Refused(_)
                    | HubClientError::NotSent { .. } => {
                        ProgramWriteError::Failed(error.to_string())
                    }
                    HubClientError::Unreachable { .. } | HubClientError::TimedOut(_) => {
                        ProgramWriteError::Unconfirmed(format!(
                            "{error}; the hub may have written the values, check the items in \
                         1Password"
                        ))
                    }
                })?;
        let hub = self.hub_label();

        match answer.into_program_written() {
            Ok(mut written) => {
                written.source = relabel_hub_source(written.source, &hub);
                Ok(written)
            }
            Err(ProgramWriteError::Denied(message)) => Err(ProgramWriteError::Denied(
                relabel_hub_message(message, &hub),
            )),
            Err(ProgramWriteError::Failed(message)) => Err(ProgramWriteError::Failed(
                relabel_hub_message(message, &hub),
            )),
            Err(ProgramWriteError::Unconfirmed(message)) => Err(ProgramWriteError::Unconfirmed(
                relabel_hub_message(message, &hub),
            )),
            Err(other) => Err(other),
        }
    }

    /// The values of `references` for the server `consumer` of this spoke,
    /// which the hub asks the owner to approve once and remembers
    pub async fn config_values(
        &self,
        consumer: &Consumer,
        references: &[String],
    ) -> Result<Vec<String>, HubClientError> {
        // a server starts with the gateway, before a new spoke is trusted;
        // its read waits for the owner rather than failing into the long
        // retry
        let mut trusted = self.trusted.subscribe();
        let _ = tokio::time::timeout(TRUST_WAIT, trusted.wait_for(|trusted| *trusted)).await;
        let read = ConfigRead {
            server: consumer.name.clone(),
            digest: consumer.digest().to_owned(),
            references: references.to_vec(),
        };
        let answer: ConfigAnswer = self.post("/op/config", &read, PATIENT).await?;

        match answer {
            ConfigAnswer::Values(values) if values.len() == references.len() => Ok(values),
            ConfigAnswer::Values(_) => Err(HubClientError::Refused(
                "the hub sent the wrong number of values".to_owned(),
            )),
            ConfigAnswer::Error(reason) => Err(HubClientError::Refused(reason)),
        }
    }

    /// Waits until the hub trusts this spoke
    pub async fn trusted(&self) {
        let mut trusted = self.trusted.subscribe();
        let _ = trusted.wait_for(|trusted| *trusted).await;
    }

    /// Reports where this spoke's browser sessions are taken over, and
    /// answers the phones the hub vouches for
    pub async fn report_browser(
        &self,
        endpoint: &BrowserEndpoint,
    ) -> Result<VouchedPhones, HubClientError> {
        self.post("/browser/endpoint", endpoint, QUICK).await
    }

    /// Where the value of a fill this spoke checked on its page comes from;
    /// the hub may search 1Password for it, which can wait on the owner
    pub async fn fill_source(&self, fill: &FillSource) -> Result<FillGrant, HubClientError> {
        self.post("/browser/source", fill, PATIENT).await
    }

    /// The value of the fill the owner approved under `grant`, as it is
    /// typed; it may wait on the owner's phone
    pub async fn fill_value(&self, grant: &str) -> Result<Zeroizing<String>, String> {
        let answer: FillValueAnswer = self
            .post(
                "/browser/value",
                &FillValue {
                    grant: grant.to_owned(),
                },
                PATIENT,
            )
            .await
            .map_err(|error| error.to_string())?;

        match answer {
            FillValueAnswer::Value(value) => Ok(Zeroizing::new(value)),
            FillValueAnswer::Refused(reason) => Err(reason),
        }
    }

    /// Offers a handoff of this spoke's session to the hub's phones, until
    /// one answers on the offer or the handoff expires; dropping the future
    /// takes the offer down
    pub async fn offer_handoff(&self, call: &HandoffCall) -> Result<HandoffReply, HubClientError> {
        let wait = Duration::from_millis(call.expires_in_ms) + QUICK;

        self.post("/browser/handoff", call, wait).await
    }

    /// The fills `phone` could open on a page of `site`, sealed to it on
    /// the hub
    pub async fn fill_offers(
        &self,
        phone: EndpointId,
        site: &str,
    ) -> Result<Vec<FillOffer>, HubClientError> {
        let call = OffersCall {
            phone,
            site: site.to_owned(),
        };
        let answer: OffersAnswer = self.post("/browser/offers", &call, OFFERS_WAIT).await?;

        Ok(answer.offers)
    }

    /// Keeps this spoke registered and its view of the hub's catalog
    /// current for as long as `gateway` lives
    ///
    /// Until the owner trusts it, the spoke asks again every few seconds; a
    /// refusal stops it until the next start, so the owner is not asked
    /// again and again
    pub async fn run(self: Arc<Self>, gateway: Weak<Gateway>) {
        let mut pause = Duration::from_secs(1);
        let mut announced = false;
        loop {
            if gateway.strong_count() == 0 {
                return;
            }
            if !self.is_trusted() {
                match self.register().await {
                    Ok(Registration::Trusted { .. }) => {
                        tracing::info!(hub = %self.base, "the hub trusts this spoke");
                        pause = Duration::from_secs(1);
                    }
                    Ok(Registration::Pending { url, code }) => {
                        // no link: another request from this machine is open,
                        // and this spoke's own comes once that one is answered
                        if url.is_empty() {
                            tracing::debug!(
                                hub = %self.base,
                                "another trust request from this machine is open on the hub"
                            );
                        } else if !announced {
                            tracing::warn!(
                                hub = %self.base,
                                %url,
                                %code,
                                "waiting for the owner to trust this spoke on the hub"
                            );
                            announced = true;
                        }
                        tokio::time::sleep(PENDING_POLL).await;
                        continue;
                    }
                    Ok(Registration::Denied { reason }) => {
                        tracing::error!(
                            hub = %self.base,
                            %reason,
                            "the hub refused to trust this spoke; restart the service to ask again"
                        );
                        return;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not register with the hub; trying again");
                        tokio::time::sleep(pause).await;
                        pause = (pause * 2).min(UNREACHABLE_BACKOFF_MAX);
                        continue;
                    }
                }
            }

            let held = self
                .catalog_version
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            match self.catalog(held.as_deref()).await {
                Ok(Some(catalog)) => {
                    // only a hub that does not hold requests answers at once
                    // with the version this spoke has; polling it keeps the
                    // loop from spinning
                    let polled = held.as_deref() == Some(catalog.version.as_str());
                    let Some(gateway) = gateway.upgrade() else {
                        return;
                    };
                    gateway.set_hub_catalog(catalog);
                    drop(gateway);
                    pause = Duration::from_secs(1);
                    if polled {
                        tokio::select! {
                            () = self.catalog_changed.notified() => {}
                            () = tokio::time::sleep(CATALOG_POLL) => {}
                        }
                    }
                }
                // the hub held the request and nothing changed
                Ok(None) => {}
                Err(HubClientError::Untrusted) => {
                    tracing::warn!("the hub no longer trusts this spoke");
                    continue;
                }
                Err(error) => {
                    tracing::warn!(%error, "could not read the hub's catalog; trying again");
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(UNREACHABLE_BACKOFF_MAX);
                    continue;
                }
            }
        }
    }
}

impl Remote for HubClient {
    fn gate<'a>(
        &'a self,
        request: &'a GateRequest<'a>,
    ) -> BoxFuture<'a, Result<RemoteGate, Unreachable>> {
        Box::pin(async move {
            let call = GateCall {
                caller: request.caller.clone(),
                execution_id: request.execution_id.to_owned(),
                script: request.script.to_string(),
                server: request.server.to_owned(),
                tool: request.tool.to_owned(),
                arguments: request.arguments.clone(),
                hub_tool: false,
                grant_mode: request.grant_mode,
                sensitive: request.sensitivity.is_sensitive(),
                summary: request.summary.map(str::to_owned),
            };

            match HubClient::gate(self, &call).await {
                Ok(GateAnswer::Gate(gate)) => Ok(gate),
                Ok(GateAnswer::Refused(error)) => Ok(RemoteGate::Closed {
                    reason: error.message,
                }),
                Err(error) => Err(Unreachable {
                    timed_out: error.timed_out(),
                    reason: error.to_string(),
                }),
            }
        })
    }

    fn decision<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Verdict>, String>> {
        Box::pin(async move { self.wait(id).await.map_err(|error| error.to_string()) })
    }

    fn approval_url(&self, id: &str) -> String {
        let base = self
            .public_base
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| self.base.clone());

        format!("{}/approve/{id}", base.trim_end_matches('/'))
    }
}

/// The spoke's id from `state_dir`, created on first use; the file is
/// private, since the id is what the hub trusts
fn load_or_create_id(state_dir: &Path) -> Result<String, String> {
    let path = state_dir.join(ID_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) if !text.trim().is_empty() => return Ok(text.trim().to_owned()),
        Ok(_) => {
            return Err(format!(
                "{} is empty; remove it to make a new id",
                path.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("could not read {}: {error}", path.display())),
    }

    let id = uuid::Uuid::new_v4().to_string();
    // create_new: two daemons racing on first start must not swap ids
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| format!("could not create {}: {error}", path.display()))?;
    file.write_all(id.as_bytes())
        .map_err(|error| format!("could not write {}: {error}", path.display()))?;

    Ok(id)
}

/// Replaces the hub's own `this Mac` source label with `hub`, leaving
/// companion and phone names untouched
fn relabel_hub_source(source: String, hub: &str) -> String {
    if source == "this Mac" {
        hub.to_owned()
    } else {
        source
    }
}

/// Replaces the hub's own `this Mac` prefix or away wording in a failure or
/// denial message with `hub`, without rewriting companion clauses such as
/// `mba: write_failed: Touch ID is unavailable on this Mac`
fn relabel_hub_message(message: String, hub: &str) -> String {
    let mut out = message;
    for prefix in [
        "nobody can approve this: the owner is away from ",
        "the owner is away from ",
    ] {
        if let Some(rest) = out
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix("this Mac"))
        {
            out = format!("{prefix}{hub}{rest}");
        }
    }
    for prefix in ["", "nobody can write this: "] {
        if let Some(rest) = out
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix("this Mac: "))
        {
            out = format!("{prefix}{hub}: {rest}");
        }
    }
    if out.contains("; this Mac: ") {
        out = out.replace("; this Mac: ", &format!("; {hub}: "));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::{relabel_hub_message, relabel_hub_source};

    #[test]
    fn relabels_only_the_hubs_own_this_mac_references() {
        assert_eq!(
            relabel_hub_source("this Mac".to_owned(), "hub main"),
            "hub main"
        );
        assert_eq!(
            relabel_hub_source("Praveens-MacBook-Air".to_owned(), "hub main"),
            "Praveens-MacBook-Air"
        );

        assert_eq!(
            relabel_hub_message(
                "this Mac: Touch ID is unavailable; Praveens-MacBook-Air: write_failed: Touch ID \
                 is unavailable on this Mac"
                    .to_owned(),
                "hub main",
            ),
            "hub main: Touch ID is unavailable; Praveens-MacBook-Air: write_failed: Touch ID is \
             unavailable on this Mac"
        );
        assert_eq!(
            relabel_hub_message(
                "Praveens-MacBook-Air: write_failed: the prompt was taken down; the owner seems \
                 away from this Mac; this Mac: Touch ID is unavailable"
                    .to_owned(),
                "hub main",
            ),
            "Praveens-MacBook-Air: write_failed: the prompt was taken down; the owner seems away \
             from this Mac; hub main: Touch ID is unavailable"
        );
        assert_eq!(
            relabel_hub_message(
                "nobody can write this: this Mac: Work is not in [secrets] write_vaults, and no \
                 companion Mac is paired"
                    .to_owned(),
                "hub main",
            ),
            "nobody can write this: hub main: Work is not in [secrets] write_vaults, and no \
             companion Mac is paired"
        );
        assert_eq!(
            relabel_hub_message(
                "nobody can approve this: the owner is away from this Mac and no companion Mac or \
                 phone is paired"
                    .to_owned(),
                "hub main",
            ),
            "nobody can approve this: the owner is away from hub main and no companion Mac or \
             phone is paired"
        );
        assert_eq!(
            relabel_hub_message(
                "the owner is away from this Mac and no companion Mac is paired; hint".to_owned(),
                "hub main",
            ),
            "the owner is away from hub main and no companion Mac is paired; hint"
        );
    }
}

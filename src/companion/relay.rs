//! The relays an iroh endpoint uses, n0's alone or with a private one
//!
//! A private relay admits only endpoints that present its bearer token, and
//! an endpoint homed on it can be reached through it only by peers that hold
//! the token too. So the private relay is a home only for endpoints whose
//! every dialer holds it: a companion, which only its gateway dials. A
//! gateway is also dialed by phones and by Macs joining with an invite,
//! neither of which holds the token, so it keeps its home on n0's relays and
//! uses the private one only to reach companions homed there
//!
//! The private relay serves no QUIC address discovery (QAD), so a companion
//! borrows another server's for it, which keeps the relay home and still
//! tells the companion its public address

use std::{fmt, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration};

use rustls::{NamedGroup, crypto::CryptoProvider};

use iroh::{
    Endpoint, NetReportConfig, RelayConfig, RelayMap, RelayMode, RelayUrl, Watcher as _,
    endpoint::{Builder, presets},
};
use iroh_relay::{QadHost, RelayQuicConfig};
use tokio::time::Instant;

use super::Role;
use crate::config::{PrivateRelayConfig, expand_home};

/// How long the relay may take to answer whether it admits the token
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);

/// The TLS provider of every iroh endpoint: aws-lc-rs with X25519 as the
/// first key share and the post-quantum hybrid last, still offered
///
/// rustls leads with X25519MLKEM768 when its `prefer-post-quantum` feature
/// is on, as iroh 1.7's `tls-aws-lc-rs` feature and other crates' default
/// features turn it on here, and n0's relays abort the QUIC address
/// discovery handshake of such a ClientHello. An endpoint then never learns
/// its public address, and one that times relays only over QAD, a
/// gateway's, never gets a home relay
pub(super) fn endpoint_crypto() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // a stable sort keeps the classical groups' own order
    provider
        .kx_groups
        .sort_by_key(|group| group.name() == NamedGroup::X25519MLKEM768);

    Arc::new(provider)
}

/// Least time between two admission checks while the relay keeps failing,
/// so an outage costs one request a minute rather than one per retry
const ADMISSION_RECHECK: Duration = Duration::from_secs(60);

/// A bearer token the private relay admits
///
/// Its value never reaches `Debug`, logs or errors, and there is no way to
/// print or serialize it; it leaves only in the relay's `Authorization`
/// header
#[derive(Clone, PartialEq, Eq)]
pub struct RelayToken(String);

impl RelayToken {
    /// One token of visible ASCII, as a token file holds it; surrounding
    /// whitespace, such as the trailing newline an editor adds, is dropped.
    /// Anything else could not ride in an HTTP header
    fn parse(text: &str) -> Option<Self> {
        let token = text.trim();
        let visible = !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic());

        visible.then(|| Self(token.to_owned()))
    }
}

impl fmt::Debug for RelayToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayToken(<redacted>)")
    }
}

/// Why the private relay's token could not be read
#[derive(Debug, thiserror::Error)]
pub enum RelayTokenError {
    /// The token file could not be read
    #[error("cannot read relay.token_file {path}: {source}")]
    Read {
        /// The token file
        path: PathBuf,
        /// Underlying error
        source: std::io::Error,
    },
    /// Other users can read or change the token file
    #[error("relay.token_file {path} is open to other users; make it mode 0600")]
    Exposed {
        /// The token file
        path: PathBuf,
    },
    /// The path is not a plain file, such as a named pipe that would hold
    /// startup waiting for a writer
    #[error("relay.token_file {path} is not a regular file")]
    NotAFile {
        /// The token file
        path: PathBuf,
    },
    /// The file holds no single token
    #[error("relay.token_file {path} must hold one token of visible ASCII characters")]
    Malformed {
        /// The token file
        path: PathBuf,
    },
}

/// The QAD host a private relay borrows when `[relay]` names none: n0's NA
/// east relay, whose QAD endpoint answers any client, as it does for every
/// stock iroh endpoint
#[expect(
    clippy::expect_used,
    reason = "a constant domain name always parses, and QadHost has no infallible constructor"
)]
pub fn default_qad_host() -> QadHost {
    iroh::defaults::prod::NA_EAST_RELAY_HOSTNAME
        .trim_end_matches('.')
        .parse()
        .expect("n0's relay hostname is a domain name")
}

/// A private relay, the token it admits this Mac with, and the server that
/// answers QUIC address discovery for it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateRelay {
    url: RelayUrl,
    token: RelayToken,
    qad_host: QadHost,
}

impl PrivateRelay {
    /// Reads the token `config` names; the file must be private to this user
    pub fn load(config: &PrivateRelayConfig) -> Result<Self, RelayTokenError> {
        let path = expand_home(&config.token_file);
        let read = |source| RelayTokenError::Read {
            path: path.clone(),
            source,
        };
        let metadata = std::fs::metadata(&path).map_err(read)?;
        if !metadata.is_file() {
            return Err(RelayTokenError::NotAFile { path });
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(RelayTokenError::Exposed { path });
        }
        let text = std::fs::read_to_string(&path).map_err(read)?;
        let token = RelayToken::parse(&text).ok_or(RelayTokenError::Malformed { path })?;

        Ok(Self {
            url: config.url.clone(),
            token,
            qad_host: config.qad_host.clone().unwrap_or_else(default_qad_host),
        })
    }

    /// The relay's URL
    pub fn url(&self) -> &RelayUrl {
        &self.url
    }

    /// The server that answers QUIC address discovery for this relay
    pub fn qad_host(&self) -> &QadHost {
        &self.qad_host
    }

    /// n0's production relays and this one with its token; n0's stay the
    /// fallback when this one is down. Which entry runs QUIC address
    /// discovery (QAD) depends on `use_`: for [`RelayUse::Home`] only this
    /// one, borrowing its QAD host, and for [`RelayUse::DialOnly`] only
    /// n0's, as `presets::N0` has them
    ///
    /// The map has at most 5 entries, since stock iroh probes QAD on only
    /// the first 5 URLs in order. iroh's `RelayConfig` prints its token in
    /// `Debug`, and so does an `Endpoint` built from this map: never format
    /// either, nor derive `Debug` on a type that holds one
    pub fn relay_map(&self, use_: RelayUse) -> RelayMap {
        let n0 = iroh::defaults::prod::default_relay_map();
        let (map, quic) = match use_ {
            RelayUse::DialOnly => (n0, None),
            // one QAD entry per host, or a NAT whose mapping varies by
            // destination reads as one that doesn't, and none on the QAD
            // host's own entry, which would tie this one's latency
            RelayUse::Home => (
                n0.urls::<Vec<_>>()
                    .into_iter()
                    .map(|url| RelayConfig::new(url, None))
                    .collect(),
                Some(RelayQuicConfig::default().with_host(self.qad_host.clone())),
            ),
        };
        let private =
            RelayConfig::new(self.url.clone(), quic).with_auth_token(self.token.0.clone());
        map.insert(self.url.clone(), Arc::new(private));

        map
    }

    /// Asks the relay whether it admits the token, with a plain request for
    /// its relay path: a relay that refuses the token answers 401 or 403
    /// before it looks at anything else
    ///
    /// iroh retries a home relay that refuses it forever and only tells a
    /// refusal from other failures when it comes inside the relay handshake,
    /// which a refusal before the upgrade does not
    pub async fn admission(&self) -> Admission {
        let url = match self.url.join("relay") {
            Ok(url) => url,
            Err(error) => return Admission::Unknown(error.to_string()),
        };
        // like iroh's own relay connection, never through a proxy the
        // environment names, which would see the token
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(ADMISSION_TIMEOUT)
            .build();
        let client = match client {
            Ok(client) => client,
            Err(error) => return Admission::Unknown(error.without_url().to_string()),
        };
        let response = client.get(url).bearer_auth(&self.token.0).send().await;

        match response {
            Ok(response) => match response.status() {
                reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN => {
                    Admission::Refused(response.status().as_u16())
                }
                _ => Admission::Admitted,
            },
            Err(error) => Admission::Unknown(error.without_url().to_string()),
        }
    }
}

/// Whether the private relay admits this Mac's token
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// It took the token; any failure to connect is something else
    Admitted,
    /// It refused the token with this HTTP status
    Refused(u16),
    /// It denied this Mac inside the relay handshake, which may be the token
    /// or its access policy, with this reason
    Denied(String),
    /// It could not be asked, for this reason
    Unknown(String),
}

/// Which relays an endpoint with discovery uses
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Relays {
    /// n0's relays alone, exactly as `presets::N0` sets them
    #[default]
    N0,
    /// n0's relays and a private one
    Private(Arc<PrivateRelay>),
}

impl Relays {
    /// The relays `[relay]` names: n0's alone without the section, and with
    /// it the private relay too, unless its token cannot be read, which is
    /// logged and leaves n0's alone so this Mac still comes online
    pub fn load(config: Option<&PrivateRelayConfig>) -> Self {
        let Some(config) = config else {
            return Self::N0;
        };

        match PrivateRelay::load(config) {
            Ok(relay) => {
                tracing::info!(relay = %relay.url(), "Using a private relay beside n0's");
                Self::Private(Arc::new(relay))
            }
            Err(error) => {
                tracing::warn!(%error, "not using the private relay; n0's relays only");
                Self::N0
            }
        }
    }
}

/// How an endpoint that holds the token uses the private relay, decided by
/// who dials it
///
/// iroh keeps one home relay per endpoint, picked by latency. Full net
/// reports, every 5 minutes, time every relay over HTTPS; the reports
/// between them time only relays with QUIC address discovery (QAD) and move
/// the home to one of them. So the relays with QAD decide the home
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayUse {
    /// Homes on the private relay, for an endpoint only token holders dial:
    /// the private relay is the only entry with QAD, run against its
    /// borrowed QAD host, so the reports between full ones time it alone and
    /// keep it home, and the endpoint still learns its public address. Each
    /// report also asks the private relay's own `/ping` over HTTPS and drops
    /// the borrowed latency when it does not answer, so a relay that is down
    /// loses the home to one of n0's within about a minute
    Home,
    /// Dials through the private relay but never homes there, for an
    /// endpoint that peers without the token dial: n0's relays keep QAD and
    /// HTTPS probes are off, so the private relay is never timed. On a
    /// network that blocks QUIC no relay is timed and there is no home
    DialOnly,
}

impl RelayUse {
    /// A companion is dialed only by its gateway, which holds the token; a
    /// gateway is also dialed by phones and joining Macs, which do not
    pub fn of(role: Role) -> Self {
        match role {
            Role::Companion => Self::Home,
            Role::Gateway => Self::DialOnly,
        }
    }

    /// The net report settings that keep the home where this use wants it:
    /// a home endpoint needs HTTPS probes to confirm that the private relay
    /// is up, and without them it would keep a dead relay home on the QAD
    /// host's latency alone
    fn net_report(self) -> NetReportConfig {
        let mut report = NetReportConfig::default();
        report.https_probes = self == Self::Home;

        report
    }
}

/// How an endpoint finds its peers and is found by them
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// Known addresses only: no relay and no DNS lookup
    Direct,
    /// n0's DNS lookup, and these relays
    Discovery(Relays),
}

impl Reach {
    /// `relays` with discovery, or known addresses only without it
    pub fn new(discovery: bool, relays: Relays) -> Self {
        if discovery {
            Self::Discovery(relays)
        } else {
            Self::Direct
        }
    }

    /// The builder of an endpoint of `role` that reaches peers this way
    pub(super) fn builder(&self, role: Role) -> Builder {
        match self {
            Self::Direct => Endpoint::builder(presets::Minimal),
            Self::Discovery(Relays::N0) => Endpoint::builder(presets::N0),
            Self::Discovery(Relays::Private(relay)) => {
                let use_ = RelayUse::of(role);
                Endpoint::builder(presets::N0)
                    .relay_mode(RelayMode::Custom(relay.relay_map(use_)))
                    .net_report_config(use_.net_report())
            }
        }
    }

    /// Watches `endpoint` for the private relay refusing its token, when it
    /// can be homed there, and drops the relay so the endpoint moves home to
    /// one of n0's; it stays dropped until the next start
    pub(super) fn guard(&self, role: Role, endpoint: &Endpoint) {
        if let (Self::Discovery(Relays::Private(relay)), RelayUse::Home) =
            (self, RelayUse::of(role))
        {
            tokio::spawn(drop_when_refused(endpoint.clone(), Arc::clone(relay)));
        }
    }
}

/// Drops `relay` from `endpoint` once it is home, fails to connect and
/// refuses the token when asked; resolves then, or when the endpoint closes
async fn drop_when_refused(endpoint: Endpoint, relay: Arc<PrivateRelay>) -> Option<Admission> {
    let mut statuses = endpoint.home_relay_status();
    let mut asked: Option<Instant> = None;
    loop {
        let home: Vec<_> = statuses
            .get()
            .into_iter()
            .filter(|status| status.url() == relay.url() && !status.is_connected())
            .collect();
        // a relay that refuses inside its handshake, as iroh's own does, is
        // reported as such; one that refuses before the upgrade is asked
        let denied = home
            .iter()
            .find_map(|status| status.auth_denied_reason().map(ToOwned::to_owned));
        let failing = home.iter().any(|status| status.last_error().is_some());
        let due = asked.is_none_or(|at| at.elapsed() >= ADMISSION_RECHECK);
        let admission = if let Some(reason) = denied {
            Some(Admission::Denied(reason))
        } else if failing && due {
            asked = Some(Instant::now());
            Some(relay.admission().await)
        } else {
            None
        };
        match admission {
            Some(Admission::Refused(status)) => {
                endpoint.remove_relay(relay.url()).await;
                tracing::warn!(
                    relay = %relay.url(),
                    status,
                    "the private relay refused this Mac's token; using n0's relays until \
                     restart. Replace relay.token_file with the current token"
                );

                return Some(Admission::Refused(status));
            }
            Some(Admission::Denied(reason)) => {
                endpoint.remove_relay(relay.url()).await;
                tracing::warn!(
                    relay = %relay.url(),
                    %reason,
                    "the private relay denied this Mac in its handshake; using n0's relays until \
                     restart"
                );

                return Some(Admission::Denied(reason));
            }
            Some(Admission::Unknown(reason)) => {
                tracing::debug!(relay = %relay.url(), %reason, "cannot ask the private relay");
            }
            Some(Admission::Admitted) | None => {}
        }

        tokio::select! {
            changed = statuses.updated() => {
                if changed.is_err() {
                    return None;
                }
            }
            () = endpoint.closed() => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    };

    use axum::{Router, http::HeaderMap, http::StatusCode, routing::get};
    use iroh::SecretKey;

    use super::*;
    use crate::config::PrivateRelayConfig;

    const TOKEN: &str = "test-relay-token-4f1c9a";

    /// A relay on loopback, and the switch that takes it down
    struct FakeRelay {
        relay: PrivateRelay,
        /// The `Authorization` headers its relay path was sent
        seen: Arc<Mutex<Vec<String>>>,
        /// While false, `/ping` answers 503, as a relay that is down
        up: Arc<AtomicBool>,
    }

    /// A relay on loopback that answers its probes after `ping_delay` and
    /// `relay_status` to every request for its relay path, keeping the
    /// `Authorization` headers it was sent; it borrows n0's QAD host
    async fn fake_relay(
        relay_status: StatusCode,
        ping_delay: Duration,
    ) -> Result<FakeRelay, Box<dyn std::error::Error>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let up = Arc::new(AtomicBool::new(true));
        let answering = Arc::clone(&up);
        let app = Router::new()
            .route(
                "/ping",
                get(move || {
                    let answering = Arc::clone(&answering);
                    async move {
                        tokio::time::sleep(ping_delay).await;
                        if answering.load(Ordering::SeqCst) {
                            StatusCode::OK
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE
                        }
                    }
                }),
            )
            .route("/generate_204", get(|| async { StatusCode::NO_CONTENT }))
            .route(
                "/relay",
                get(move |headers: HeaderMap| {
                    let recorded = Arc::clone(&recorded);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_owned();
                        if let Ok(mut seen) = recorded.lock() {
                            seen.push(auth);
                        }
                        relay_status
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move { axum::serve(listener, app).await });
        let relay = PrivateRelay {
            url: format!("http://{addr}").parse()?,
            token: RelayToken(TOKEN.to_owned()),
            qad_host: default_qad_host(),
        };

        Ok(FakeRelay { relay, seen, up })
    }

    /// The URL of the relay `endpoint` is homed on, if any
    fn home(endpoint: &Endpoint) -> Option<RelayUrl> {
        endpoint
            .home_relay_status()
            .get()
            .first()
            .map(|status| status.url().clone())
    }

    /// Polls `check` every half second until it holds, for up to `limit`;
    /// whether it held
    async fn eventually(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if check() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        check()
    }

    /// A relay that refuses the token is dropped once the endpoint has made
    /// it home, the token is what was refused, and the endpoint moves home to
    /// the relay left in its map
    #[tokio::test]
    async fn a_home_relay_that_refuses_the_token_is_dropped()
    -> Result<(), Box<dyn std::error::Error>> {
        let FakeRelay { relay, seen, .. } =
            fake_relay(StatusCode::UNAUTHORIZED, Duration::ZERO).await?;
        let relay = Arc::new(relay);
        // slower to answer its probe, so the refusing relay is home first
        let fallback = fake_relay(StatusCode::UPGRADE_REQUIRED, Duration::from_millis(300))
            .await?
            .relay;
        // shaped as a home endpoint's map: the private relay borrows a QAD
        // host, here one that never answers so the test needs no network,
        // and the fallback has no QAD
        let qad = RelayQuicConfig::default().with_host("qad.invalid".parse()?);
        let map: RelayMap = [
            RelayConfig::new(relay.url.clone(), Some(qad)).with_auth_token(TOKEN),
            RelayConfig::new(fallback.url.clone(), None),
        ]
        .into_iter()
        .collect();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::generate())
            .relay_mode(RelayMode::Custom(map))
            .net_report_config(RelayUse::Home.net_report())
            .bind()
            .await?;

        let dropped = tokio::time::timeout(
            Duration::from_secs(30),
            drop_when_refused(endpoint.clone(), Arc::clone(&relay)),
        )
        .await?;

        assert_eq!(dropped, Some(Admission::Refused(401)));
        // already gone from the endpoint's relay map
        assert_eq!(endpoint.remove_relay(relay.url()).await, None);
        let seen = seen.lock().map_err(|error| error.to_string())?.clone();
        // iroh's own dial and the admission check both carried the token
        assert!(seen.len() >= 2, "{seen:?}");
        assert!(seen.iter().all(|auth| auth == &format!("Bearer {TOKEN}")));
        // the relay left is timed over HTTPS and taken as the new home
        let moved = eventually(Duration::from_secs(30), || {
            home(&endpoint).as_ref() == Some(fallback.url())
        })
        .await;
        assert!(moved, "home is {:?}", home(&endpoint));
        endpoint.close().await;

        Ok(())
    }

    /// The private relay of a home endpoint stays home past several reports
    /// between full ones on its borrowed QAD alone, while n0's relays answer
    /// no QAD, and the endpoint learns its public address from the QAD host.
    /// Once the relay stops answering, the home moves to n0, and back when
    /// it answers again. Needs n0's production relays
    #[tokio::test]
    #[ignore = "needs n0's production relays"]
    async fn a_borrowed_qad_host_keeps_the_relay_home_until_it_goes_down()
    -> Result<(), Box<dyn std::error::Error>> {
        let FakeRelay { relay, up, .. } =
            fake_relay(StatusCode::UPGRADE_REQUIRED, Duration::ZERO).await?;
        let reach = Reach::Discovery(Relays::Private(Arc::new(relay.clone())));
        let endpoint = reach
            .builder(Role::Companion)
            .secret_key(SecretKey::generate())
            .crypto_provider(endpoint_crypto())
            .bind()
            .await?;
        let n0 = iroh::defaults::prod::default_relay_map();

        let homed = eventually(Duration::from_secs(30), || {
            home(&endpoint).as_ref() == Some(relay.url())
        })
        .await;
        assert!(homed, "home is {:?}", home(&endpoint));
        // past the first report between full ones, about 20 s in
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(30) {
            assert_eq!(home(&endpoint).as_ref(), Some(relay.url()));
            let report = endpoint.net_report().get();
            let global = report.and_then(|report| report.global_v4);
            assert!(global.is_some(), "no public address");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        up.store(false, Ordering::SeqCst);
        let down = Instant::now();
        let failed_over = eventually(Duration::from_secs(90), || {
            home(&endpoint).is_some_and(|url| n0.contains(&url))
        })
        .await;
        assert!(failed_over, "home is {:?}", home(&endpoint));
        eprintln!(
            "home moved to n0 {:?} after the relay went down",
            down.elapsed()
        );

        up.store(true, Ordering::SeqCst);
        let restored = Instant::now();
        let back = eventually(Duration::from_secs(90), || {
            home(&endpoint).as_ref() == Some(relay.url())
        })
        .await;
        assert!(back, "home is {:?}", home(&endpoint));
        eprintln!(
            "home came back {:?} after the relay answered",
            restored.elapsed()
        );
        endpoint.close().await;

        Ok(())
    }

    /// A companion endpoint with the production relay's real token stays
    /// homed and connected there for 30 s, past the first report between
    /// full ones, and learns its public address from the borrowed QAD host.
    /// Run with `CODEMODE_LIVE_RELAY_TOKEN_FILE` naming a mode 0600 token
    /// file, and `CODEMODE_LIVE_RELAY_URL` for a relay other than
    /// `https://relay.avencera.com`
    #[tokio::test]
    #[ignore = "needs the production relay and its token"]
    async fn the_production_relay_stays_home_with_a_public_address()
    -> Result<(), Box<dyn std::error::Error>> {
        let token_file = std::env::var("CODEMODE_LIVE_RELAY_TOKEN_FILE")?;
        let url = std::env::var("CODEMODE_LIVE_RELAY_URL")
            .unwrap_or_else(|_| "https://relay.avencera.com".to_owned());
        let relay = PrivateRelay::load(&PrivateRelayConfig {
            url: url.parse()?,
            token_file: token_file.into(),
            qad_host: None,
        })?;
        let reach = Reach::Discovery(Relays::Private(Arc::new(relay.clone())));
        let endpoint = reach
            .builder(Role::Companion)
            .secret_key(SecretKey::generate())
            .crypto_provider(endpoint_crypto())
            .bind()
            .await?;

        let connected = |endpoint: &Endpoint| {
            endpoint
                .home_relay_status()
                .get()
                .iter()
                .any(|status| status.url() == relay.url() && status.is_connected())
        };
        assert!(
            eventually(Duration::from_secs(30), || connected(&endpoint)).await,
            "home is {:?}",
            home(&endpoint)
        );
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(30) {
            assert!(connected(&endpoint), "home is {:?}", home(&endpoint));
            let report = endpoint.net_report().get();
            let global = report.and_then(|report| report.global_v4);
            assert!(global.is_some(), "no public address");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        endpoint.close().await;

        Ok(())
    }

    /// Endpoints lead with X25519 and still offer the post-quantum hybrid
    #[test]
    fn endpoints_lead_with_x25519() {
        let groups: Vec<_> = endpoint_crypto()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();

        assert_eq!(groups.first(), Some(&NamedGroup::X25519), "{groups:?}");
        assert_eq!(
            groups.last(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
    }

    /// A relay that takes the token and only declines a plain request, as
    /// one does without the WebSocket upgrade, counts as admitting it
    #[tokio::test]
    async fn a_relay_that_takes_the_token_admits_it() -> Result<(), Box<dyn std::error::Error>> {
        let relay = fake_relay(StatusCode::UPGRADE_REQUIRED, Duration::ZERO)
            .await?
            .relay;
        assert_eq!(relay.admission().await, Admission::Admitted);

        let relay = fake_relay(StatusCode::FORBIDDEN, Duration::ZERO)
            .await?
            .relay;
        assert_eq!(relay.admission().await, Admission::Refused(403));

        Ok(())
    }
}

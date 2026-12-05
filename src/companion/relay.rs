//! The relays an iroh endpoint uses, n0's alone or with a private one
//!
//! A private relay admits only endpoints that present its bearer token, and
//! an endpoint homed on it can be reached through it only by peers that hold
//! the token too. So the private relay is a home only for endpoints whose
//! every dialer holds it: a companion, which only its gateway dials. A
//! gateway is also dialed by phones and by Macs joining with an invite,
//! neither of which holds the token, so it keeps its home on n0's relays and
//! uses the private one only to reach companions homed there

use std::{fmt, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration};

use rustls::{NamedGroup, crypto::CryptoProvider};

use iroh::{
    Endpoint, NetReportConfig, RelayConfig, RelayMap, RelayMode, RelayUrl, Watcher as _,
    endpoint::{Builder, presets},
};
use tokio::time::Instant;

use super::Role;
use crate::config::{PrivateRelayConfig, expand_home};

/// How long the relay may take to answer whether it admits the token
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);

/// The TLS provider of every iroh endpoint: aws-lc-rs with X25519 as the
/// first key share and the post-quantum hybrid last, still offered
///
/// rustls leads with X25519MLKEM768 when its `prefer-post-quantum` feature
/// is on, as other crates' default features turn it on here, and n0's
/// relays abort the QUIC address discovery handshake of such a ClientHello.
/// An endpoint then never learns its public address, and one that times
/// relays only over QAD, a gateway's, never gets a home relay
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

/// A private relay and the token it admits this Mac with
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateRelay {
    url: RelayUrl,
    token: RelayToken,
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
        })
    }

    /// The relay's URL
    pub fn url(&self) -> &RelayUrl {
        &self.url
    }

    /// n0's production relays and this one, with its token and without QUIC
    /// address discovery, which it does not serve; n0's stay the fallback
    /// when this one is down, and keep QUIC address discovery only where
    /// `use_` says
    ///
    /// iroh's `RelayConfig` prints its token in `Debug`, and so does an
    /// `Endpoint` built from this map: never format either, nor derive
    /// `Debug` on a type that holds one
    pub fn relay_map(&self, use_: RelayUse) -> RelayMap {
        let n0 = iroh::defaults::prod::default_relay_map();
        let map = match use_ {
            RelayUse::DialOnly => n0,
            RelayUse::Home => n0
                .urls::<Vec<_>>()
                .into_iter()
                .map(|url| RelayConfig::new(url, None))
                .collect(),
        };
        let private =
            RelayConfig::new(self.url.clone(), None).with_auth_token(self.token.0.clone());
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
/// iroh keeps one home relay per endpoint, picked by latency. HTTPS probes,
/// the only way to time a relay without QUIC address discovery (QAD), run
/// in full net reports and after a report that timed nothing; the reports
/// that time QAD relays time only those and move the home to one of them.
/// So an endpoint can home on the private relay only when no relay in its
/// map has QAD
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayUse {
    /// May make the private relay its home, for an endpoint only token
    /// holders dial: QAD is off for every relay, so all are timed over HTTPS
    /// alike and the private relay is home whenever it is the fastest, and
    /// stays home until another is clearly faster. The endpoint no longer
    /// learns its
    /// public address from relays, so holepunching leans on its local and
    /// tailnet addresses and the addresses peers observe on a connection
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

    /// The net report settings that keep the home where this use wants it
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
    use std::sync::Mutex;

    use axum::{Router, http::HeaderMap, http::StatusCode, routing::get};
    use iroh::SecretKey;

    use super::*;

    const TOKEN: &str = "test-relay-token-4f1c9a";

    /// A relay on loopback that answers its probes after `ping_delay` and
    /// `relay_status` to every request for its relay path, keeping the
    /// `Authorization` headers it was sent
    async fn fake_relay(
        relay_status: StatusCode,
        ping_delay: Duration,
    ) -> Result<(PrivateRelay, Arc<Mutex<Vec<String>>>), Box<dyn std::error::Error>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let app = Router::new()
            .route(
                "/ping",
                get(move || async move {
                    tokio::time::sleep(ping_delay).await;
                    StatusCode::OK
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
        };

        Ok((relay, seen))
    }

    /// A relay that refuses the token is dropped once the endpoint has made
    /// it home, the token is what was refused, and the endpoint moves home to
    /// the relay left in its map
    #[tokio::test]
    async fn a_home_relay_that_refuses_the_token_is_dropped()
    -> Result<(), Box<dyn std::error::Error>> {
        let (relay, seen) = fake_relay(StatusCode::UNAUTHORIZED, Duration::ZERO).await?;
        let relay = Arc::new(relay);
        // slower to answer its probe, so the refusing relay is home first
        let (fallback, _) =
            fake_relay(StatusCode::UPGRADE_REQUIRED, Duration::from_millis(300)).await?;
        let map: RelayMap = [
            RelayConfig::new(relay.url.clone(), None).with_auth_token(TOKEN),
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
        // the relay left is timed over HTTPS alone, as every relay of a
        // companion is, and taken as the new home
        let mut statuses = endpoint.home_relay_status();
        tokio::time::timeout(Duration::from_secs(30), async {
            while !statuses
                .get()
                .iter()
                .any(|status| status.url() == fallback.url())
            {
                if statuses.updated().await.is_err() {
                    break;
                }
            }
        })
        .await?;
        let homes: Vec<_> = statuses.get().iter().map(|s| s.url().clone()).collect();
        assert_eq!(homes, vec![fallback.url().clone()]);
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
        let (relay, _) = fake_relay(StatusCode::UPGRADE_REQUIRED, Duration::ZERO).await?;
        assert_eq!(relay.admission().await, Admission::Admitted);

        let (relay, _) = fake_relay(StatusCode::FORBIDDEN, Duration::ZERO).await?;
        assert_eq!(relay.admission().await, Admission::Refused(403));

        Ok(())
    }
}

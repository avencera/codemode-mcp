//! Admin API for the local CLI, served on its own loopback listener
//!
//! `tailscale serve` proxies phone traffic from 127.0.0.1 to the main
//! listener, so a peer check there would let the tailnet in. The admin
//! routes live on a separate listener that the proxy never targets, and
//! still check the socket peer (never the `Host` header) and refuse
//! anything that looks proxied

use std::{
    io::Write,
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Query, Request, State},
    http::HeaderMap,
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hmac::{KeyInit, Mac};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    app::App,
    approvals::{AdminAction, AdminRequest, Approvals, Verdict, Waiting, confirmation_code},
    companion::{self, CompanionFailure, Ticket},
    config::Config,
    gateway::{Gateway, WarmResult},
    host::is_direct_local,
    notify::{Notification, Priority},
    oauth::{Callback, LoginStatus, OAuthError},
    passkeys::{PasskeyError, Passkeys},
    secrets::{self, write::Append},
    upstream::UpstreamStatus,
    web,
};

#[derive(Clone)]
struct AdminState {
    passkeys: Arc<Passkeys>,
    approvals: Arc<Approvals>,
    gateway: Arc<Gateway>,
    config: Arc<Config>,
    public_base: String,
    /// What the invite routes require; `None` when the token file could not
    /// be set up, and then they refuse
    owner: Option<Arc<Owner>>,
    /// The spokes this machine answers, unless it is a spoke
    hub: Option<Arc<crate::hub::server::Hub>>,
}

/// One trusted spoke in the answer of `POST /admin/spokes/list`
#[derive(Debug, Serialize, Deserialize)]
pub struct SpokeEntry {
    /// The spoke's id
    pub id: String,
    /// Its host name
    pub name: String,
    /// The codemode-mcp version it last reported
    pub version: Option<String>,
    /// When the owner trusted it, ms since the epoch
    pub trusted_ms: i64,
    /// When it last registered, ms since the epoch
    pub last_seen_ms: Option<i64>,
    /// The tailnet address it last registered from
    pub address: Option<String>,
}

impl From<crate::store::spokes::StoredSpoke> for SpokeEntry {
    fn from(spoke: crate::store::spokes::StoredSpoke) -> Self {
        Self {
            id: spoke.id,
            name: spoke.name,
            version: spoke.version,
            trusted_ms: spoke.trusted_ms,
            last_seen_ms: spoke.last_seen_ms,
            address: spoke.address,
        }
    }
}

/// Answer of `POST /admin/spokes/list`
#[derive(Debug, Serialize, Deserialize)]
pub struct SpokesResponse {
    /// Every trusted spoke, oldest first
    pub spokes: Vec<SpokeEntry>,
}

/// Body of `POST /admin/spokes/remove`
#[derive(Debug, Serialize, Deserialize)]
pub struct RemoveSpokeRequest {
    /// The spoke's id or name
    pub spoke: String,
}

/// Answer of `POST /admin/spokes/remove`
#[derive(Debug, Serialize, Deserialize)]
pub struct RemoveSpokeResponse {
    /// The spoke no longer trusted
    pub removed: SpokeEntry,
}

/// File in the state directory holding the token the invite routes require
pub const OWNER_TOKEN_FILE: &str = "admin.token";

/// Header carrying a request's owner proof, `<server nonce>:<hex HMAC>`
pub const OWNER_PROOF_HEADER: &str = "x-codemode-owner-proof";

/// How long a challenge's nonce can be used
const CHALLENGE_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60);
/// Most nonces outstanding at once; the oldest goes first
const MAX_CHALLENGES: usize = 64;
/// Longest client nonce accepted
const MAX_NONCE_CHARS: usize = 128;

/// Body of `POST /admin/owner/challenge`
#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequest {
    /// Random text the daemon must prove it can answer
    pub client_nonce: String,
}

/// Answer of `POST /admin/owner/challenge`
#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeResponse {
    /// Single-use nonce for one owner request
    pub server_nonce: String,
    /// [`daemon_proof`] of both nonces
    pub proof: String,
}

/// The daemon's proof that it holds the owner token, so the CLI never
/// trusts another program that took the admin port while the daemon was down
pub fn daemon_proof(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    owner_mac(token, &["daemon", client_nonce, server_nonce])
        .map(|mac| hex::encode(mac.finalize().into_bytes()))
        .unwrap_or_default()
}

/// Whether `proof` is [`daemon_proof`] of the nonces, compared in constant
/// time
pub fn daemon_proof_matches(
    token: &str,
    client_nonce: &str,
    server_nonce: &str,
    proof: &str,
) -> bool {
    proof_matches(token, &["daemon", client_nonce, server_nonce], proof)
}

/// A request's proof that its sender holds the owner token, bound to one
/// server nonce and the route, so the token itself never crosses the socket
/// and a proof cannot be replayed
pub fn request_proof(token: &str, server_nonce: &str, path: &str) -> String {
    owner_mac(token, &["request", server_nonce, path])
        .map(|mac| hex::encode(mac.finalize().into_bytes()))
        .unwrap_or_default()
}

/// HMAC-SHA256 under `token` of `parts`, each ended by a NUL so no two
/// lists of parts read the same
fn owner_mac(token: &str, parts: &[&str]) -> Option<hmac::Hmac<sha2::Sha256>> {
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(token.as_bytes()).ok()?;
    mac.update(b"codemode-mcp owner\0");
    for part in parts {
        mac.update(part.as_bytes());
        mac.update(b"\0");
    }

    Some(mac)
}

fn proof_matches(token: &str, parts: &[&str], proof: &str) -> bool {
    let Ok(proof) = hex::decode(proof) else {
        return false;
    };

    // verify_slice compares in constant time
    owner_mac(token, parts).is_some_and(|mac| mac.verify_slice(&proof).is_ok())
}

/// The owner token and the challenges handed out for it
struct Owner {
    token: String,
    nonces: std::sync::Mutex<Vec<(String, std::time::Instant)>>,
}

impl Owner {
    fn challenge(&self, client_nonce: &str) -> ChallengeResponse {
        let server_nonce = hex::encode(rand::random::<[u8; 16]>());
        let mut nonces = self
            .nonces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        nonces.retain(|(_, issued)| issued.elapsed() < CHALLENGE_LIFETIME);
        if nonces.len() >= MAX_CHALLENGES {
            nonces.remove(0);
        }
        nonces.push((server_nonce.clone(), std::time::Instant::now()));

        ChallengeResponse {
            proof: daemon_proof(&self.token, client_nonce, &server_nonce),
            server_nonce,
        }
    }

    /// Whether `header` proves the owner sent this request to `path`; its
    /// nonce is used up either way
    fn verify(&self, header: &str, path: &str) -> bool {
        let Some((server_nonce, proof)) = header.split_once(':') else {
            return false;
        };
        let issued = {
            let mut nonces = self
                .nonces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let found = nonces.iter().position(|(nonce, _)| nonce == server_nonce);
            found.map(|index| nonces.remove(index).1)
        };

        issued.is_some_and(|issued| issued.elapsed() < CHALLENGE_LIFETIME)
            && proof_matches(&self.token, &["request", server_nonce, path], proof)
    }
}

/// The token in `state_dir`, created when missing
///
/// The admin listener only checks that a caller is on this Mac, which any
/// account is. An invite adds a source of secret values, so its routes also
/// need this token, which only the owner's account can read (mode 0600)
pub fn owner_token(state_dir: &std::path::Path) -> std::io::Result<String> {
    let path = state_dir.join(OWNER_TOKEN_FILE);
    match std::fs::read_to_string(&path) {
        Ok(token) => {
            // a copy restored with wider permissions is narrowed again
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;

            return Ok(token.trim().to_owned());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let token = hex::encode(rand::random::<[u8; 32]>());
    // written whole beside it, then linked into place: two daemons starting
    // together keep one token, and neither reads a half-written file
    let temp = state_dir.join(format!(
        ".{OWNER_TOKEN_FILE}.{}",
        hex::encode(rand::random::<[u8; 8]>())
    ));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut file| file.write_all(token.as_bytes()))
        .and_then(|()| std::fs::hard_link(&temp, &path));
    let _ = std::fs::remove_file(&temp);
    match written {
        Ok(()) => Ok(token),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(std::fs::read_to_string(&path)?.trim().to_owned())
        }
        Err(error) => Err(error),
    }
}

impl AdminState {
    /// The refusal for a request to `path` without a valid owner proof
    fn not_owner(&self, headers: &HeaderMap, path: &str) -> Option<Response> {
        let Some(owner) = &self.owner else {
            return Some(error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the daemon could not set up its owner token; see its log",
            ));
        };
        let proof = headers
            .get(OWNER_PROOF_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !owner.verify(proof, path) {
            return Some(error(
                StatusCode::FORBIDDEN,
                "this needs a proof made with the owner token in the daemon's state directory; \
                 run the CLI as the user that runs the daemon",
            ));
        }

        None
    }
}

/// Hands out a single-use nonce for an owner request, with the daemon's
/// proof that it holds the token
async fn owner_challenge(
    State(state): State<AdminState>,
    Json(request): Json<ChallengeRequest>,
) -> Response {
    let Some(owner) = &state.owner else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the daemon could not set up its owner token; see its log",
        );
    };
    let nonce = &request.client_nonce;
    if nonce.is_empty() || nonce.len() > MAX_NONCE_CHARS {
        return error(
            StatusCode::BAD_REQUEST,
            "client_nonce must be 1 to 128 characters",
        );
    }

    Json(owner.challenge(nonce)).into_response()
}

/// Body of `POST /admin/enroll`
#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Label the new passkey gets, shown on the approval page
    pub label: String,
}

/// Answer of `POST /admin/enroll`
#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// One-time enrollment page
    pub url: String,
    /// Page where an existing passkey approves the enrollment; `None` for
    /// the first passkey, whose link works at once
    pub approval_url: Option<String>,
    /// Code repeated on the approval page and in the notification
    pub code: Option<String>,
    /// Whether a notification went out
    pub notified: bool,
}

/// Body of `POST /admin/passkey/remove`
#[derive(Debug, Serialize, Deserialize)]
pub struct RemoveRequest {
    /// Id from `passkey list`
    pub id: i64,
}

/// Answer of `POST /admin/passkey/remove`
#[derive(Debug, Serialize, Deserialize)]
pub struct RemoveResponse {
    /// Label of the passkey that will be removed
    pub label: String,
    /// Page where an existing passkey approves the removal
    pub approval_url: String,
    /// Code repeated on the approval page and in the notification
    pub code: String,
    /// Whether a notification went out
    pub notified: bool,
}

/// Body of the `POST /admin/oauth/*` requests that name a server
#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthServerRequest {
    /// Server name from the config
    pub server: String,
}

/// Answer of `POST /admin/oauth/login`
#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthLoginResponse {
    /// Page to open in a browser on this Mac
    pub authorization_url: String,
}

/// One server in the answer of `POST /admin/oauth/status`
#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthStatusEntry {
    /// Stored login
    #[serde(flatten)]
    pub login: LoginStatus,
    /// Connection state of the upstream
    pub state: String,
}

/// Answer of `POST /admin/oauth/status`
#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthStatusResponse {
    /// Every `oauth = true` server
    pub servers: Vec<OAuthStatusEntry>,
}

/// Answer of `POST /admin/oauth/logout`
#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthLogoutResponse {
    /// Whether a login was stored
    pub removed: bool,
}

/// Body of `POST /admin/warm`
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct WarmRequest {
    /// Only this server; every server with warm calls when absent
    pub server: Option<String>,
}

/// Answer of `POST /admin/warm`
#[derive(Debug, Serialize, Deserialize)]
pub struct WarmResponse {
    /// One entry per call made
    pub results: Vec<WarmResult>,
}

/// Answer of `POST /admin/companion/invite`
#[derive(Debug, Serialize, Deserialize)]
pub struct InviteResponse {
    /// This gateway's endpoint id
    pub gateway: EndpointId,
    /// Short host name of this Mac
    pub gateway_name: String,
    /// Sorted, deduplicated references in the configured servers' `headers`
    /// and `env`
    pub references: Vec<String>,
}

impl InviteResponse {
    /// The ticket that carries this answer to the companion Mac
    pub fn ticket(self) -> Ticket {
        Ticket {
            gateway: self.gateway,
            gateway_name: self.gateway_name,
            references: self.references,
        }
    }
}

/// Body of `POST /admin/companion/invite/open`
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct InviteOpenRequest {
    /// Seconds the invite stays open; at most ten minutes, the default
    #[serde(default)]
    pub valid_secs: Option<u64>,
}

/// Answer of `POST /admin/companion/invite/open`
#[derive(Debug, Serialize, Deserialize)]
pub struct InviteOpenResponse {
    /// Names the invite to `POST /admin/companion/invite/status`
    pub invite: String,
    /// The `cmcp2` ticket the other Mac pairs with
    pub ticket: String,
    /// Short host name of this Mac
    pub gateway_name: String,
    /// Seconds the invite stays open
    pub valid_secs: u64,
}

/// Body of `POST /admin/companion/invite/status`
#[derive(Debug, Serialize, Deserialize)]
pub struct InviteStatusRequest {
    /// From [`InviteOpenResponse::invite`]
    pub invite: String,
}

/// One listed companion or phone in the answer of `POST /admin/companion/list`
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceEntry {
    /// Name from `secrets.companions` or `secrets.phones`
    pub name: String,
    /// `mac` or `phone`
    pub kind: String,
    /// Its iroh endpoint id
    pub id: EndpointId,
    /// Short digest of what its trust record covers, as the Touch ID prompt
    /// that trusts it shows
    pub fingerprint: String,
    /// Whether the gateway uses it; an untrusted one waits for
    /// `codemode-mcp companion trust <name>`
    pub trusted: bool,
}

/// Answer of `POST /admin/companion/list`
#[derive(Debug, Serialize, Deserialize)]
pub struct CompanionListResponse {
    /// Trusted devices first, in configuration order
    pub devices: Vec<DeviceEntry>,
}

/// Body of `POST /admin/companion/trust`
#[derive(Debug, Serialize, Deserialize)]
pub struct CompanionTrustRequest {
    /// The listed device to trust, by name
    pub name: String,
}

/// Answer of `POST /admin/companion/trust`
#[derive(Debug, Serialize, Deserialize)]
pub struct CompanionTrustResponse {
    /// The device now trusted and in use
    pub device: DeviceEntry,
}

impl From<companion::ListedDevice> for DeviceEntry {
    fn from(listed: companion::ListedDevice) -> Self {
        Self {
            name: listed.device.name().to_owned(),
            kind: listed.device.kind().to_owned(),
            id: listed.device.id(),
            fingerprint: listed.device.fingerprint(),
            trusted: listed.trusted,
        }
    }
}

/// Body of `POST /admin/companion/check`, which asks every companion and phone
#[derive(Debug, Serialize, Deserialize)]
pub struct CompanionCheckRequest {
    /// The reference to ask the companions for
    pub reference: String,
}

/// Body of `POST /admin/companion/check/one`
///
/// A route of its own rather than a field on [`CompanionCheckRequest`]: a
/// daemon from before it answers 404 instead of ignoring the name and asking
/// every device
#[derive(Debug, Serialize, Deserialize)]
pub struct CompanionCheckOneRequest {
    /// The reference to ask for
    pub reference: String,
    /// The companion or phone to ask, by its name in `secrets.companions` or
    /// `secrets.phones`
    pub companion: String,
}

/// What one companion did with a check; never the value
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompanionCheckResult {
    /// The companion read it
    Ok {
        /// Length of the value in bytes
        bytes: usize,
    },
    /// The companion did not
    Error {
        /// Why, from the companion or the connection
        message: String,
    },
}

/// One companion in the answer of `POST /admin/companion/check`
#[derive(Debug, Serialize, Deserialize)]
pub struct CompanionCheckEntry {
    /// Name from `secrets.companions`
    pub name: String,
    /// How it answered
    pub result: CompanionCheckResult,
}

/// Answer of `POST /admin/companion/check`
#[derive(Debug, Serialize, Deserialize)]
pub struct CompanionCheckResponse {
    /// One entry per configured companion
    pub companions: Vec<CompanionCheckEntry>,
}

/// Body of `POST /admin/op/read`: values a program on this Mac asks for,
/// approved on this Mac, a companion Mac or a phone
#[derive(Debug, Serialize, Deserialize)]
pub struct OpReadRequest {
    /// What to read, in order
    pub targets: Vec<companion::ProgramTarget>,
    /// Why, shown quoted in every prompt
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Where the values go, such as the file `op inject` writes; shown in
    /// every prompt
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// How long the daemon may hand the same values out again without
    /// asking; said in every prompt
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_secs: Option<u64>,
}

/// Answer of `POST /admin/op/read`
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpReadResponse {
    /// One value per target, in order
    Values {
        /// `this Mac`, or the companion or phone that answered
        source: String,
        /// The values, each a string when it is text and otherwise
        /// `{"base64": "..."}`
        values: Vec<companion::ProgramValue>,
    },
    /// A Mac searched for the one description instead and nothing was
    /// read; the program asks again with the reference it picks
    Found {
        /// The Mac that searched
        source: String,
        /// The items, best first
        items: Vec<companion::FoundItem>,
        /// How many more matched but were left out
        more: usize,
    },
    /// The request was refused before anyone was asked
    Invalid {
        /// Why
        message: String,
    },
    /// The owner said no
    Denied {
        /// Where
        message: String,
    },
    /// No device sent the values
    Failed {
        /// Each device's reason
        message: String,
    },
}

impl std::fmt::Debug for OpReadResponse {
    // the values stay out of logs
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Values { source, values } => formatter
                .debug_struct("Values")
                .field("source", source)
                .field("values", &values.len())
                .finish(),
            Self::Found {
                source,
                items,
                more,
            } => formatter
                .debug_struct("Found")
                .field("source", source)
                .field("items", items)
                .field("more", more)
                .finish(),
            Self::Invalid { message } => formatter.debug_tuple("Invalid").field(message).finish(),
            Self::Denied { message } => formatter.debug_tuple("Denied").field(message).finish(),
            Self::Failed { message } => formatter.debug_tuple("Failed").field(message).finish(),
        }
    }
}

/// Body of `POST /admin/op/find`: items a program on this Mac looks for,
/// approved on this Mac or a companion Mac
#[derive(Debug, Serialize, Deserialize)]
pub struct OpFindRequest {
    /// Words to look for in item titles, vaults, tags and categories
    pub query: String,
    /// Why, shown quoted in every prompt
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Answer of `POST /admin/op/find`; never holds a value
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpFindResponse {
    /// The items that matched, best first
    Found {
        /// `this Mac`, or the companion that answered
        source: String,
        /// The items
        items: Vec<companion::FoundItem>,
        /// How many more matched but were left out
        more: usize,
    },
    /// The request was refused before anyone was asked
    Invalid {
        /// Why
        message: String,
    },
    /// The owner said no
    Denied {
        /// Where
        message: String,
    },
    /// No Mac searched
    Failed {
        /// Each Mac's reason
        message: String,
    },
}

/// Body of `POST /admin/op/write`: values a program hands back to
/// 1Password, written on this Mac or a companion Mac once the owner
/// approves, or on a spoke, on the hub
#[derive(Debug, Serialize, Deserialize)]
pub struct OpWriteRequest {
    /// Each `op://vault/item/[section/]field` reference and the text it is
    /// set to
    pub values: Vec<companion::WriteValue>,
    /// Why, shown quoted in every prompt; required
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Ask only this companion Mac
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion: Option<String>,
}

/// Body of `POST /admin/op/append`: text a program adds to the end of a text
/// field in 1Password, on this Mac once the owner approves
///
/// A route of its own rather than a flag on [`OpWriteRequest`]: a daemon from
/// before it would ignore the flag and replace the field
#[derive(Serialize, Deserialize)]
pub struct OpAppendRequest {
    /// The `op://vault/item/[section/]field` reference
    pub reference: String,
    /// The text to add
    pub text: String,
    /// Why, shown quoted in the prompt; required
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Answer of `POST /admin/op/write` and `POST /admin/op/append`; names
/// references, never values
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpWriteResponse {
    /// Every value is stored
    Written {
        /// `this Mac`, or the companion that wrote them
        source: String,
        /// One entry per reference, in the order given
        written: Vec<companion::WrittenReference>,
    },
    /// The request was refused before anyone was asked
    Invalid {
        /// Why
        message: String,
    },
    /// The owner said no; nothing was written
    Denied {
        /// Where
        message: String,
    },
    /// Nothing was written, or, as the message says, only part of it
    Failed {
        /// Each Mac's reason
        message: String,
    },
    /// The values may have been written; check the items
    Unconfirmed {
        /// What went wrong
        message: String,
    },
}

/// Answer of `POST /admin/secrets/forget`
#[derive(Debug, Serialize, Deserialize)]
pub struct ForgetSecretsResponse {
    /// How many values the daemon held
    pub forgotten: usize,
}

/// Body of `POST /admin/companion/create`
#[derive(Serialize, Deserialize)]
pub struct CompanionCreateRequest {
    /// The companion to ask; unset, the only one listed
    #[serde(default)]
    pub companion: Option<String>,
    /// The item and its value
    #[serde(flatten)]
    pub item: companion::NewItem,
}

impl std::fmt::Debug for CompanionCreateRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompanionCreateRequest")
            .field("companion", &self.companion)
            .field("item", &self.item)
            .finish()
    }
}

/// Answer of `POST /admin/companion/create`; never the value
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompanionCreateResponse {
    /// The companion created the item
    Created {
        /// Companion name
        companion: String,
        /// 1Password's id for the new item
        id: String,
        /// `op://vault/title/field` for the value
        reference: String,
    },
    /// Nothing was created
    Refused {
        /// Why, in the companion's words or the connection's
        message: String,
    },
    /// No answer came, so the item may or may not exist
    Unconfirmed {
        /// What went wrong
        message: String,
    },
}

/// Admin routes; serve them with connect info so the peer can be checked
pub fn router(app: &App) -> Router {
    let state = AdminState {
        passkeys: Arc::clone(app.passkeys()),
        approvals: Arc::clone(app.approvals()),
        gateway: Arc::clone(app.gateway()),
        config: Arc::clone(app.config()),
        public_base: app.config().public_base(),
        hub: app.hub().cloned(),
        owner: match owner_token(app.state_dir()) {
            Ok(token) => Some(Arc::new(Owner {
                token,
                nonces: std::sync::Mutex::default(),
            })),
            Err(failure) => {
                tracing::error!(error = %failure, "could not set up the owner token");

                None
            }
        },
    };

    Router::new()
        .route("/admin/enroll", post(enroll))
        .route("/admin/passkey/remove", post(remove_passkey))
        .route("/admin/warm", post(warm))
        .route("/admin/owner/challenge", post(owner_challenge))
        .route("/admin/companion/invite", post(companion_invite))
        .route("/admin/companion/invite/open", post(companion_invite_open))
        .route(
            "/admin/companion/invite/status",
            post(companion_invite_status),
        )
        .route("/admin/companion/list", post(companion_list))
        .route("/admin/companion/trust", post(companion_trust))
        .route("/admin/companion/check", post(companion_check))
        .route("/admin/companion/check/one", post(companion_check_one))
        .route("/admin/companion/create", post(companion_create))
        .route("/admin/op/read", post(op_read))
        .route("/admin/op/find", post(op_find))
        .route("/admin/op/write", post(op_write))
        .route("/admin/op/append", post(op_append))
        .route("/admin/secrets/forget", post(forget_secrets))
        .route("/admin/oauth/login", post(oauth_login))
        .route("/admin/oauth/status", post(oauth_status))
        .route("/admin/oauth/logout", post(oauth_logout))
        .route("/admin/spokes/list", post(spokes_list))
        .route("/admin/spokes/remove", post(spokes_remove))
        // the browser on this Mac lands here after signing in; the CSRF
        // state must match a login started through `/admin/oauth/login`
        .route("/oauth/callback/{server}", get(oauth_callback))
        .with_state(state)
        .layer(middleware::from_fn(loopback_only))
}

/// Refuses peers that are not loopback and requests that were proxied; a
/// router served without connect info rejects every request
async fn loopback_only(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    // a loopback Host blocks DNS rebinding from a page in a local browser
    let host_ok = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_none_or(is_loopback_host);
    if !is_direct_local(Some(peer), request.headers()) || !host_ok {
        return (
            StatusCode::FORBIDDEN,
            "forbidden: admin API is loopback-only",
        )
            .into_response();
    }

    next.run(request).await
}

/// `localhost`, `127.0.0.1` or `[::1]`, with or without a port
fn is_loopback_host(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(address, _)| address),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };

    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn passkey_failure(failure: &PasskeyError) -> Response {
    match failure {
        PasskeyError::Label => error(StatusCode::BAD_REQUEST, &failure.to_string()),
        _ => {
            tracing::warn!(error = %failure, "admin passkey request failed");

            error(StatusCode::INTERNAL_SERVER_ERROR, "passkey storage failed")
        }
    }
}

/// Creates an enrollment link; every request is announced on the phone,
/// and once a passkey exists the link also needs that passkey's approval
async fn enroll(State(state): State<AdminState>, Json(request): Json<EnrollRequest>) -> Response {
    let created = match state.passkeys.create_enrollment(&request.label) {
        Ok(created) => created,
        Err(failure) => return passkey_failure(&failure),
    };
    let label = request.label.trim().to_owned();
    let url = format!("{}/enroll/{}", state.public_base, created.token);

    if !created.needs_approval {
        // the link is a capability, so it never goes into the notification
        state.approvals.announce(Notification {
            title: format!("codemode: first passkey \"{label}\" is being enrolled"),
            message: "An enrollment link was created on the Mac. If this was not you, \
                      check the Mac before anyone uses it."
                .to_owned(),
            click: None,
            priority: Priority::Urgent,
            tag: "warning",
        });

        return Json(EnrollResponse {
            url,
            approval_url: None,
            code: None,
            notified: state.approvals.can_notify(),
        })
        .into_response();
    }

    let code = confirmation_code();
    let mut details = Map::new();
    details.insert("label".to_owned(), Value::String(label.clone()));
    let action = AdminAction::EnrollPasskey {
        enrollment_hash: created.hash,
    };
    let waiting = state.approvals.request_admin(AdminRequest {
        action: action.clone(),
        title: format!("Enroll a new passkey named \"{label}\""),
        details,
        code: code.clone(),
    });
    let approval_url = waiting.url().to_owned();
    attach_action(Arc::clone(&state.passkeys), waiting, action);

    Json(EnrollResponse {
        url,
        approval_url: Some(approval_url),
        code: Some(code),
        notified: state.approvals.can_notify(),
    })
    .into_response()
}

/// Refusal for removing the only passkey
const LAST_PASSKEY: &str = "cannot remove the last passkey; enroll a replacement first \
                            (`codemode-mcp passkey enroll --label NAME`), then remove this one";

/// Asks an existing passkey to approve removing one; the passkey is removed
/// only once approved, and never the last one
async fn remove_passkey(
    State(state): State<AdminState>,
    Json(request): Json<RemoveRequest>,
) -> Response {
    let passkey = match state.passkeys.store().passkey(request.id) {
        Ok(Some(passkey)) => passkey,
        Ok(None) => {
            return error(
                StatusCode::NOT_FOUND,
                &format!("no passkey with id {}", request.id),
            );
        }
        Err(failure) => return passkey_failure(&PasskeyError::Store(failure)),
    };

    // with no passkey left, first enrollment would reopen to any local caller
    match state.passkeys.store().passkey_count() {
        Ok(count) if count <= 1 => return error(StatusCode::CONFLICT, LAST_PASSKEY),
        Ok(_) => {}
        Err(failure) => return passkey_failure(&PasskeyError::Store(failure)),
    }

    let label = passkey.label;
    let code = confirmation_code();
    let mut details = Map::new();
    details.insert("id".to_owned(), json!(request.id));
    details.insert("label".to_owned(), Value::String(label.clone()));
    let action = AdminAction::RemovePasskey {
        id: request.id,
        created_ms: passkey.created_ms,
    };
    let waiting = state.approvals.request_admin(AdminRequest {
        action: action.clone(),
        title: format!("Remove the passkey named \"{label}\""),
        details,
        code: code.clone(),
    });
    let approval_url = waiting.url().to_owned();
    attach_action(Arc::clone(&state.passkeys), waiting, action);

    Json(RemoveResponse {
        label,
        approval_url,
        code,
        notified: state.approvals.can_notify(),
    })
    .into_response()
}

/// Carries out `action` once the request's wait ends, then records that it is
/// done; used for new requests and for those restored after a restart
pub fn attach_action(passkeys: Arc<Passkeys>, waiting: Waiting, action: AdminAction) {
    tokio::spawn(async move {
        let request = waiting.id().to_owned();
        let verdict = waiting.decision().await;
        perform(&passkeys, &action, &verdict);

        if let Err(failure) = passkeys.store().complete_action(&request) {
            tracing::warn!(error = %failure, "could not record a finished admin action");
        }
    });
}

fn perform(passkeys: &Passkeys, action: &AdminAction, verdict: &Verdict) {
    match (action, verdict) {
        (AdminAction::EnrollPasskey { enrollment_hash }, Verdict::Approved { .. }) => {
            passkeys.approve_enrollment(enrollment_hash);
        }
        (AdminAction::EnrollPasskey { enrollment_hash }, Verdict::Denied { .. }) => {
            passkeys.drop_enrollment(enrollment_hash);
        }
        (AdminAction::RemovePasskey { id, created_ms }, Verdict::Approved { .. }) => {
            // another removal may have been approved while this one waited
            if !matches!(passkeys.store().passkey_count(), Ok(count) if count > 1) {
                tracing::warn!(id, "refused to remove the last passkey");

                return;
            }

            // the enrollment time pins the row, in case its id was reused
            match passkeys.store().remove_passkey(*id, *created_ms) {
                Ok(true) => tracing::info!(id, "passkey removed after approval"),
                Ok(false) => tracing::info!(id, "passkey was already gone"),
                Err(failure) => tracing::warn!(id, error = %failure, "passkey removal failed"),
            }
        }
        (AdminAction::RemovePasskey { .. }, Verdict::Denied { .. }) => {}
        // the hub carries these out; see `hub::server::Hub::attach_trust`
        (AdminAction::TrustSpoke { .. }, _) => {}
    }
}

fn oauth_failure(failure: &OAuthError) -> Response {
    let status = match failure {
        OAuthError::UnknownServer(_) | OAuthError::NotOAuth(_) => StatusCode::NOT_FOUND,
        OAuthError::UnknownFlow | OAuthError::Refused(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::BAD_GATEWAY,
    };

    error(status, &failure.to_string())
}

async fn oauth_login(
    State(state): State<AdminState>,
    Json(request): Json<OAuthServerRequest>,
) -> Response {
    let started = tokio::time::timeout(
        web::oauth::OAUTH_TIMEOUT,
        state.gateway.oauth().start_login(&request.server),
    )
    .await
    .unwrap_or(Err(OAuthError::TimedOut));
    match started {
        Ok(authorization_url) => Json(OAuthLoginResponse { authorization_url }).into_response(),
        Err(failure) => {
            tracing::warn!(server = %request.server, error = %failure, "oauth login failed to start");

            oauth_failure(&failure)
        }
    }
}

async fn oauth_status(State(state): State<AdminState>) -> Response {
    let logins = match state.gateway.oauth().status() {
        Ok(logins) => logins,
        Err(failure) => return oauth_failure(&failure),
    };
    let report = state.gateway.report();
    let servers = logins
        .into_iter()
        .map(|login| {
            let state = report
                .iter()
                .find(|upstream| upstream.name == login.server)
                .map_or(UpstreamStatus::Connecting.state(), |upstream| {
                    upstream.status.state()
                })
                .to_owned();

            OAuthStatusEntry { login, state }
        })
        .collect();

    Json(OAuthStatusResponse { servers }).into_response()
}

async fn oauth_logout(
    State(state): State<AdminState>,
    Json(request): Json<OAuthServerRequest>,
) -> Response {
    match state.gateway.oauth().logout(&request.server) {
        Ok(removed) => {
            state.gateway.reconnect(&request.server);

            Json(OAuthLogoutResponse { removed }).into_response()
        }
        Err(failure) => oauth_failure(&failure),
    }
}

async fn oauth_callback(
    State(state): State<AdminState>,
    Path(server): Path<String>,
    Query(callback): Query<Callback>,
) -> Response {
    web::oauth::finish(&state.gateway, &server, &callback).await
}

async fn warm(State(state): State<AdminState>, Json(request): Json<WarmRequest>) -> Response {
    match state.gateway.warm(request.server.as_deref()).await {
        Ok(results) => Json(WarmResponse { results }).into_response(),
        Err(message) => error(StatusCode::BAD_REQUEST, &message),
    }
}

/// This gateway's id and the references its servers use, in `headers`,
/// `env`, `url` and OAuth `client_secret`, for a companion Mac to pair with
async fn companion_invite(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    // the ticket lists every reference the servers use
    if let Some(refused) = state.not_owner(&headers, "/admin/companion/invite") {
        return refused;
    }
    let gateway = match state.gateway.companions().id().await {
        Ok(id) => id,
        Err(failure) => {
            tracing::warn!(error = %failure, "could not load the gateway identity");

            return error(StatusCode::INTERNAL_SERVER_ERROR, &failure.to_string());
        }
    };

    Json(InviteResponse {
        gateway,
        gateway_name: companion::short_hostname(),
        references: config_references(&state.config),
    })
    .into_response()
}

/// Opens an invite that one Mac can register with over iroh
async fn companion_invite_open(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<InviteOpenRequest>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/companion/invite/open") {
        return refused;
    }
    let lifetime = request.valid_secs.map_or(
        companion::MAX_INVITE_LIFETIME,
        std::time::Duration::from_secs,
    );
    if lifetime.is_zero() || lifetime > companion::MAX_INVITE_LIFETIME {
        return error(
            StatusCode::BAD_REQUEST,
            &format!(
                "valid_secs must be 1 to {}",
                companion::MAX_INVITE_LIFETIME.as_secs()
            ),
        );
    }
    let gateway_name = companion::short_hostname();
    let opened = state
        .gateway
        .companions()
        .open_invite(
            gateway_name.clone(),
            config_references(&state.config),
            lifetime,
        )
        .await;

    match opened {
        Ok(opened) => Json(InviteOpenResponse {
            invite: opened.id,
            ticket: opened.ticket.encode(),
            gateway_name,
            valid_secs: opened.lifetime.as_secs(),
        })
        .into_response(),
        Err(failure @ CompanionFailure::NotApproved(_)) => {
            tracing::warn!(error = %failure, "an invite was not approved");

            error(StatusCode::FORBIDDEN, &failure.to_string())
        }
        Err(failure) => {
            tracing::warn!(error = %failure, "could not open an invite");

            error(StatusCode::INTERNAL_SERVER_ERROR, &failure.to_string())
        }
    }
}

/// The listed companions and phones and whether each is trusted, with any
/// the config file lists that the daemon has not met yet
const NOT_A_HUB: &str = "this machine is a spoke; list and remove spokes on its hub";

async fn spokes_list(State(state): State<AdminState>) -> Response {
    let Some(hub) = &state.hub else {
        return error(StatusCode::BAD_REQUEST, NOT_A_HUB);
    };
    let spokes = hub.spokes().into_iter().map(SpokeEntry::from).collect();

    Json(SpokesResponse { spokes }).into_response()
}

/// Stops trusting a spoke; it is asked about again only if it registers
/// again, which asks the owner anew
async fn spokes_remove(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<RemoveSpokeRequest>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/spokes/remove") {
        return refused;
    }
    let Some(hub) = &state.hub else {
        return error(StatusCode::BAD_REQUEST, NOT_A_HUB);
    };

    match hub.remove(&request.spoke) {
        Ok(removed) => Json(RemoveSpokeResponse {
            removed: removed.into(),
        })
        .into_response(),
        Err(message) => error(StatusCode::NOT_FOUND, &message),
    }
}

async fn companion_list(State(state): State<AdminState>) -> Response {
    let devices = state
        .gateway
        .companions()
        .devices_now()
        .into_iter()
        .map(DeviceEntry::from)
        .collect();

    Json(CompanionListResponse { devices }).into_response()
}

/// Trusts a listed device once the owner approves with Touch ID at this Mac,
/// and starts using it
async fn companion_trust(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<CompanionTrustRequest>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/companion/trust") {
        return refused;
    }

    match state.gateway.companions().trust_device(&request.name).await {
        Ok(device) => Json(CompanionTrustResponse {
            device: DeviceEntry::from(companion::ListedDevice {
                device,
                trusted: true,
            }),
        })
        .into_response(),
        Err(failure @ CompanionFailure::NotApproved(_)) => {
            tracing::warn!(error = %failure, device = %request.name, "trusting a device was not approved");

            error(StatusCode::FORBIDDEN, &failure.to_string())
        }
        Err(failure) => error(StatusCode::BAD_REQUEST, &failure.to_string()),
    }
}

async fn companion_invite_status(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<InviteStatusRequest>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/companion/invite/status") {
        return refused;
    }
    match state.gateway.companions().invite_status(&request.invite) {
        Some(status) => Json(status).into_response(),
        None => error(StatusCode::NOT_FOUND, "no such invite"),
    }
}

/// Sorted, deduplicated references in the servers' `headers`, `env`, `url`
/// and `client_secret`: what a companion is allowed to read
fn config_references(config: &Config) -> Vec<String> {
    let mut references = std::collections::BTreeSet::new();
    for server in config.servers.values() {
        let values = server.headers.values().chain(server.env.values());
        for value in values
            .chain(server.client_secret.as_ref())
            .chain(server.url.as_ref())
        {
            // validated at load, so a malformed value cannot be here
            for reference in secrets::references(value).unwrap_or_default() {
                references.insert(reference.to_owned());
            }
        }
    }

    references.into_iter().collect()
}

/// Asks a companion Mac to create one item; the value is passed on and
/// kept nowhere
async fn companion_create(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<CompanionCreateRequest>,
) -> Response {
    // the body holds a secret and the route writes to 1Password
    if let Some(refused) = state.not_owner(&headers, "/admin/companion/create") {
        return refused;
    }

    // refused here too, so a bad name never reaches a companion's prompt
    if let Err(message) = crate::secrets::check_new_item(&request.item) {
        return Json(CompanionCreateResponse::Refused { message }).into_response();
    }

    let answer = state
        .gateway
        .companions()
        .create(request.companion.as_deref(), &request.item)
        .await;

    Json(match answer {
        Ok((companion, created)) => CompanionCreateResponse::Created {
            companion,
            id: created.id,
            reference: created.reference,
        },
        Err(CompanionFailure::Refused { message, .. }) => {
            CompanionCreateResponse::Refused { message }
        }
        Err(failure @ CompanionFailure::CreateUnconfirmed { .. }) => {
            CompanionCreateResponse::Unconfirmed {
                message: failure.to_string(),
            }
        }
        Err(failure) => CompanionCreateResponse::Refused {
            message: failure.to_string(),
        },
    })
    .into_response()
}

/// Forgets the values read for the config, so a restart reads them again
/// instead of carrying them over, as after rotating a key; owner only, since
/// it makes the next start ask the owner
async fn forget_secrets(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/secrets/forget") {
        return refused;
    }
    let forgotten = state.gateway.secrets().onepassword.forget().await;

    Json(ForgetSecretsResponse { forgotten }).into_response()
}

/// Reads values for a program on this Mac, such as `codemode-mcp op inject`
///
/// The answer holds the values, so the route needs the owner proof: only the
/// user that runs the daemon may ask, and each read still waits for that
/// owner's approval on a device
async fn op_read(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<OpReadRequest>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/op/read") {
        return refused;
    }

    let answer = state
        .gateway
        .secrets()
        .onepassword
        .read_for_program(&companion::ProgramAsk {
            targets: request.targets,
            reason: request.reason,
            destination: request.destination,
            keep: request.keep_secs.map(std::time::Duration::from_secs),
            phones_only: false,
            keep_scope: None,
            sign_in: None,
        })
        .await;

    Json(op_read_response(answer)).into_response()
}

/// The answer of a program read, as `/admin/op/read` and a hub send it
pub fn op_read_response(
    answer: Result<companion::ProgramRead, companion::ProgramReadError>,
) -> OpReadResponse {
    match answer {
        Ok(companion::ProgramRead::Values(read)) => {
            tracing::info!(
                source = %read.source,
                values = read.values.len(),
                "program read answered"
            );

            OpReadResponse::Values {
                source: read.source,
                values: read.values,
            }
        }
        Ok(companion::ProgramRead::Found(found)) => {
            tracing::info!(
                source = %found.source,
                items = found.found.items.len(),
                "program read answered with a find"
            );

            OpReadResponse::Found {
                source: found.source,
                items: found.found.items,
                more: found.found.more,
            }
        }
        Err(failure) => {
            tracing::info!(%failure, "program read gave no values");
            let message = failure.to_string();
            match failure {
                companion::ProgramReadError::Invalid(_) => OpReadResponse::Invalid { message },
                companion::ProgramReadError::Denied(_) => OpReadResponse::Denied { message },
                companion::ProgramReadError::Failed(_) => OpReadResponse::Failed { message },
            }
        }
    }
}

impl OpReadResponse {
    /// The program read this answer carries, as a spoke hears its hub's
    pub fn into_program_read(self) -> Result<companion::ProgramRead, companion::ProgramReadError> {
        match self {
            Self::Values { source, values } => {
                Ok(companion::ProgramRead::Values(companion::ProgramValues {
                    source,
                    values,
                }))
            }
            Self::Found {
                source,
                items,
                more,
            } => Ok(companion::ProgramRead::Found(companion::ProgramFound {
                source,
                found: companion::Found { items, more },
            })),
            Self::Invalid { message } => Err(companion::ProgramReadError::Invalid(message)),
            Self::Denied { message } => Err(companion::ProgramReadError::Denied(message)),
            Self::Failed { message } => Err(companion::ProgramReadError::Failed(message)),
        }
    }
}

/// Writes values a program hands back, such as `codemode-mcp op write`
///
/// The body holds values and the route changes 1Password, so it needs the
/// owner proof; each write still waits for the owner's Touch ID on a Mac
async fn op_write(
    State(state): State<AdminState>,
    headers: HeaderMap,
    request: Result<Json<OpWriteRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/op/write") {
        return refused;
    }
    let Ok(Json(request)) = request else {
        return unreadable_write(request.err());
    };
    let ask = match write_ask(request, |reason| reason) {
        Ok(ask) => ask,
        Err(refused) => return Json(refused).into_response(),
    };
    let answer = state
        .gateway
        .secrets()
        .onepassword
        .write_for_program(&ask)
        .await;

    Json(op_write_response(answer)).into_response()
}

/// Appends text a program gives to a field, for `codemode-mcp op append`
///
/// Needs the owner proof as `/admin/op/write` does, and waits for the
/// owner's Touch ID on this Mac
async fn op_append(
    State(state): State<AdminState>,
    headers: HeaderMap,
    request: Result<Json<OpAppendRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/op/append") {
        return refused;
    }
    let invalid = |message: String| Json(OpWriteResponse::Invalid { message }).into_response();
    // the extractor's own message can quote part of the text
    let Ok(Json(request)) = request else {
        return invalid(
            "the append request is not a JSON object of a `reference`, a `text` and a `reason`"
                .to_owned(),
        );
    };
    let append = match Append::parse(&request.reference, &request.text) {
        Ok(append) => append,
        Err(message) => return invalid(message),
    };
    let Some(reason) = request.reason.filter(|reason| !reason.trim().is_empty()) else {
        return invalid("an append needs a reason, which the prompt shows".to_owned());
    };
    let answer = state
        .gateway
        .secrets()
        .onepassword
        .append_for_program(&append, &reason)
        .await;

    Json(op_write_response(answer)).into_response()
}

/// The answer to a write body that is not an [`OpWriteRequest`]
///
/// The extractor's own message can quote part of the body, which holds the
/// values, so only its status is kept
pub fn unreadable_write(rejection: Option<axum::extract::rejection::JsonRejection>) -> Response {
    let status = rejection.map_or(StatusCode::BAD_REQUEST, |rejection| rejection.status());

    (
        status,
        Json(OpWriteResponse::Invalid {
            message: "the write request is not a JSON object of `values` (each a `reference` \
                      and a text `value`), a `reason` and an optional `companion`"
                .to_owned(),
        }),
    )
        .into_response()
}

/// The write `request` asks for, checked before anyone is asked, with its
/// reason as `place_reason` makes it (a hub names the spoke in it)
pub fn write_ask(
    request: OpWriteRequest,
    place_reason: impl FnOnce(String) -> String,
) -> Result<companion::WriteAsk, OpWriteResponse> {
    let invalid = |message: String| OpWriteResponse::Invalid { message };
    let writes = crate::secrets::write::Writes::parse(&request.values).map_err(invalid)?;
    let Some(reason) = request.reason.filter(|reason| !reason.trim().is_empty()) else {
        return Err(invalid(
            "a write needs a reason, which every prompt shows".to_owned(),
        ));
    };

    Ok(companion::WriteAsk {
        writes,
        reason: Some(place_reason(reason)),
        companion: request.companion,
    })
}

/// The answer of a program write, as `/admin/op/write` and a hub send it
pub fn op_write_response(
    answer: Result<companion::ProgramWritten, companion::ProgramWriteError>,
) -> OpWriteResponse {
    match answer {
        Ok(done) => OpWriteResponse::Written {
            source: done.source,
            written: done.written,
        },
        Err(failure) => {
            tracing::info!(%failure, "program write did not finish");
            let message = failure.to_string();
            match failure {
                companion::ProgramWriteError::Invalid(_) => OpWriteResponse::Invalid { message },
                companion::ProgramWriteError::Denied(_) => OpWriteResponse::Denied { message },
                companion::ProgramWriteError::Failed(_) => OpWriteResponse::Failed { message },
                companion::ProgramWriteError::Unconfirmed(_) => {
                    OpWriteResponse::Unconfirmed { message }
                }
            }
        }
    }
}

impl OpWriteResponse {
    /// The program write this answer carries, as a spoke hears its hub's
    pub fn into_program_written(
        self,
    ) -> Result<companion::ProgramWritten, companion::ProgramWriteError> {
        match self {
            Self::Written { source, written } => Ok(companion::ProgramWritten { source, written }),
            Self::Invalid { message } => Err(companion::ProgramWriteError::Invalid(message)),
            Self::Denied { message } => Err(companion::ProgramWriteError::Denied(message)),
            Self::Failed { message } => Err(companion::ProgramWriteError::Failed(message)),
            Self::Unconfirmed { message } => {
                Err(companion::ProgramWriteError::Unconfirmed(message))
            }
        }
    }
}

/// Finds items for a program on this Mac, such as `codemode-mcp op find`
///
/// The answer names items, which the owner may not want any local user to
/// list, so the route needs the owner proof like `/admin/op/read`
async fn op_find(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<OpFindRequest>,
) -> Response {
    if let Some(refused) = state.not_owner(&headers, "/admin/op/find") {
        return refused;
    }

    let answer = state
        .gateway
        .secrets()
        .onepassword
        .find_for_program(&companion::FindAsk {
            query: request.query,
            reason: request.reason,
            scope: None,
        })
        .await;

    Json(op_find_response(answer)).into_response()
}

/// The answer of a program find, as `/admin/op/find` and a hub send it
pub fn op_find_response(
    answer: Result<companion::ProgramFound, companion::ProgramReadError>,
) -> OpFindResponse {
    match answer {
        Ok(found) => {
            tracing::info!(
                source = %found.source,
                items = found.found.items.len(),
                "program find answered"
            );

            OpFindResponse::Found {
                source: found.source,
                items: found.found.items,
                more: found.found.more,
            }
        }
        Err(failure) => {
            tracing::info!(%failure, "program find gave no items");
            let message = failure.to_string();
            match failure {
                companion::ProgramReadError::Invalid(_) => OpFindResponse::Invalid { message },
                companion::ProgramReadError::Denied(_) => OpFindResponse::Denied { message },
                companion::ProgramReadError::Failed(_) => OpFindResponse::Failed { message },
            }
        }
    }
}

impl OpFindResponse {
    /// The program find this answer carries, as a spoke hears its hub's
    pub fn into_program_found(
        self,
    ) -> Result<companion::ProgramFound, companion::ProgramReadError> {
        match self {
            Self::Found {
                source,
                items,
                more,
            } => Ok(companion::ProgramFound {
                source,
                found: companion::Found { items, more },
            }),
            Self::Invalid { message } => Err(companion::ProgramReadError::Invalid(message)),
            Self::Denied { message } => Err(companion::ProgramReadError::Denied(message)),
            Self::Failed { message } => Err(companion::ProgramReadError::Failed(message)),
        }
    }
}

/// Asks the companions, and only them, to read a reference; local `op` and
/// the cache are skipped, and the value never leaves the daemon
async fn companion_check(
    State(state): State<AdminState>,
    Json(request): Json<CompanionCheckRequest>,
) -> Response {
    check_companions(&state, &request.reference, None).await
}

/// [`companion_check`] for one named companion or phone
async fn companion_check_one(
    State(state): State<AdminState>,
    Json(request): Json<CompanionCheckOneRequest>,
) -> Response {
    check_companions(&state, &request.reference, Some(&request.companion)).await
}

async fn check_companions(state: &AdminState, reference: &str, only: Option<&str>) -> Response {
    let reference = reference.trim();
    if !secrets::is_reference(reference) {
        return error(
            StatusCode::BAD_REQUEST,
            "the reference must look like op://vault/item/field",
        );
    }
    let companions = state.gateway.companions();
    let names = companions.names();
    let untrusted: Vec<String> = companions
        .untrusted()
        .iter()
        .map(|device| device.name().to_owned())
        .collect();
    let not_trusted = |which: &str| {
        error(
            StatusCode::BAD_REQUEST,
            &format!(
                "not trusted, so not asked: {which}; approve one with `codemode-mcp companion \
                 trust <name>`"
            ),
        )
    };
    if let Some(only) = only.filter(|only| untrusted.iter().any(|name| name == only)) {
        return not_trusted(only);
    }
    if names.is_empty() {
        if !untrusted.is_empty() {
            return not_trusted(&untrusted.join(", "));
        }

        return error(
            StatusCode::BAD_REQUEST,
            "no companions or phones are configured under [secrets]",
        );
    }
    if let Some(only) = only.filter(|only| !names.iter().any(|name| name == only)) {
        return error(
            StatusCode::BAD_REQUEST,
            &format!(
                "no companion or phone named {only}; configured: {}",
                names.join(", ")
            ),
        );
    }

    let companions = state
        .gateway
        .companions()
        .check(reference, only)
        .await
        .into_iter()
        .map(|outcome| CompanionCheckEntry {
            name: outcome.name,
            result: match outcome.result {
                Ok(bytes) => CompanionCheckResult::Ok { bytes },
                Err(failure) => CompanionCheckResult::Error {
                    message: failure.to_string(),
                },
            },
        })
        .collect();

    Json(CompanionCheckResponse { companions }).into_response()
}

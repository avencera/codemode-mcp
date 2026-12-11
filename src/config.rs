//! TOML configuration for the daemon and its upstream servers

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use companion_wire::mobile::SealKey;
use iroh::{EndpointId, RelayUrl};
use iroh_relay::QadHost;
use serde::Deserialize;

use crate::{
    policy::{GrantMode, Policy},
    stubs::is_brand_name,
};

/// Top-level key listing the files merged under a config
const INCLUDE_KEY: &str = "include";
/// The only table an included file may hold
const INCLUDED_KEY: &str = "servers";
/// ntfy server used when a notify section names none
const DEFAULT_NTFY_SERVER: &str = "https://ntfy.sh";
/// Authorization URL parameters rmcp sets; overriding one would break
/// PKCE, the CSRF check or the token exchange
const RESERVED_AUTHORIZATION_PARAMS: [&str; 8] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
    "resource",
];

/// Reasons a configuration file could not be loaded
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read
    #[error("failed to read config {path}: {source}")]
    Read {
        /// Path that was read
        path: PathBuf,
        /// Underlying I/O error
        source: std::io::Error,
    },
    /// The file is not valid TOML or has unknown fields
    #[error("failed to parse config {path}: {source}")]
    Parse {
        /// Path that was parsed
        path: PathBuf,
        /// Underlying TOML error
        source: toml::de::Error,
    },
    /// Each file parsed, but merged with its includes they are not a valid
    /// config; the merged table has no line numbers, so the error names
    /// every file instead
    #[error("failed to parse config {files}: {source}")]
    ParseIncluded {
        /// The including file and the files it includes, as one message
        /// phrase so the error stays as small as the others
        files: String,
        /// Underlying TOML error
        source: toml::de::Error,
    },
    /// The file parsed but a value is unusable
    #[error("invalid config: {0}")]
    Invalid(String),
    /// The config file could not be rewritten
    #[error("failed to write config {path}: {source}")]
    Write {
        /// The file
        path: PathBuf,
        /// Why
        source: std::io::Error,
    },
    /// No home directory is known, so the default path cannot be derived
    #[error("cannot locate the default config path because $HOME is not set")]
    NoHome,
}

/// Top-level daemon configuration
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address the HTTP server binds to
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Host names accepted in the `Host` header on top of the built-in rules
    /// (loopback, private and Tailscale addresses, `*.ts.net`, `*.local` and
    /// single-label names)
    #[serde(default)]
    pub extra_allowed_hosts: Vec<String>,
    /// Path of the Monty worker binary; when unset, the copy `service
    /// install` makes (`~/.local/share/codemode-mcp/monty`), else `monty`
    /// on `$PATH`
    #[serde(default)]
    pub worker_path: Option<PathBuf>,
    /// Path of `agent-browser`, whose sessions the `browser` builtin signs
    /// in to; when unset, `agent-browser` on `$PATH`, then Homebrew's and
    /// `~/.local/bin`
    #[serde(default)]
    pub agent_browser_path: Option<PathBuf>,
    /// Directory of the agent-browser sessions' Chrome profiles, one per
    /// session named after it, which a session the phone starts launches
    /// with and lists as saved; when unset, `~/.agent-browser`
    #[serde(default)]
    pub browser_profiles: Option<PathBuf>,
    /// Directory a session the phone removes moves its profile to; when
    /// unset, `~/.Trash`, so Finder can put it back
    #[serde(default)]
    pub browser_trash: Option<PathBuf>,
    /// Directory where agent-browser keeps its session files, whose
    /// `<session>.target` gives the page a saved session was last on; when
    /// unset, where agent-browser puts them: `$AGENT_BROWSER_SOCKET_DIR`,
    /// else `$XDG_RUNTIME_DIR/agent-browser`, else `~/.agent-browser`
    #[serde(default)]
    pub agent_browser_state: Option<PathBuf>,
    /// How long one upstream tool call may run before it is cancelled
    #[serde(default = "default_tool_timeout_secs")]
    pub tool_timeout_secs: u64,
    /// Address of the admin listener the CLI talks to; must be loopback
    /// because the main listener is reachable through `tailscale serve`,
    /// whose proxied requests also arrive from a loopback peer
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    /// Directory for the database and the snapshot key; defaults to
    /// `$XDG_STATE_HOME/codemode-mcp` or `~/.local/state/codemode-mcp`
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// HTTPS origin phones use to reach the approval and enrollment pages,
    /// such as the `tailscale serve` address; its host is the WebAuthn
    /// relying party id. Unset, the pages are only reachable on this machine
    #[serde(default)]
    pub public_origin: Option<String>,
    /// Days of usage records kept before they are purged
    #[serde(default = "default_log_retention_days")]
    pub log_retention_days: u64,
    /// Hours an app session may sit idle before it expires
    #[serde(default = "default_session_idle_hours")]
    pub session_idle_hours: u64,
    /// Approval behaviour
    #[serde(default)]
    pub approvals: ApprovalsConfig,
    /// Where approval notifications go
    #[serde(default)]
    pub notify: NotifyConfig,
    /// Sandbox and execution limits
    #[serde(default)]
    pub limits: Limits,
    /// How `{{ op://... }}` references in server `headers` and `env` are read
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// Reading 1Password references for another Mac; only set on the
    /// companion Mac
    #[serde(default)]
    pub companion: Option<CompanionConfig>,
    /// The hub Mac this daemon is a spoke of; unset on the hub itself
    #[serde(default)]
    pub hub: Option<HubConfig>,
    /// A private iroh relay this Mac uses beside n0's when discovery is on
    #[serde(default)]
    pub relay: Option<PrivateRelayConfig>,
    /// Upstream MCP servers by name
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
    /// The file this was loaded from; `None` when parsed from text, and then
    /// nothing can be written back
    #[serde(skip)]
    path: Option<PathBuf>,
    /// For servers set up across included files, the file that sets each
    /// one's `max_concurrent`, or else the file holding its table
    #[serde(skip)]
    server_files: BTreeMap<String, PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            extra_allowed_hosts: Vec::new(),
            worker_path: None,
            agent_browser_path: None,
            browser_profiles: None,
            browser_trash: None,
            agent_browser_state: None,
            tool_timeout_secs: default_tool_timeout_secs(),
            admin_listen: default_admin_listen(),
            state_dir: None,
            public_origin: None,
            log_retention_days: default_log_retention_days(),
            session_idle_hours: default_session_idle_hours(),
            approvals: ApprovalsConfig::default(),
            notify: NotifyConfig::default(),
            limits: Limits::default(),
            secrets: SecretsConfig::default(),
            companion: None,
            hub: None,
            relay: None,
            servers: BTreeMap::new(),
            path: None,
            server_files: BTreeMap::new(),
        }
    }
}

impl Config {
    /// Default location of the configuration file
    pub fn default_path() -> Result<PathBuf, ConfigError> {
        let home = std::env::var_os("HOME").ok_or(ConfigError::NoHome)?;

        Ok(PathBuf::from(home).join(".config/codemode-mcp/config.toml"))
    }

    /// Reads and validates the file at `path`
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;

        let mut config = Self::parse(&text, path)?;
        config.path = Some(path.to_owned());

        Ok(config)
    }

    /// Removes the `allow` list a companion's `[companion]` section held
    /// before every read asked by name, so the file loads again; `true` when
    /// the file changed
    ///
    /// Run where a companion starts, since `codemode-mcp update` on that Mac
    /// is the old binary, which cannot know to do it. Nothing else in the
    /// file is touched, comments and order included
    pub fn strip_companion_allow(path: &Path) -> Result<bool, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(source) => {
                return Err(ConfigError::Read {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        let Some(stripped) = without_companion_allow(&text) else {
            return Ok(false);
        };
        // a config kept in a dotfiles checkout is often a link; the file it
        // points at is replaced, whole, keeping its mode
        let write = || -> std::io::Result<()> {
            let target = std::fs::canonicalize(path)?;
            let permissions = std::fs::metadata(&target)?.permissions();
            let staging = target.with_file_name(format!(
                ".{}.{}.tmp",
                target
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                std::process::id()
            ));
            // private from the first byte, since a config can hold secrets
            // and the directory may be readable by others
            let mut file = std::os::unix::fs::OpenOptionsExt::mode(
                std::fs::OpenOptions::new().write(true).create_new(true),
                0o600,
            )
            .open(&staging)?;
            let written = std::io::Write::write_all(&mut file, stripped.as_bytes())
                .and_then(|()| file.sync_all())
                .and_then(|()| std::fs::set_permissions(&staging, permissions));
            if let Err(error) = written {
                let _ = std::fs::remove_file(&staging);

                return Err(error);
            }
            std::fs::rename(&staging, &target).inspect_err(|_| {
                let _ = std::fs::remove_file(&staging);
            })
        };
        write().map_err(|source| ConfigError::Write {
            path: path.to_owned(),
            source,
        })?;

        Ok(true)
    }

    /// The file this was loaded from, which a companion registering with an
    /// invite is appended to
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The file to change `servers.<server>.max_concurrent` in: the one
    /// that sets it, or else the one holding the server's table
    pub fn max_concurrent_file(&self, server: &str) -> Option<&Path> {
        self.server_files
            .get(server)
            .map(PathBuf::as_path)
            .or(self.path())
    }

    /// Parses and validates configuration text; `path` is used in errors and
    /// to resolve relative `include` paths
    ///
    /// A top-level `include = ["..."]` merges other TOML files under this
    /// one, so a shared file can hold the servers while this file keeps what
    /// belongs to one Mac. Tables merge key by key; a value set in two files
    /// is refused rather than overridden, so neither file silently loses.
    /// An included file may hold only `[servers]`: one kept somewhere shared
    /// must not be able to add a peer, a companion or a policy unnoticed
    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let parse_error = |source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        };
        let mut table: toml::Table = toml::from_str(text).map_err(parse_error)?;

        let config: Self = match table.remove(INCLUDE_KEY) {
            // parsed from the text itself so errors keep their line numbers
            None => toml::from_str(text).map_err(parse_error)?,
            Some(include) => {
                let mut merged = Merged::default();
                let included_paths = include_paths(include, path)?;
                for included in &included_paths {
                    let text =
                        std::fs::read_to_string(included).map_err(|source| ConfigError::Read {
                            path: included.clone(),
                            source,
                        })?;
                    let shared: toml::Table =
                        toml::from_str(&text).map_err(|source| ConfigError::Parse {
                            path: included.clone(),
                            source,
                        })?;
                    // `include` too, so included files cannot include others
                    if let Some(key) = shared.keys().find(|key| *key != INCLUDED_KEY) {
                        return Err(ConfigError::Invalid(format!(
                            "{} is included by {}, so it may hold only [{INCLUDED_KEY}]; \
                             move `{key}` into {}",
                            included.display(),
                            path.display(),
                            path.display()
                        )));
                    }

                    merged.add(shared, included)?;
                }
                merged.add(table, path)?;

                let Merged { table, origins } = merged;
                let mut config: Self =
                    table
                        .try_into()
                        .map_err(|source| ConfigError::ParseIncluded {
                            files: format!(
                                "{} together with {}",
                                path.display(),
                                included_paths
                                    .iter()
                                    .map(|included| included.display().to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                            source,
                        })?;
                // a value already set must be changed where it is, or the
                // files would clash
                for name in config.servers.keys() {
                    let key = ["servers", name, "max_concurrent"].map(str::to_owned);
                    if let Some(file) = (1..=key.len())
                        .rev()
                        .find_map(|end| origins.get(&key[..end]))
                    {
                        config.server_files.insert(name.clone(), file.clone());
                    }
                }

                config
            }
        };
        config.validate()?;

        Ok(config)
    }

    /// Upstream call timeout as a duration
    pub fn tool_timeout(&self) -> Duration {
        Duration::from_secs(self.tool_timeout_secs)
    }

    /// Directory holding the database and snapshot key
    pub fn state_dir(&self) -> Result<PathBuf, ConfigError> {
        if let Some(directory) = &self.state_dir {
            return Ok(expand_home(directory));
        }
        if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(state).join("codemode-mcp"));
        }
        let home = std::env::var_os("HOME").ok_or(ConfigError::NoHome)?;

        Ok(PathBuf::from(home).join(".local/state/codemode-mcp"))
    }

    /// Origin of the approval and enrollment pages: `public_origin`, else
    /// `http://localhost:<listen port>`, which WebAuthn accepts without TLS
    pub fn public_origin(&self) -> String {
        match &self.public_origin {
            Some(origin) => origin.clone(),
            None => format!("http://localhost:{}", self.listen.port()),
        }
    }

    /// [`Config::public_origin`] without a trailing slash, for building page
    /// links
    pub fn public_base(&self) -> String {
        self.public_origin().trim_end_matches('/').to_owned()
    }

    /// How long usage records are kept
    pub fn log_retention(&self) -> Duration {
        Duration::from_secs(self.log_retention_days.saturating_mul(24 * 60 * 60))
    }

    /// How long an app session may sit idle before it expires
    pub fn session_idle(&self) -> Duration {
        Duration::from_secs(self.session_idle_hours.saturating_mul(60 * 60))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.tool_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "tool_timeout_secs must be positive".into(),
            ));
        }
        if !self.admin_listen.ip().is_loopback() {
            return Err(ConfigError::Invalid(
                "admin_listen must be a loopback address".into(),
            ));
        }
        if let Some(origin) = &self.public_origin
            && !(origin.starts_with("https://") || origin.starts_with("http://"))
        {
            return Err(ConfigError::Invalid(
                "public_origin must be an http(s) origin".into(),
            ));
        }
        if self.log_retention_days == 0 {
            return Err(ConfigError::Invalid(
                "log_retention_days must be positive".into(),
            ));
        }
        if self.session_idle_hours == 0 {
            return Err(ConfigError::Invalid(
                "session_idle_hours must be positive".into(),
            ));
        }
        if self.approvals.timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "approvals.timeout_secs must be positive".into(),
            ));
        }
        if let Some(ntfy) = &self.notify.ntfy {
            ntfy.validate()?;
        }
        if self.notify.mac.idle_secs == 0 {
            return Err(ConfigError::Invalid(
                "notify.mac.idle_secs must be positive; set notify.mac.enabled = false to ask \
                 on the phone only"
                    .into(),
            ));
        }
        self.limits.validate()?;
        self.secrets.validate()?;
        if let Some(companion) = &self.companion {
            companion.validate()?;
        }
        if let Some(hub) = &self.hub {
            hub.validate()?;
        }
        if let Some(relay) = &self.relay {
            relay.validate()?;
        }

        for (name, server) in &self.servers {
            if name.is_empty() {
                return Err(ConfigError::Invalid(
                    "server names must not be empty".into(),
                ));
            }
            server.validate(name)?;
        }

        Ok(())
    }
}

/// The tools of the `logins` builtin, which per-tool settings may name
const LOGINS_TOOLS: [&str; 1] = ["fill"];
/// The tools of the `secrets` builtin, which per-tool settings may name
const SECRETS_TOOLS: [&str; 2] = ["write_env", "find_references"];
/// The tools of the `browser` builtin, which per-tool settings may name
const BROWSER_TOOLS: [&str; 2] = ["fill", "handoff"];

/// The 1Password CLI that reads `{{ op://vault/item/field }}` references in
/// server `headers` and `env` when a server first connects, and the
/// companion Macs that can read them when the owner is elsewhere
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    /// `op` executable; it reads through the 1Password app, which asks on
    /// the Mac
    #[serde(default = "default_op")]
    pub op: String,
    /// Whether the iroh endpoint uses n0's relays and DNS discovery; off, it
    /// dials only the companions' `addrs`
    #[serde(default = "default_discovery")]
    pub discovery: bool,
    /// File holding this gateway's iroh secret key (hex, mode 0600), created
    /// when missing; unset, the login keychain holds it
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    /// Fixed address for the gateway's iroh endpoint instead of a random
    /// port; with discovery off a phone dials it, so it must stay the same
    /// across restarts
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// Other Macs that can read references for this one
    #[serde(default)]
    pub companions: Vec<CompanionPeer>,
    /// Phones that answer reads by opening values sealed to them; the
    /// gateway accepts phone connections only from these ids
    #[serde(default)]
    pub phones: Vec<PhonePeer>,
    /// The APNs key that wakes the phones; without it a phone answers only
    /// while its app is open
    #[serde(default)]
    pub apns: Option<ApnsConfig>,
    /// The vaults `codemode-mcp op write` may change through this Mac's own
    /// `op`; empty, this Mac writes to none (companions keep their own list)
    #[serde(default)]
    pub write_vaults: Vec<String>,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            op: default_op(),
            discovery: default_discovery(),
            identity_file: None,
            listen: None,
            companions: Vec::new(),
            phones: Vec::new(),
            apns: None,
            write_vaults: Vec::new(),
        }
    }
}

/// Longest name of a Mac, as `gateway_name` and `secrets.companions` give it
pub const MAX_MAC_NAME_CHARS: usize = 63;

/// Whether `name` can name a Mac in a Touch ID prompt or an error: short,
/// and on one line without control, invisible or direction-changing
/// characters, so a pairing ticket cannot make the prompt say something else
pub fn is_mac_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= MAX_MAC_NAME_CHARS
        && crate::prompt::one_line(name, usize::MAX) == name
}

impl SecretsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        require_absolute_identity("secrets", self.identity_file.as_deref())?;
        check_vault_names("secrets.write_vaults", &self.write_vaults)?;

        // companions and phones share one namespace: read errors name the
        // source that failed
        let mut names = std::collections::BTreeSet::new();
        for companion in &self.companions {
            if !is_mac_name(&companion.name) {
                return Err(ConfigError::Invalid(format!(
                    "secrets.companions names must be 1 to {MAX_MAC_NAME_CHARS} characters on one line"
                )));
            }
            if !names.insert(companion.name.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "secrets.companions has the name \"{}\" twice",
                    companion.name
                )));
            }
            if !self.discovery && companion.addrs.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "secrets.companions \"{}\" needs `addrs` because secrets.discovery is off",
                    companion.name
                )));
            }
        }
        for phone in &self.phones {
            if !is_mac_name(&phone.name) {
                return Err(ConfigError::Invalid(format!(
                    "secrets.phones names must be 1 to {MAX_MAC_NAME_CHARS} characters on one line"
                )));
            }
            if !names.insert(phone.name.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "secrets.phones has the name \"{}\", which another phone or companion has",
                    phone.name
                )));
            }
        }
        if let Some(apns) = &self.apns {
            apns.validate()?;
        }

        Ok(())
    }
}

/// A phone the gateway wakes with a push and that dials back to answer
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhonePeer {
    /// Name shown in logs and errors
    pub name: String,
    /// The phone's iroh endpoint id; connections from any other id are
    /// refused
    pub id: EndpointId,
    /// The phone's Secure Enclave P-256 public key (base64 of the
    /// uncompressed point), which values are sealed to
    pub seal_key: SealKey,
}

/// The App Store Connect key the gateway signs APNs requests with
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApnsConfig {
    /// The `.p8` file Apple issued (PKCS#8 PEM); read on each new token, so
    /// a replaced file is used without a restart
    pub key_file: PathBuf,
    /// The key's id, as App Store Connect shows it
    pub key_id: String,
    /// The team the key and the app belong to
    pub team_id: String,
    /// The app's bundle id
    #[serde(default = "default_apns_topic")]
    pub topic: String,
    /// Base URL used for both environments instead of Apple's hosts, e.g. a
    /// test double; unset in normal use
    #[serde(default)]
    pub server: Option<String>,
}

impl ApnsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let is_id =
            |text: &str| text.len() == 10 && text.bytes().all(|byte| byte.is_ascii_alphanumeric());
        if !is_id(&self.key_id) || !is_id(&self.team_id) {
            return Err(ConfigError::Invalid(
                "secrets.apns key_id and team_id are 10 letters or digits".into(),
            ));
        }
        if !expand_home(&self.key_file).is_absolute() {
            return Err(ConfigError::Invalid(format!(
                "secrets.apns.key_file must be an absolute path (or start with ~/), got {}",
                self.key_file.display()
            )));
        }

        Ok(())
    }
}

fn default_apns_topic() -> String {
    "com.avencera.codemode-mcp.companion".to_owned()
}

/// A companion Mac the gateway asks to read references
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompanionPeer {
    /// Name shown in logs and errors
    pub name: String,
    /// The companion's iroh endpoint id, from `codemode-mcp companion id`
    pub id: EndpointId,
    /// Direct addresses to dial before discovery, e.g. `100.64.0.5:7678`
    #[serde(default)]
    pub addrs: Vec<SocketAddr>,
}

/// The companion role of this Mac: reads references for one gateway after a
/// Touch ID prompt on this Mac
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompanionConfig {
    /// The only endpoint id this companion answers
    pub gateway: EndpointId,
    /// Name of the gateway Mac, shown in the Touch ID prompt
    #[serde(default = "default_gateway_name")]
    pub gateway_name: String,
    /// The vaults this companion creates items in for `companion create`;
    /// empty, it creates none. A create never changes an existing item
    #[serde(default)]
    pub create_vaults: Vec<String>,
    /// The vaults this companion writes program values to for `op write`,
    /// overwriting fields, adding them and creating items; empty, it writes
    /// to none
    #[serde(default)]
    pub write_vaults: Vec<String>,
    /// Fixed address to bind instead of a random port
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// Whether the iroh endpoint publishes to n0's DNS and uses its relays
    #[serde(default = "default_discovery")]
    pub discovery: bool,
    /// File holding this companion's iroh secret key (hex, mode 0600),
    /// created when missing; unset, the login keychain holds it
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    /// `op` executable
    #[serde(default = "default_op")]
    pub op: String,
}

impl CompanionConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        require_absolute_identity("companion", self.identity_file.as_deref())?;

        if !is_mac_name(&self.gateway_name) {
            return Err(ConfigError::Invalid(format!(
                "companion.gateway_name must be 1 to {MAX_MAC_NAME_CHARS} characters on one line"
            )));
        }
        check_vault_names("companion.create_vaults", &self.create_vaults)?;
        check_vault_names("companion.write_vaults", &self.write_vaults)?;

        Ok(())
    }

    /// Whether items may be created in `vault`, matched exactly
    pub fn allows_create(&self, vault: &str) -> bool {
        self.create_vaults.iter().any(|allowed| allowed == vault)
    }
}

/// `[relay]`: a private iroh relay that admits only endpoints presenting its
/// bearer token, used beside n0's relays while discovery is on
///
/// Every Mac that dials an endpoint homed on it needs the token too, so set
/// it on a gateway and on all of its companions together
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateRelayConfig {
    /// The relay, e.g. `https://relay.example.com`
    pub url: RelayUrl,
    /// File holding the bearer token on one line (mode 0600), read when the
    /// daemon or companion starts; replace it and restart to rotate
    pub token_file: PathBuf,
    /// The server a companion runs QUIC address discovery (QAD) against for
    /// the relay, which cannot serve QAD itself; n0's NA east relay when
    /// unset. A domain or an IP address, checked when the config loads
    pub qad_host: Option<QadHost>,
}

impl PrivateRelayConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        // the token rides in a header, so only TLS may carry it off this
        // machine; plain http is for a relay on loopback
        let loopback = self.url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        let secure = match self.url.scheme() {
            "https" => true,
            "http" => loopback,
            _ => false,
        };
        if !secure || !self.url.username().is_empty() || self.url.password().is_some() {
            return Err(ConfigError::Invalid(format!(
                "relay.url must be an https:// URL without a user or password (http:// only on \
                 loopback), got a {}:// URL",
                self.url.scheme()
            )));
        }
        if !expand_home(&self.token_file).is_absolute() {
            return Err(ConfigError::Invalid(format!(
                "relay.token_file must be an absolute path (or start with ~/), got {}",
                self.token_file.display()
            )));
        }

        Ok(())
    }
}

/// Refuses a vault list entry that is not a plain vault name, as a create or
/// a write names it
fn check_vault_names(key: &str, vaults: &[String]) -> Result<(), ConfigError> {
    if vaults
        .iter()
        .all(|vault| crate::secrets::is_item_name(vault))
    {
        return Ok(());
    }

    Err(ConfigError::Invalid(format!(
        "{key} entries must be vault names of 1 to {} characters: ASCII letters, digits, spaces, \
         `-`, `_` or `.`, no leading `-`, no leading or trailing space",
        crate::secrets::MAX_ITEM_NAME_CHARS
    )))
}

fn default_discovery() -> bool {
    true
}

fn default_gateway_name() -> String {
    "main".to_owned()
}

fn default_idle_secs() -> u64 {
    10 * 60
}

/// Highest `max_concurrent`; more is no limit in practice, and the
/// semaphore that enforces it panics past its own maximum
const MAX_CONCURRENT: usize = 4096;

fn default_max_concurrent() -> usize {
    8
}

fn default_op() -> String {
    "op".to_owned()
}

/// The hub a spoke reaches over the tailnet; see the hub and spoke section
/// of docs/design.md
///
/// The hub holds 1Password, the passkeys, ntfy, OAuth sign-ins and
/// approvals. A spoke forwards calls to the hub's servers, its own `ask`
/// approvals and its `op://` reads there, and keeps its own sandbox and
/// local servers
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    /// MagicDNS name or tailnet IP of the hub, with `:port` when the hub
    /// does not listen on 7681
    pub host: String,
    /// Only these hub servers reach this spoke; every one when unset
    #[serde(default)]
    pub servers: Option<Vec<String>>,
    /// Hub servers kept off this spoke
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Fixed address for the endpoint the hub's phones dial to take this
    /// spoke's browser sessions over, instead of a random port; set it
    /// when a firewall lets only one port in. Used only with a `browser`
    /// server
    #[serde(default)]
    pub browser_listen: Option<SocketAddr>,
    /// Seconds between this spoke's reports of its browser to the hub, each
    /// of which brings the phones the hub vouches for: a phone unpaired on
    /// the hub loses its takeovers here within this, and once three reports
    /// go unanswered no phone is let in. 1 to [`MAX_BROWSER_REPORT_SECS`];
    /// used only with a `browser` server
    #[serde(default = "default_browser_report_secs")]
    pub browser_report_secs: u64,
}

/// Longest `hub.browser_report_secs`; the hub lists a spoke's browser for
/// three times this after its last report
pub const MAX_BROWSER_REPORT_SECS: u64 = 30;

fn default_browser_report_secs() -> u64 {
    MAX_BROWSER_REPORT_SECS
}

impl HubConfig {
    /// Base URL of the hub's main listener, without a trailing slash
    pub fn base_url(&self) -> String {
        let host = self.host.trim_end_matches('/');
        let host = host
            .strip_prefix("http://")
            .or_else(|| host.strip_prefix("https://"))
            .map_or(host, |rest| rest);
        let scheme = if self.host.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        // a bare IPv6 address needs brackets before a port is added
        let has_port = match host.rsplit_once(':') {
            Some((name, port)) => {
                port.parse::<u16>().is_ok() && (!name.contains(':') || name.ends_with(']'))
            }
            None => false,
        };
        let host = if host.contains(':') && !host.starts_with('[') && !has_port {
            format!("[{host}]")
        } else {
            host.to_owned()
        };

        if has_port {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", default_listen().port())
        }
    }

    /// Whether the hub's server `name` reaches this spoke
    pub fn includes(&self, name: &str) -> bool {
        let listed = self
            .servers
            .as_ref()
            .is_none_or(|servers| servers.iter().any(|server| server == name));

        listed && !self.exclude.iter().any(|server| server == name)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.host.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "hub.host must name the hub, such as \"mac-mini\"".into(),
            ));
        }
        if self.servers.is_some() && !self.exclude.is_empty() {
            return Err(ConfigError::Invalid(
                "hub.servers and hub.exclude cannot both be set; list the servers to keep, or \
                 the ones to leave out"
                    .into(),
            ));
        }
        if !(1..=MAX_BROWSER_REPORT_SECS).contains(&self.browser_report_secs) {
            return Err(ConfigError::Invalid(format!(
                "hub.browser_report_secs must be 1 to {MAX_BROWSER_REPORT_SECS}"
            )));
        }

        Ok(())
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 7681))
}

fn default_tool_timeout_secs() -> u64 {
    120
}

fn default_admin_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 7682))
}

fn default_log_retention_days() -> u64 {
    90
}

fn default_session_idle_hours() -> u64 {
    24
}

/// Rejects a relative `identity_file`: a LaunchAgent runs elsewhere than the
/// shell that wrote the path, so it would find or create a different key
fn require_absolute_identity(section: &str, file: Option<&Path>) -> Result<(), ConfigError> {
    match file {
        Some(file) if !expand_home(file).is_absolute() => Err(ConfigError::Invalid(format!(
            "{section}.identity_file must be an absolute path (or start with ~/), got {}",
            file.display()
        ))),
        _ => Ok(()),
    }
}

/// Expands a leading `~/` to `$HOME`
pub fn expand_home(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => path.to_owned(),
    }
}

/// The files an `include` names: `~/` against the home directory, relative
/// paths against the including file's directory
fn include_paths(include: toml::Value, path: &Path) -> Result<Vec<PathBuf>, ConfigError> {
    let invalid = || ConfigError::Invalid("include must be a list of file paths".into());
    let toml::Value::Array(entries) = include else {
        return Err(invalid());
    };
    let directory = path.parent().unwrap_or(Path::new(""));

    entries
        .into_iter()
        .map(|entry| match entry {
            toml::Value::String(entry) if !entry.trim().is_empty() => {
                let expanded = expand_home(Path::new(&entry));

                Ok(if expanded.is_absolute() {
                    expanded
                } else {
                    directory.join(expanded)
                })
            }
            _ => Err(invalid()),
        })
        .collect()
}

/// Tables merged from several files, remembering which file first set each
/// key so a clash can name both
#[derive(Default)]
struct Merged {
    table: toml::Table,
    origins: BTreeMap<Vec<String>, PathBuf>,
}

impl Merged {
    /// Merges `table`, read from `file`, into what is already here
    fn add(&mut self, table: toml::Table, file: &Path) -> Result<(), ConfigError> {
        Self::merge(
            &mut self.table,
            table,
            &mut Vec::new(),
            file,
            &mut self.origins,
        )
    }

    /// Merges `incoming` into `base` key by key, where `key` is the path of
    /// both tables; a key already set is refused unless both sides are
    /// tables, and every new key is recorded as coming from `file`
    fn merge(
        base: &mut toml::Table,
        incoming: toml::Table,
        key: &mut Vec<String>,
        file: &Path,
        origins: &mut BTreeMap<Vec<String>, PathBuf>,
    ) -> Result<(), ConfigError> {
        for (name, value) in incoming {
            key.push(name.clone());
            match (base.get_mut(&name), value) {
                (Some(toml::Value::Table(existing)), toml::Value::Table(value)) => {
                    Self::merge(existing, value, key, file, origins)?;
                }
                // arrays too: appending `[[secrets.phones]]` from two files
                // would hide which file a peer came from
                (Some(_), _) => {
                    // a table that arrived whole is recorded at its own key
                    let first = (1..=key.len())
                        .rev()
                        .find_map(|end| origins.get(&key[..end]))
                        .map_or_else(
                            || "another file".to_owned(),
                            |first| first.display().to_string(),
                        );

                    return Err(ConfigError::Invalid(format!(
                        "`{}` is set in both {first} and {}",
                        key.join("."),
                        file.display()
                    )));
                }
                (None, value) => {
                    origins.insert(key.clone(), file.to_owned());
                    base.insert(name, value);
                }
            }
            key.pop();
        }

        Ok(())
    }
}

/// Approval settings
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ApprovalsConfig {
    /// Seconds a pending approval waits before it is denied automatically
    pub timeout_secs: u64,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 10 * 60,
        }
    }
}

impl ApprovalsConfig {
    /// Pending-approval lifetime as a duration
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs)
    }
}

/// Notification settings
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NotifyConfig {
    /// ntfy target; when absent the `[notify.ntfy]` section of homebased's
    /// config is used
    pub ntfy: Option<NtfyConfig>,
    /// homebased config read for the fallback ntfy section
    pub homebased_config: Option<PathBuf>,
    /// Asking on the Mac itself while the owner is at it
    pub mac: MacConfig,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            ntfy: None,
            homebased_config: std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".config/homebased/config.toml")),
            mac: MacConfig::default(),
        }
    }
}

/// How requests reach the owner while they are at the Mac
///
/// A tool call made while the screen is unlocked and recently used shows a
/// Touch ID prompt on the Mac before the phone is told, and an admin
/// request shows a notification there; one made while the owner is away
/// goes to the phone at once
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MacConfig {
    /// Whether to ask on the Mac at all; off means phone only
    pub enabled: bool,
    /// Seconds without keyboard or mouse input after which the owner counts
    /// as away
    pub idle_secs: u64,
    /// Seconds a request may wait on the Mac before the phone is told too
    pub escalate_after_secs: u64,
    /// Whether a tool call shows a Touch ID prompt, whose fingerprint
    /// approves it for 60 minutes; off shows a notification that opens the
    /// page
    pub touch_id: bool,
}

impl Default for MacConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            idle_secs: 5 * 60,
            escalate_after_secs: 60,
            touch_id: true,
        }
    }
}

impl MacConfig {
    /// Input idle time after which the owner counts as away
    pub fn idle(&self) -> Duration {
        Duration::from_secs(self.idle_secs)
    }

    /// Delay before a request asked on the Mac also goes to the phone
    pub fn escalate_after(&self) -> Duration {
        Duration::from_secs(self.escalate_after_secs)
    }
}

impl NotifyConfig {
    /// The ntfy target: this config's own section, else homebased's
    ///
    /// A missing or unreadable homebased config means no notifier; its other
    /// sections are ignored
    pub fn resolve_ntfy(&self) -> Result<Option<NtfyConfig>, ConfigError> {
        if let Some(ntfy) = &self.ntfy {
            return Ok(Some(ntfy.clone()));
        }
        let Some(path) = &self.homebased_config else {
            return Ok(None);
        };
        let path = expand_home(path);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(ConfigError::Read { path, source }),
        };

        #[derive(Deserialize)]
        struct Homebased {
            #[serde(default)]
            notify: Option<HomebasedNotify>,
        }
        #[derive(Deserialize)]
        struct HomebasedNotify {
            #[serde(default)]
            ntfy: Option<NtfyConfig>,
        }

        let parsed: Homebased =
            toml::from_str(&text).map_err(|source| ConfigError::Parse { path, source })?;
        let ntfy = parsed.notify.and_then(|notify| notify.ntfy);
        if let Some(ntfy) = &ntfy {
            ntfy.validate()?;
        }

        Ok(ntfy)
    }
}

/// An ntfy topic, in the same shape homebased uses
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtfyConfig {
    /// Server base URL
    #[serde(default = "default_ntfy_server")]
    pub server: String,
    /// Topic name; a secret, so never logged
    pub topic: String,
    /// File holding a bearer token
    #[serde(default)]
    pub token_file: Option<PathBuf>,
}

// hand-written so the topic and token path never reach logs through `{:?}`
impl std::fmt::Debug for NtfyConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NtfyConfig")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

fn default_ntfy_server() -> String {
    DEFAULT_NTFY_SERVER.to_owned()
}

impl NtfyConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let topic_ok = !self.topic.is_empty()
            && self.topic.len() <= 64
            && self
                .topic
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "_-".contains(character));
        if !topic_ok {
            return Err(ConfigError::Invalid(
                "notify.ntfy.topic must be 1-64 ASCII letters, digits, `_` or `-`".into(),
            ));
        }
        if !(self.server.starts_with("https://") || self.server.starts_with("http://")) {
            return Err(ConfigError::Invalid(
                "notify.ntfy.server must be an http(s) URL".into(),
            ));
        }

        Ok(())
    }
}

/// Sandbox and scheduling limits for script executions
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Heap budget for one script, in bytes
    pub max_memory_bytes: usize,
    /// Interpreter CPU time one script may use; time spent waiting on tools
    /// does not count
    pub script_time_budget_secs: u64,
    /// Wall-clock cap for one execution, including time spent in tool calls
    /// but not time spent waiting for an approval
    pub execution_timeout_secs: u64,
    /// Host round trips (tool calls, sleeps, name lookups) one script may use
    pub max_suspensions: usize,
    /// Total time one script may spend in `asyncio.sleep` or `time.sleep`
    pub max_total_sleep_secs: u64,
    /// How long `execute` and `wait` block before answering `pending`
    pub execute_wait_secs: u64,
    /// How often a waiting `execute` or `wait` sends an MCP progress
    /// notification, which keeps clients with an idle timeout connected
    pub progress_interval_ms: u64,
    /// Concurrent Monty worker processes, each able to use up to
    /// `max_memory_bytes`
    pub max_workers: usize,
    /// Executions that may wait for a free worker before new ones are
    /// refused with a "busy" error
    pub max_queued_executions: usize,
    /// How long finished results stay available to `wait`
    pub result_ttl_secs: u64,
    /// How long a stopping daemon lets running executions finish before it
    /// interrupts them; ones waiting only on approvals are parked at once and
    /// resume after the restart. Named like the other durations, not
    /// `drain`; zero skips the wait
    pub drain_secs: u64,
    /// Largest script `execute` accepts, in bytes; agent scripts are glue
    /// of a few hundred bytes, and the cap bounds how deeply a script can
    /// nest before the host parses it
    pub max_script_bytes: usize,
    /// Cap on captured `print` output per execution, in bytes
    pub max_output_bytes: usize,
    /// Cap on the JSON result of one execution, in bytes; the rest is cut
    /// off and marked truncated
    pub max_result_bytes: usize,
    /// Cap on one upstream tool result handed to a script; larger results
    /// raise an exception at the call site
    pub max_tool_result_bytes: usize,
    /// Total size of finished results kept for `wait`; the oldest are
    /// dropped first
    pub max_retained_result_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 256 * 1024 * 1024,
            script_time_budget_secs: 30,
            execution_timeout_secs: 10 * 60,
            max_suspensions: 1000,
            max_total_sleep_secs: 300,
            execute_wait_secs: 25,
            progress_interval_ms: 15_000,
            max_workers: 16,
            max_queued_executions: 64,
            result_ttl_secs: 30 * 60,
            drain_secs: 20,
            max_output_bytes: 64 * 1024,
            max_result_bytes: 256 * 1024,
            max_script_bytes: 64 * 1024,
            max_tool_result_bytes: 4 * 1024 * 1024,
            max_retained_result_bytes: 32 * 1024 * 1024,
        }
    }
}

impl Limits {
    /// Wait budget as a duration
    pub fn execute_wait(&self) -> Duration {
        Duration::from_secs(self.execute_wait_secs)
    }

    /// Progress notification interval as a duration
    pub fn progress_interval(&self) -> Duration {
        Duration::from_millis(self.progress_interval_ms)
    }

    /// Result retention as a duration
    pub fn result_ttl(&self) -> Duration {
        Duration::from_secs(self.result_ttl_secs)
    }

    /// Drain period as a duration
    pub fn drain(&self) -> Duration {
        Duration::from_secs(self.drain_secs)
    }

    /// Wall-clock cap per execution as a duration
    pub fn execution_timeout(&self) -> Duration {
        Duration::from_secs(self.execution_timeout_secs)
    }

    /// Cap on the text of one response to the agent: the result and the
    /// printed output, plus room for the envelope and diagnostics
    pub fn max_response_bytes(&self) -> usize {
        self.max_result_bytes
            .saturating_add(self.max_output_bytes)
            .saturating_add(16 * 1024)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let positive = [
            ("max_memory_bytes", self.max_memory_bytes as u64),
            ("script_time_budget_secs", self.script_time_budget_secs),
            ("execution_timeout_secs", self.execution_timeout_secs),
            ("max_suspensions", self.max_suspensions as u64),
            ("max_workers", self.max_workers as u64),
            ("max_result_bytes", self.max_result_bytes as u64),
            ("max_tool_result_bytes", self.max_tool_result_bytes as u64),
            (
                "max_retained_result_bytes",
                self.max_retained_result_bytes as u64,
            ),
            ("execute_wait_secs", self.execute_wait_secs),
            ("progress_interval_ms", self.progress_interval_ms),
        ];
        for (field, value) in positive {
            if value == 0 {
                return Err(ConfigError::Invalid(format!(
                    "limits.{field} must be positive"
                )));
            }
        }

        Ok(())
    }
}

/// One upstream MCP server
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Executable for a stdio server
    #[serde(default)]
    pub command: Option<String>,
    /// Arguments for a stdio server
    #[serde(default)]
    pub args: Vec<String>,
    /// Extra environment for a stdio server
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Working directory for a stdio server
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Start a stdio server on its first call instead of at boot, and stop
    /// it after `idle_secs` without calls, for servers that are rarely used
    #[serde(default)]
    pub lazy: bool,
    /// Seconds a `lazy` server may go without calls before it is stopped
    #[serde(default = "default_idle_secs")]
    pub idle_secs: u64,
    /// Calls the gateway sends this server at once; the rest wait their
    /// turn, so a script's `asyncio.gather` cannot trip the server's rate
    /// limit. Builtin servers answer inside the daemon and are not limited
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: usize,
    /// Endpoint of a Streamable HTTP server; may hold `{{ op://... }}`
    /// references for a URL that carries a key, and is then never shown
    /// resolved
    #[serde(default)]
    pub url: Option<String>,
    /// Static headers sent with every HTTP request
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Whether a `url` server signs in with OAuth (`codemode-mcp oauth
    /// login <server>`); until then it is used anonymously, or reported as
    /// `needs_login` when it refuses anonymous clients
    #[serde(default)]
    pub oauth: bool,
    /// OAuth scopes to request; the server's advertised scopes when empty
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Client name sent during dynamic client registration
    #[serde(default)]
    pub client_name: Option<String>,
    /// Id of a client registered ahead of time, for authorization servers
    /// without dynamic client registration, such as Google's
    #[serde(default)]
    pub client_id: Option<String>,
    /// Secret of the `client_id` client; may hold `{{ op://... }}`
    /// references, read at login and stored with the tokens
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Extra query parameters for the authorization URL, such as Google's
    /// `access_type = "offline"`, without which it issues no refresh token
    #[serde(default)]
    pub authorization_params: BTreeMap<String, String>,
    /// Default policy for every tool of this server
    #[serde(default)]
    pub policy: Policy,
    /// Default grant for every `ask` tool of this server; `per_call` makes a
    /// tool the server renames or adds ask on every call until the config
    /// names it, instead of falling back to a session grant
    #[serde(default)]
    pub grant: GrantMode,
    /// Whether usage logs keep only tool names and outcomes for this server;
    /// defaults to true when `policy` is `ask`
    #[serde(default)]
    pub sensitive: Option<bool>,
    /// Per-tool overrides keyed by the upstream tool name
    #[serde(default)]
    pub tools: BTreeMap<String, ToolOverride>,
    /// Calls `codemode-mcp op warm` runs to front-load prompts on the Mac
    #[serde(default)]
    pub warm: Option<WarmConfig>,
    /// Arguments the gateway passes to every tool of this server that takes
    /// them; they disappear from the stubs, so scripts cannot get them wrong
    #[serde(default)]
    pub arguments: serde_json::Map<String, serde_json::Value>,
    /// Calls made once on each new connection, before the first other call
    /// on it, such as a login that grants the scopes the other tools check;
    /// they run inside that call, so it needs no approval of its own
    #[serde(default)]
    pub setup: Vec<WarmCall>,
    /// Other names agents search for this server by, such as `1password`
    /// for `onepassword`
    #[serde(default)]
    pub aliases: Vec<String>,
    /// A server the daemon serves itself instead of `command` or `url`
    #[serde(default)]
    pub builtin: Option<Builtin>,
    /// Whether the server only works with the owner at this Mac, such as
    /// 1Password's Environments server, which waits on the 1Password app's
    /// prompt here; while the owner is away its calls are refused at once,
    /// before anyone is asked to approve them
    #[serde(default)]
    pub needs_owner_here: bool,
}

/// A server served inside the daemon, which holds what it needs: the
/// 1Password reader and the Mac's screen
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Builtin {
    /// Types the username, password or one-time code of the 1Password login
    /// saved for the focused page into its focused field
    Logins,
    /// Writes 1Password values into an env file, approved once on whichever
    /// device the owner is at
    Secrets,
    /// Signs agents in to websites in their agent-browser sessions, and
    /// hands a step to the owner's phone
    Browser,
}

/// Per-tool settings that override the server defaults
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolOverride {
    /// Policy for this tool; the server policy when unset
    #[serde(default)]
    pub policy: Option<Policy>,
    /// How far one approval of this tool reaches; the server's `grant` when unset
    #[serde(default)]
    pub grant: Option<GrantMode>,
    /// How the result reaches scripts; see [`OutputMode`]
    #[serde(default)]
    pub output: Option<OutputMode>,
    /// JSON Schema of the result, used as if the upstream had declared it
    ///
    /// An upstream-declared schema wins over this one unless
    /// `force_output_schema` is set, so a schema written for a server that
    /// later documents its own stops applying without an edit here
    #[serde(default)]
    pub output_schema: Option<serde_json::Map<String, serde_json::Value>>,
    /// Use `output_schema` even when the upstream declares its own
    #[serde(default)]
    pub force_output_schema: bool,
    /// Branded types for string parameters, by parameter name
    ///
    /// A parameter listed here is typed as the named `NewType` of `str`, so
    /// only a value some tool returned with the same type passes the type
    /// check. Pair it with `x-codemode-type` in the `output_schema` of the
    /// tool that produces the value
    #[serde(default)]
    pub param_types: BTreeMap<String, String>,
}

/// How a tool's result is handed to scripts when the config overrides the default
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputMode {
    /// The result is the tool's text blocks joined with newlines, typed
    /// `str` and never parsed as JSON, whatever the upstream declares
    Text,
}

impl ToolOverride {
    fn validate(&self, server: &str, tool: &str) -> Result<(), ConfigError> {
        let at = format!("servers.{server}.tools.{tool}");
        if self.output.is_some() && self.output_schema.is_some() {
            return Err(ConfigError::Invalid(format!(
                "{at}: `output` and `output_schema` cannot be combined; text results have no schema"
            )));
        }
        if self.force_output_schema && self.output_schema.is_none() {
            return Err(ConfigError::Invalid(format!(
                "{at}: `force_output_schema` needs `output_schema`"
            )));
        }
        for (param, brand) in &self.param_types {
            if !is_brand_name(brand) {
                return Err(ConfigError::Invalid(format!(
                    "{at}: `param_types.{param}` must name a type that is a Python identifier starting with a capital letter, got `{brand}`"
                )));
            }
        }

        Ok(())
    }
}

/// Warm-up calls for one server
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmConfig {
    /// Calls made in order
    pub calls: Vec<WarmCall>,
}

/// One warm-up call
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmCall {
    /// Upstream tool name
    pub tool: String,
    /// Arguments passed as-is
    #[serde(default)]
    pub arguments: serde_json::Map<String, serde_json::Value>,
}

/// How to reach a server, derived from [`ServerConfig`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport<'a> {
    /// Spawn a child process and speak MCP over its stdio
    Stdio {
        /// Executable
        command: &'a str,
    },
    /// Connect to a Streamable HTTP endpoint
    Http {
        /// Endpoint URL as configured, which may hold `{{ op://... }}`
        /// references; read them with `OnePassword::resolve_url`
        url: &'a str,
    },
    /// Serve it inside the daemon
    Builtin(Builtin),
}

/// How strictly a call is held, loosest first: `allow`, `ask` with a
/// `session` grant, `ask` with a `per_call` grant, then `deny`
///
/// The grant only counts under `ask`, so under `allow` or `deny` it cannot
/// make one setting stricter than another
fn strictness(policy: Policy, grant: GrantMode) -> (Policy, Option<GrantMode>) {
    match policy {
        Policy::Ask => (policy, Some(grant)),
        Policy::Allow | Policy::Deny => (policy, None),
    }
}

impl ServerConfig {
    /// The transport this server uses; validation guarantees exactly one
    pub fn transport(&self) -> Option<Transport<'_>> {
        match (&self.command, &self.url, self.builtin) {
            (Some(command), None, None) => Some(Transport::Stdio { command }),
            (None, Some(url), None) => Some(Transport::Http { url }),
            (None, None, Some(builtin)) => Some(Transport::Builtin(builtin)),
            _ => None,
        }
    }

    /// Policy for a tool, preferring a per-tool override
    pub fn policy_for(&self, tool: &str) -> Policy {
        self.tools
            .get(tool)
            .and_then(|tool| tool.policy)
            .unwrap_or(self.policy)
    }

    /// The per-tool override for an upstream tool name
    pub fn tool_override(&self, tool: &str) -> Option<&ToolOverride> {
        self.tools.get(tool)
    }

    /// Grant mode for a tool whose policy is `ask`
    pub fn grant_for(&self, tool: &str) -> GrantMode {
        self.tools
            .get(tool)
            .and_then(|tool| tool.grant)
            .unwrap_or(self.grant)
    }

    /// Whether the setting for `tool` makes it stricter than the server
    /// defaults, so the tool would run with less protection without it
    ///
    /// A setting that only loosens a tool, or sets its output, is safe to
    /// lose when the server renames the tool: the renamed tool falls back to
    /// the stricter defaults
    pub fn tightens(&self, tool: &str) -> bool {
        let Some(setting) = self.tools.get(tool) else {
            return false;
        };

        let policy = setting.policy.unwrap_or(self.policy);
        let grant = setting.grant.unwrap_or(self.grant);
        strictness(policy, grant) > strictness(self.policy, self.grant)
    }

    /// Whether a call of `tool` waits on the owner rather than working, so
    /// the script's budget pauses while it runs: the `browser` builtin's
    /// `handoff`, which returns once the owner is done on their phone
    pub fn waits_on_owner(&self, tool: &str) -> bool {
        self.builtin == Some(Builtin::Browser) && tool == "handoff"
    }

    /// Whether logs must leave out this server's arguments, results and
    /// error text; unless set explicitly, true when the server or any of its
    /// tools asks for approval
    pub fn is_sensitive(&self) -> bool {
        self.sensitive.unwrap_or_else(|| {
            self.policy == Policy::Ask
                || self
                    .tools
                    .values()
                    .any(|tool| tool.policy == Some(Policy::Ask))
        })
    }

    fn validate(&self, name: &str) -> Result<(), ConfigError> {
        if !(1..=MAX_CONCURRENT).contains(&self.max_concurrent) {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}.max_concurrent must be from 1 to {MAX_CONCURRENT}"
            )));
        }
        for (tool, tool_override) in &self.tools {
            tool_override.validate(name, tool)?;
        }
        for (table, values) in [("headers", &self.headers), ("env", &self.env)] {
            for (key, value) in values {
                crate::secrets::check(value).map_err(|error| {
                    ConfigError::Invalid(format!("servers.{name}.{table}.{key}: {error}"))
                })?;
            }
        }
        if let Some(secret) = &self.client_secret {
            crate::secrets::check(secret).map_err(|error| {
                ConfigError::Invalid(format!("servers.{name}.client_secret: {error}"))
            })?;
        }
        if let Some(url) = &self.url {
            crate::secrets::UrlTemplate::parse(url)
                .map_err(|error| ConfigError::Invalid(format!("servers.{name}.url: {error}")))?;
        }

        if self.builtin.is_some() {
            return self.validate_builtin(name);
        }

        match (&self.command, &self.url) {
            (Some(_), Some(_)) => Err(ConfigError::Invalid(format!(
                "servers.{name}: set either `command` or `url`, not both"
            ))),
            (None, None) => Err(ConfigError::Invalid(format!(
                "servers.{name}: one of `command`, `url` or `builtin` is required"
            ))),
            (Some(_), None) if !self.headers.is_empty() => Err(ConfigError::Invalid(format!(
                "servers.{name}: `headers` only applies to `url` servers"
            ))),
            (None, Some(_))
                if !self.args.is_empty() || !self.env.is_empty() || self.cwd.is_some() =>
            {
                Err(ConfigError::Invalid(format!(
                    "servers.{name}: `args`, `env` and `cwd` only apply to `command` servers"
                )))
            }
            (Some(_), None) if self.oauth => Err(ConfigError::Invalid(format!(
                "servers.{name}: `oauth` only applies to `url` servers"
            ))),
            (None, Some(_)) if self.lazy => Err(ConfigError::Invalid(format!(
                "servers.{name}: `lazy` only applies to `command` servers"
            ))),
            _ if self.idle_secs == 0 => Err(ConfigError::Invalid(format!(
                "servers.{name}: `idle_secs` must be positive"
            ))),
            _ if !self.oauth
                && (!self.scopes.is_empty()
                    || self.client_name.is_some()
                    || self.client_id.is_some()
                    || self.client_secret.is_some()
                    || !self.authorization_params.is_empty()) =>
            {
                Err(ConfigError::Invalid(format!(
                    "servers.{name}: `scopes`, `client_name`, `client_id`, `client_secret` and `authorization_params` need `oauth = true`"
                )))
            }
            _ if self.client_secret.is_some() && self.client_id.is_none() => Err(
                ConfigError::Invalid(format!("servers.{name}: `client_secret` needs `client_id`")),
            ),
            // the name is only sent when registering, which a known id skips
            _ if self.client_name.is_some() && self.client_id.is_some() => {
                Err(ConfigError::Invalid(format!(
                    "servers.{name}: `client_name` only applies without `client_id`"
                )))
            }
            _ if self
                .authorization_params
                .keys()
                .any(|key| RESERVED_AUTHORIZATION_PARAMS.contains(&key.as_str())) =>
            {
                Err(ConfigError::Invalid(format!(
                    "servers.{name}: `authorization_params` cannot set {}, which the OAuth flow sets itself",
                    RESERVED_AUTHORIZATION_PARAMS.join(", ")
                )))
            }
            // the OAuth client owns the authorization header
            _ if self.oauth
                && self
                    .headers
                    .keys()
                    .any(|header| header.eq_ignore_ascii_case("authorization")) =>
            {
                Err(ConfigError::Invalid(format!(
                    "servers.{name}: an `authorization` header cannot be combined with `oauth`"
                )))
            }
            _ => Ok(()),
        }
    }

    /// A builtin runs in the daemon, so nothing about starting or reaching
    /// a process applies
    fn validate_builtin(&self, name: &str) -> Result<(), ConfigError> {
        if self.command.is_some() || self.url.is_some() {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}: set one of `command`, `url` or `builtin`"
            )));
        }
        let process = !self.args.is_empty()
            || !self.env.is_empty()
            || self.cwd.is_some()
            || self.lazy
            || !self.headers.is_empty()
            || self.oauth
            || !self.scopes.is_empty()
            || self.client_name.is_some()
            || self.client_id.is_some()
            || self.client_secret.is_some()
            || !self.authorization_params.is_empty()
            || !self.setup.is_empty()
            || self.warm.is_some();
        if process {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}: a `builtin` server takes no `args`, `env`, `cwd`, `lazy`, \
                 `headers`, OAuth settings, `setup` or `warm`"
            )));
        }

        match self.builtin {
            Some(Builtin::Logins) => self.validate_logins(name),
            Some(Builtin::Secrets) => self.validate_secrets(name),
            Some(Builtin::Browser) => self.validate_browser(name),
            None => Ok(()),
        }
    }

    /// Every fill must ask, once per call: a default `allow`, or a session
    /// grant, would let an agent type a password as often as it likes
    fn validate_logins(&self, name: &str) -> Result<(), ConfigError> {
        if let Some(tool) = self
            .tools
            .keys()
            .find(|tool| !LOGINS_TOOLS.contains(&tool.as_str()))
        {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}.tools.{tool}: the logins server has only {}",
                LOGINS_TOOLS.join(" and ")
            )));
        }
        if self.policy_for("fill") != Policy::Ask || self.grant_for("fill") != GrantMode::PerCall {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}: the logins server's `fill` must ask on every call; set \
                 `policy = \"ask\"` and `tools.fill.grant = \"per_call\"`"
            )));
        }

        Ok(())
    }

    /// Every fill must ask, once per call, as for the logins server; a
    /// handoff asks the owner on their phone anyway, so it may be allowed
    fn validate_browser(&self, name: &str) -> Result<(), ConfigError> {
        if let Some(tool) = self
            .tools
            .keys()
            .find(|tool| !BROWSER_TOOLS.contains(&tool.as_str()))
        {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}.tools.{tool}: the browser server has only {}",
                BROWSER_TOOLS.join(" and ")
            )));
        }
        if self.policy_for("fill") != Policy::Ask || self.grant_for("fill") != GrantMode::PerCall {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}: the browser server's `fill` must ask on every call; set \
                 `policy = \"ask\"` and `tools.fill.grant = \"per_call\"`"
            )));
        }

        Ok(())
    }

    /// The device prompts of `write_env`, naming the file, and of
    /// `find_references`, naming the query, are the approval, so the gateway
    /// asking first would only ask twice
    fn validate_secrets(&self, name: &str) -> Result<(), ConfigError> {
        if let Some(tool) = self
            .tools
            .keys()
            .find(|tool| !SECRETS_TOOLS.contains(&tool.as_str()))
        {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}.tools.{tool}: the secrets server has only {}",
                SECRETS_TOOLS.join(" and ")
            )));
        }
        if let Some(tool) = SECRETS_TOOLS
            .into_iter()
            .find(|tool| self.policy_for(tool) == Policy::Ask)
        {
            return Err(ConfigError::Invalid(format!(
                "servers.{name}: the secrets server's `{tool}` asks the owner on its own, so it \
                 cannot also be `ask`; leave the policy unset"
            )));
        }

        Ok(())
    }
}

/// `text` without the `allow` entry of its `[companion]` table, however it
/// is written; `None` when there is none, or the text is not TOML. Edited as
/// TOML, so text inside a string that only looks like that table is kept,
/// and so are the comments and layout around it
fn without_companion_allow(text: &str) -> Option<String> {
    let mut document: toml_edit::DocumentMut = text.parse().ok()?;
    document
        .get_mut("companion")?
        .as_table_like_mut()?
        .remove("allow")?;

    Some(document.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("test.toml"))
    }

    /// The report interval is bounded by how long the hub lists a spoke's
    /// browser after a report, so a spoke never drops off between two
    #[test]
    fn a_spokes_browser_report_interval_stays_inside_the_hubs_window()
    -> Result<(), Box<dyn std::error::Error>> {
        let hub = |line: &str| parse(&format!("[hub]\nhost = \"mac-mini\"\n{line}"));

        let default = hub("")?.hub.ok_or("no hub section")?;
        assert_eq!(default.browser_report_secs, MAX_BROWSER_REPORT_SECS);
        let set = hub("browser_report_secs = 5")?
            .hub
            .ok_or("no hub section")?;
        assert_eq!(set.browser_report_secs, 5);
        for refused in ["browser_report_secs = 0", "browser_report_secs = 31"] {
            let error = hub(refused).err().ok_or(refused)?;
            assert!(
                error
                    .to_string()
                    .contains("hub.browser_report_secs must be 1 to 30"),
                "{error}"
            );
        }

        Ok(())
    }

    #[test]
    fn an_include_merges_a_shared_file_under_this_macs_own()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            std::env::temp_dir().join(format!("codemode-include-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(directory.join("shared"))?;
        let shared = directory.join("shared/servers.toml");
        std::fs::write(
            &shared,
            "[servers.mail]\ncommand = \"mail-mcp\"\n\
             env = { SECRET = \"{{ op://Dev/mail/credential }}\" }\n",
        )?;
        let path = directory.join("config.toml");
        // relative to the including file; the values only this Mac has stay
        // here, including keys inside a shared table
        std::fs::write(
            &path,
            "include = [\"shared/servers.toml\"]\n\
             public_origin = \"https://mini.example.ts.net\"\n\n\
             [servers.mail.env]\nUSER = \"owner@example.com\"\n",
        )?;

        let config = Config::load(&path)?;
        let mail = &config.servers["mail"];
        assert_eq!(mail.command.as_deref(), Some("mail-mcp"));
        assert_eq!(
            mail.env.keys().map(String::as_str).collect::<Vec<_>>(),
            ["SECRET", "USER"]
        );
        assert_eq!(config.public_origin(), "https://mini.example.ts.net");
        // pairing appends to the including file, not the shared one
        assert_eq!(config.path(), Some(path.as_path()));

        // a value set in both is refused by name rather than overridden
        let clash = directory.join("clash.toml");
        std::fs::write(
            &clash,
            "include = [\"shared/servers.toml\"]\n[servers.mail]\ncommand = \"other\"\n",
        )?;
        let refused = Config::load(&clash).err().map(|error| error.to_string());
        let refused = refused.unwrap_or_default();
        assert!(
            refused.contains("`servers.mail.command`")
                && refused.contains(&shared.display().to_string())
                && refused.contains(&clash.display().to_string()),
            "{refused}"
        );

        // an unknown field in the shared file still fails the load
        std::fs::write(
            &shared,
            "[servers.mail]\ncommand = \"mail-mcp\"\ntypo = 1\n",
        )?;
        let refused = Config::load(&path).err();
        assert!(
            matches!(&refused, Some(error @ ConfigError::ParseIncluded { .. })
                if error.to_string().contains(&shared.display().to_string())),
            "{refused:?}"
        );

        // a shared file cannot add a peer the gateway would trust, nor
        // include further files
        let id = iroh::SecretKey::from_bytes(&[7; 32]).public();
        for text in [
            format!("[[secrets.companions]]\nname = \"mba\"\nid = \"{id}\"\n"),
            "include = [\"../config.toml\"]\n".to_owned(),
        ] {
            std::fs::write(&shared, text)?;
            let refused = Config::load(&path).err().map(|error| error.to_string());
            assert!(
                refused
                    .as_deref()
                    .is_some_and(|refused| refused.contains("may hold only [servers]")),
                "{refused:?}"
            );
        }

        // a missing file names itself
        std::fs::remove_file(&shared)?;
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::Read { path: missing, .. }) if missing == shared
        ));

        std::fs::remove_dir_all(&directory)?;

        Ok(())
    }

    #[test]
    fn parses_both_transports_and_overrides() -> Result<(), ConfigError> {
        let config = parse(
            r#"
            listen = "127.0.0.1:9000"

            [servers.docs]
            url = "https://example.com/mcp"
            headers = { "x-team" = "a" }

            [servers.op]
            command = "op-mcp"
            args = ["--stdio"]
            policy = "ask"

            [servers.op.tools.delete_item]
            policy = "deny"

            [servers.op.tools.create_environment]
            grant = "per_call"
            "#,
        )?;

        assert_eq!(config.listen.port(), 9000);
        assert_eq!(
            config.servers["docs"].transport(),
            Some(Transport::Http {
                url: "https://example.com/mcp"
            })
        );
        assert_eq!(config.servers["op"].policy_for("list"), Policy::Ask);
        assert_eq!(config.servers["op"].policy_for("delete_item"), Policy::Deny);
        assert_eq!(
            config.servers["op"].policy_for("create_environment"),
            Policy::Ask
        );
        assert_eq!(
            config.servers["op"].grant_for("create_environment"),
            GrantMode::PerCall
        );
        assert_eq!(config.servers["op"].grant_for("list"), GrantMode::Session);
        assert!(config.servers["op"].is_sensitive());
        assert!(config.servers["op"].tightens("delete_item"));
        assert!(config.servers["op"].tightens("create_environment"));
        assert!(!config.servers["op"].tightens("list"));
        assert!(!config.servers["docs"].is_sensitive());

        Ok(())
    }

    #[test]
    fn a_server_grant_is_the_default_and_loosening_settings_do_not_tighten()
    -> Result<(), ConfigError> {
        let config = parse(
            r#"
            [servers.mail]
            url = "https://example.com/mcp"
            policy = "ask"
            grant = "per_call"
            tools.list_mails.grant = "session"
            tools.get_mail = { policy = "allow" }
            tools.delete_mail.policy = "deny"
            tools.get_mail_html.output = "text"

            [servers.docs]
            url = "https://example.com/docs"
            tools.search = { policy = "ask", grant = "per_call" }
            tools.fetch.grant = "per_call"

            [servers.locked]
            url = "https://example.com/locked"
            policy = "deny"
            tools.read = { policy = "ask", grant = "per_call" }

            [servers.shared]
            url = "https://example.com/shared"
            policy = "ask"
            tools.write.grant = "per_call"
            "#,
        )?;
        let mail = &config.servers["mail"];

        // a tool the config does not name, such as one the server renamed,
        // asks every call
        assert_eq!(mail.grant_for("send_mail"), GrantMode::PerCall);
        assert_eq!(mail.grant_for("list_mails"), GrantMode::Session);
        assert!(!mail.tightens("list_mails"));
        assert!(!mail.tightens("get_mail"));
        assert!(!mail.tightens("get_mail_html"));
        assert!(mail.tightens("delete_mail"));

        // under `allow` a grant alone changes nothing, while asking does
        let docs = &config.servers["docs"];
        assert!(docs.tightens("search"));
        assert!(!docs.tightens("fetch"));

        // asking on every call is still looser than the `deny` it replaces,
        // while `per_call` over a `session` server grant is stricter
        assert!(!config.servers["locked"].tightens("read"));
        assert!(config.servers["shared"].tightens("write"));

        Ok(())
    }

    #[test]
    fn rejects_unknown_fields_and_ambiguous_servers() {
        assert!(parse("surprise = 1").is_err());
        assert!(parse("[servers.a]\ncommand = \"x\"\nurl = \"http://y\"").is_err());
        assert!(parse("[servers.a]\npolicy = \"allow\"").is_err());
        assert!(parse("[servers.a]\nurl = \"not a url\"").is_err());
        // a url that is one reference is refused, with or without oauth
        for oauth in ["", "\noauth = true"] {
            let refused = parse(&format!(
                "[servers.a]\nurl = \"{{{{ op://Dev/zoho/credential }}}}\"{oauth}"
            ));
            assert!(
                matches!(&refused, Err(ConfigError::Invalid(message)) if message.contains("https://host/mcp/{{ op://Vault/Item/key }}")),
                "{refused:?}"
            );
        }
        assert!(parse("[servers.a]\nurl = \"{{ op://Dev/zoho\"").is_err());
        assert!(
            parse("[servers.a]\nurl = \"https://h/{{ op://Dev/zoho/key }}/m\"\noauth = true")
                .is_ok()
        );
        assert!(parse("admin_listen = \"0.0.0.0:7682\"").is_err());
        for host in [
            "https://{{ op://Dev/zoho/key }}.example.com/m",
            "https:///{{ op://Dev/zoho/key }}/m/{{ op://Dev/zoho/key }}",
        ] {
            assert!(
                parse(&format!("[servers.a]\nurl = \"{host}\"")).is_err(),
                "{host}"
            );
        }
        assert!(
            parse("[servers.a]\nurl = \"https://h.com?key={{ op://Dev/zoho/key }}\"\noauth = true")
                .is_ok()
        );
        assert!(parse("[servers.a]\ncommand = \"x\"\noauth = true").is_err());
        assert!(parse("[servers.a]\nurl = \"https://y\"\nscopes = [\"s\"]").is_err());
        assert!(parse("[servers.a]\nurl = \"https://y\"\nclient_id = \"c\"").is_err());
        assert!(
            parse("[servers.a]\nurl = \"https://y\"\noauth = true\nclient_secret = \"s\"").is_err()
        );
        assert!(
            parse("[servers.a]\nurl = \"https://y\"\noauth = true\nclient_id = \"c\"\nclient_name = \"n\"")
                .is_err()
        );
        assert!(
            parse("[servers.a]\nurl = \"https://y\"\noauth = true\nauthorization_params = { state = \"x\" }")
                .is_err()
        );
        assert!(
            parse("[servers.a]\nurl = \"https://y\"\noauth = true\nheaders = { Authorization = \"Bearer abcdef\" }")
                .is_err()
        );
    }

    #[test]
    fn companion_settings_are_checked_when_the_config_loads() {
        // ids must be points on the curve, so a made-up hex string will not do
        let id = iroh::SecretKey::from_bytes(&[7; 32]).public();
        let peer = |name: &str| format!("{{ name = \"{name}\", id = \"{id}\" }}");
        let secrets = |entries: &[String], extra: &str| {
            parse(&format!(
                "[secrets]\n{extra}\ncompanions = [{}]",
                entries.join(", ")
            ))
        };

        assert!(secrets(&[peer("mba")], "").is_ok());
        assert!(secrets(&[peer("mba"), peer("mba")], "").is_err());
        assert!(secrets(&[peer(" ")], "").is_err());
        // with discovery off a companion can only be reached at known addresses
        assert!(secrets(&[peer("mba")], "discovery = false").is_err());
        assert!(parse("[secrets]\ncompanions = [{ name = \"mba\", id = \"not-an-id\" }]").is_err());

        // names and references from a ticket reach the companion's Touch ID
        // prompt, so none may pass for the prompt's own wording
        let named = |name: &str| {
            parse(&format!(
                "[companion]\ngateway = \"{id}\"\ngateway_name = \"{name}\""
            ))
        };
        assert!(named("Praveens-Mac-mini").is_ok());
        assert!(named("main\\napprove to continue").is_err());
        assert!(named("main\\u202e").is_err());
        assert!(named("").is_err());
        assert!(named(&"m".repeat(64)).is_err());
        assert!(secrets(&[peer("mba\\nok")], "").is_err());
    }

    #[test]
    fn a_companion_allow_list_is_stripped_and_the_rest_kept() {
        let id = iroh::SecretKey::from_bytes(&[7; 32]).public();
        let old = format!(
            "# paired by codemode-mcp\n[companion]\ngateway = \"{id}\"\n\
             allow = [\n  \"op://Dev/a [x]/credential\", # first\n  \"op://Dev/b/credential\",\n]\n\
             create_vaults = [\"Personal\"]\n\n[servers.allow]\nallow = 1\n"
        );
        let stripped = without_companion_allow(&old).unwrap_or_default();

        assert_eq!(
            stripped,
            format!(
                "# paired by codemode-mcp\n[companion]\ngateway = \"{id}\"\n\
                 create_vaults = [\"Personal\"]\n\n[servers.allow]\nallow = 1\n"
            )
        );
        assert_eq!(without_companion_allow(&stripped), None);
        let one_line = format!("[companion]\ngateway = \"{id}\"\nallow = [\"op://V/i/f\"]\n");
        let stripped = without_companion_allow(&one_line).unwrap_or_default();
        assert!(parse(&stripped).is_ok(), "{stripped}");

        // a string that only looks like the table is kept, and a quoted key
        // or dotted form is still found
        let lookalike = "[servers.x]\ncommand = \"x\"\nenv = { NOTE = \"\"\"\n[companion]\nallow = [1]\n\"\"\" }\n";
        assert_eq!(without_companion_allow(lookalike), None);
        let quoted = format!("[companion]\ngateway = \"{id}\"\n\"allow\" = []\n");
        assert_eq!(
            without_companion_allow(&quoted).as_deref(),
            Some(format!("[companion]\ngateway = \"{id}\"\n").as_str())
        );
        let dotted = format!("companion.gateway = \"{id}\"\ncompanion.allow = []\n");
        assert_eq!(
            without_companion_allow(&dotted).as_deref(),
            Some(format!("companion.gateway = \"{id}\"\n").as_str())
        );
    }

    #[test]
    fn the_logins_server_asks_on_every_fill() {
        let server = "[servers.logins]\nbuiltin = \"logins\"\npolicy = \"ask\"\n\
                      tools.fill.grant = \"per_call\"\n";
        assert!(parse(server).is_ok());
        // logins come from 1Password by site now, so `list` is gone
        assert!(parse(&format!("{server}tools.list.policy = \"allow\"\n")).is_err());
        assert!(parse("[servers.logins]\nbuiltin = \"logins\"\ncommand = \"x\"").is_err());
        assert!(parse("[servers.logins]\nbuiltin = \"logins\"\nlazy = true").is_err());
        // a fill must ask on every call
        assert!(parse("[servers.logins]\nbuiltin = \"logins\"").is_err());
        assert!(parse("[servers.logins]\nbuiltin = \"logins\"\npolicy = \"ask\"").is_err());
        assert!(
            parse(
                "[servers.logins]\nbuiltin = \"logins\"\npolicy = \"ask\"\n\
                 tools.fill.grant = \"per_call\"\ntools.fil.grant = \"per_call\""
            )
            .is_err()
        );
    }
}

use anyhow::{Context, Result};
use appmesh::{OAuthConfig, TokenSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_WSS_PORT: u16 = 6063;

/// Same override the daemon applies on config.yaml (it also creates the leaf
/// when the file lacks it), so the CLI's local transport inference must honor
/// it too. See docs/source/TLS.md.
pub const ENV_REST_SSL_ENABLED: &str = "APPMESH_REST_SSL_SSLEnabled";

/// Deployment env names; the single spelling of each key.
pub const ENV_API_SECRET: &str = "APPMESH_API_SECRET";
pub const ENV_API_KEY: &str = "APPMESH_API_KEY";
pub const ENV_BEARER_TOKEN: &str = "APPMESH_BEARER_TOKEN";
pub const ENV_CLI_HOME: &str = "APPMESH_CLI_HOME";
pub const ENV_INSTALL_HOME: &str = "APPMESH_HOME";
pub const ENV_WORK_DIR: &str = "APPMESH_WORK_DIR";
pub const ENV_BASE_WORK_DIR: &str = "APPMESH_BaseConfig_WorkingDirectory";
pub const ENV_AUTH_ALLOW_HTTP: &str = "APPMESH_AUTH_ALLOW_HTTP";
pub const ENV_AUTH_ACCESS_URL: &str = "APPMESH_AUTH_ACCESS_URL";

/// Persisted config version 2: endpoint transport, verification, absolute CA path.
pub const CONFIG_VERSION: u32 = 2;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct CliConfig {
    #[serde(default)]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_port: Option<u16>,
    /// CA bundle trusted for last_host, remembered from `--ca-cert` at logon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ca_cert: Option<PathBuf>,
    /// The last endpoint speaks plaintext (ws://) instead of TLS (wss://).
    #[serde(default)]
    pub last_plain: bool,
    /// The last endpoint's certificate is verified while connecting.
    #[serde(default = "verify_by_default")]
    pub last_verify_server: bool,
}

fn verify_by_default() -> bool {
    true
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            last_host: None,
            last_port: None,
            last_ca_cert: None,
            last_plain: false,
            last_verify_server: true,
        }
    }
}

/// The endpoint the CLI last reached, replayable without flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RememberedEndpoint {
    pub host: String,
    pub port: u16,
    pub plain: bool,
    pub verify_server: bool,
    pub ca_cert: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct DaemonTlsConfig {
    pub ca_cert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub verify_server: bool,
    // A ws:// or http:// endpoint: the daemon listener is plaintext.
    pub plain: bool,
}

impl Default for DaemonTlsConfig {
    fn default() -> Self {
        Self { ca_cert: None, client_cert: None, client_key: None, verify_server: true, plain: false }
    }
}

fn app_dir_name() -> &'static str {
    #[cfg(any(windows, target_os = "macos"))]
    {
        "AppMesh"
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        "appmesh"
    }
}

pub fn config_dir() -> PathBuf {
    resolve_config_dir(state_root().as_deref())
}

fn session_dir() -> PathBuf {
    resolve_session_dir(state_root().as_deref())
}

/// Isolated CLI state root; separate from APPMESH_HOME (daemon install dir).
fn state_root() -> Option<PathBuf> {
    std::env::var(ENV_CLI_HOME)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Keep the on-disk layout under the chosen base: the app-named directory with
/// the config file inside it, and the `oauth` leaf for sessions.
fn resolve_config_dir(state_root: Option<&Path>) -> PathBuf {
    let base = match state_root {
        Some(root) => root.to_path_buf(),
        None => dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")),
    };
    let dir = base.join(app_dir_name());
    let _ = std::fs::create_dir_all(&dir);
    set_mode(&dir, 0o700);
    dir
}

fn resolve_session_dir(state_root: Option<&Path>) -> PathBuf {
    let base = match state_root {
        Some(root) => root.to_path_buf(),
        None => dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".")),
    };
    let dir = base.join(app_dir_name()).join("oauth");
    let _ = std::fs::create_dir_all(&dir);
    set_mode(&dir, 0o700);
    dir
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub version: u32,
    pub engine_endpoint: String,
    pub oauth: OAuthConfig,
    pub tokens: TokenSet,
    /// The signed-in principal's display name (or shortened principal id), so a
    /// logon can name the session it displaces. Sessions written before this
    /// field existed, and writers that cannot know it, carry `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
}

impl StoredSession {
    pub fn new(engine_endpoint: String, oauth: OAuthConfig, tokens: TokenSet, principal: Option<String>) -> Self {
        Self { version: 1, engine_endpoint, oauth, tokens, principal }
    }
}

fn config_path() -> PathBuf {
    config_dir().join(".appmesh.config")
}

pub fn shell_history_path() -> PathBuf {
    config_dir().join(".appmesh.shell.history")
}

pub fn chat_history_path() -> PathBuf {
    config_dir().join(".appmesh.chat.history")
}

fn session_file(session: &StoredSession) -> PathBuf {
    session_file_at(&session_dir(), session)
}

fn session_file_at(dir: &Path, session: &StoredSession) -> PathBuf {
    let material = format!(
        "{}\n{}\n{}\n{}",
        session.engine_endpoint,
        session.oauth.issuer,
        session.oauth.client_id,
        session.oauth.audience.as_deref().unwrap_or_default()
    );
    let digest = Sha256::digest(material.as_bytes());
    let name = digest.iter().map(|byte| format!("{:02x}", byte)).collect::<String>();
    dir.join(format!("{}.json", name))
}

/// Atomically persist a complete token set and its issuer/client/audience binding.
/// Refresh tokens remain in this CLI-owned file and are never copied to the Engine.
pub fn save_session(session: &StoredSession) -> Result<()> {
    save_session_in(&session_dir(), session)
}

fn save_session_in(dir: &Path, session: &StoredSession) -> Result<()> {
    ensure_private_directory(dir)?;
    // Read the victims before the write below supersedes them: a logon that
    // displaces a different principal for this endpoint was the silent
    // identity-swap foot-gun, so name what it replaces.
    let displaced = displaced_principals(dir, session);
    if let Some(notice) = replacement_notice(&session.engine_endpoint, &displaced, session.principal.as_deref()) {
        eprintln!("{}", notice);
    }
    let path = session_file_at(dir, session);
    let bytes = serde_json::to_vec_pretty(session).context("serialize OAuth session")?;
    let mut temp = tempfile::NamedTempFile::new_in(dir).context("create OAuth session file")?;
    set_mode_result(temp.path(), 0o600)?;
    temp.write_all(&bytes).context("write OAuth session")?;
    temp.write_all(b"\n").context("write OAuth session terminator")?;
    temp.as_file().sync_all().context("sync OAuth session")?;
    temp.persist(&path).map_err(|error| error.error).context("install OAuth session")?;
    set_mode_result(&path, 0o600)?;
    #[cfg(unix)]
    std::fs::File::open(dir).and_then(|directory| directory.sync_all()).context("sync OAuth session directory")?;

    // Exactly one active OAuth identity is selected per Engine endpoint. Remove stale
    // profiles only after the new session is durable.
    for entry in std::fs::read_dir(dir).context("list OAuth sessions")? {
        let entry = entry?;
        let candidate = entry.path();
        if candidate == path || candidate.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        if let Ok(existing) = read_session_file(&candidate) {
            if existing.engine_endpoint == session.engine_endpoint {
                std::fs::remove_file(candidate).context("remove superseded OAuth session")?;
            }
        }
    }
    Ok(())
}

/// Principals of the stored sessions for this endpoint that this write is
/// about to supersede. Unreadable files have no name to report and are skipped.
fn displaced_principals(dir: &Path, session: &StoredSession) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut principals = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path();
        if candidate.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        if let Ok(existing) = read_session_file(&candidate) {
            if existing.engine_endpoint == session.engine_endpoint {
                if let Some(previous) = existing.principal {
                    if !principals.contains(&previous) {
                        principals.push(previous);
                    }
                }
            }
        }
    }
    principals
}

/// The one-line notice for a write that displaces a stored session of another
/// principal at the same endpoint; None when nothing is being displaced.
fn replacement_notice(endpoint: &str, displaced: &[String], current: Option<&str>) -> Option<String> {
    let mut replaced: Vec<&str> = Vec::new();
    for previous in displaced {
        if Some(previous.as_str()) != current && !replaced.contains(&previous.as_str()) {
            replaced.push(previous.as_str());
        }
    }
    (!replaced.is_empty())
        .then(|| format!("Notice: this sign-in replaces the stored session of {} for {}.", replaced.join(", "), endpoint))
}

pub fn load_session(engine_endpoint: &str) -> Result<Option<StoredSession>> {
    load_session_from(&session_dir(), engine_endpoint)
}

/// One unreadable, corrupt, or unsafe session file must not block the other
/// candidates: skip it with a warning and keep scanning. Unusable files are
/// never returned; only a directory where every candidate failed is an error.
fn load_session_from(dir: &Path, engine_endpoint: &str) -> Result<Option<StoredSession>> {
    ensure_private_directory(dir)?;
    let mut attempted = 0_usize;
    let mut failed = 0_usize;
    let mut last_error: Option<anyhow::Error> = None;
    for entry in std::fs::read_dir(dir).context("list OAuth sessions")? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        attempted += 1;
        let session = match read_session_file(&path) {
            Ok(session) => session,
            Err(error) => {
                eprintln!("Warning: skipping OAuth session file {}: {}", path.display(), error);
                failed += 1;
                last_error = Some(error);
                continue;
            }
        };
        if session.engine_endpoint == engine_endpoint {
            return Ok(Some(session));
        }
    }
    if attempted > 0 && attempted == failed {
        let error = last_error.expect("failed counter without an error");
        return Err(error.context("no usable OAuth session file"));
    }
    Ok(None)
}

pub fn delete_session(session: &StoredSession) -> Result<()> {
    let path = session_file(session);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove OAuth session {}", path.display())),
    }
}

/// Cross-process mutex for one session file. Concurrent `appm` starts share a
/// single refresh token; without serialization two refreshes race, the rotation
/// invalidates the loser's grant, and every later command demands a fresh
/// `appm logon`.
pub struct SessionLock {
    path: PathBuf,
    pid: u32,
}

const SESSION_LOCK_STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(10);
const SESSION_LOCK_WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);
/// A readable holder pid is trusted for far longer than the plain stale
/// window, so a slow token refresh keeps its lock; only a pid that has held
/// for minutes (a recycled pid or a zombie) is declared gone.
const HOLDER_PID_STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(120);

impl SessionLock {
    /// Blocks until the lock is acquired. A holder that died without releasing
    /// is recovered once its recorded pid is gone; a lock without a readable
    /// pid still falls back to the stale window.
    pub fn acquire(session: &StoredSession) -> Result<Self> {
        let dir = session_dir();
        ensure_private_directory(&dir)?;
        let path = session_file(session).with_extension("lock");
        Self::acquire_at(&path)
    }

    fn acquire_at(path: &Path) -> Result<Self> {
        let pid = std::process::id();
        let deadline = std::time::Instant::now() + SESSION_LOCK_WAIT_LIMIT;
        loop {
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    // Name the holder so a waiter can tell a live process from a
                    // crashed one; a failed write only costs the mtime fallback.
                    let _ = write!(file, "{}", pid);
                    return Ok(Self { path: path.to_path_buf(), pid });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if lock_holder_dead(path) {
                        let _ = std::fs::remove_file(path);
                        continue;
                    }
                    if std::time::Instant::now() > deadline {
                        anyhow::bail!("timed out waiting for the OAuth session lock {}", path.display());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("create OAuth session lock {}", path.display()))
                }
            }
        }
    }
}

/// True when the lock's holder is provably gone: the recorded pid is dead, or
/// the file is older than the stale window (the holder died between creating
/// the file and writing its pid, or a recycled pid / a zombie now answers for
/// the holder). A live holder is trusted far longer than the plain stale
/// window, but not forever.
fn lock_holder_dead(path: &Path) -> bool {
    let content = std::fs::read_to_string(path).unwrap_or_default();
    if let Ok(pid) = content.trim().parse::<u32>() {
        if pid == std::process::id() {
            // Pid reuse: this process is a waiter, never the holder, so the
            // file's age is the only signal left.
        } else if !process_alive(pid) {
            return true;
        } else {
            // A live pid outranks the plain stale window: a holder refreshing
            // tokens can outlast it. Only a holder that has held for many
            // times the window is declared gone — that is the recycled-pid or
            // zombie case, not a slow refresh.
            return lock_older_than(path, HOLDER_PID_STALE_AFTER);
        }
    }
    lock_older_than(path, SESSION_LOCK_STALE_AFTER)
}

fn lock_older_than(path: &Path, limit: std::time::Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age > limit)
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    // Signal 0 only probes existence; EPERM still means the process is there.
    let sent = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
    sent || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::System::Threading::OpenProcess;
    // PROCESS_QUERY_LIMITED_INFORMATION; a handle means the pid still exists.
    let handle = unsafe { OpenProcess(0x1000, 0, pid) };
    if !handle.is_null() {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        return true;
    }
    false
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        // Remove the lock only while it still names this process: a waiter may
        // already have stolen a lock we held past its holder's lifetime.
        let ours = std::fs::read_to_string(&self.path)
            .is_ok_and(|content| content.trim().parse::<u32>() == Ok(self.pid));
        if ours {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// What a session-file mutation should do after re-reading the file under the
/// cross-process lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionUpdate {
    /// The on-disk session still holds the refresh token this update started
    /// from; persist the new token set.
    Write,
    /// A parallel process already refreshed past this update; its on-disk token
    /// set is the only live one, so adopt it instead of clobbering.
    Adopt(TokenSet),
    /// The session is gone or rebound to another identity; touch nothing.
    Skip,
}

/// Decide a token update against the latest on-disk session. Refresh-token
/// rotation allows exactly one consumer per grant: once the disk no longer
/// holds the refresh token this update consumed, a parallel CLI won the
/// rotation and writing our tokens would destroy the working session.
pub fn decide_session_update(
    used_refresh: Option<&str>,
    disk: Option<&StoredSession>,
    binding: &StoredSession,
) -> SessionUpdate {
    let Some(disk) = disk else { return SessionUpdate::Skip };
    if disk.engine_endpoint != binding.engine_endpoint || disk.oauth != binding.oauth {
        return SessionUpdate::Skip;
    }
    if disk.tokens.refresh_token.as_deref() == used_refresh {
        SessionUpdate::Write
    } else {
        SessionUpdate::Adopt(disk.tokens.clone())
    }
}

/// Hold the cross-process session lock and hand the caller the freshest
/// on-disk session, so every session-file mutation decides against state it
/// just observed. The caller's result is returned with the lock released.
pub fn with_session_lock<T>(session: &StoredSession, update: impl FnOnce(Option<StoredSession>) -> Result<T>) -> Result<T> {
    let _guard = SessionLock::acquire(session)?;
    let latest = load_session(&session.engine_endpoint).ok().flatten();
    update(latest)
}

fn read_session_file(path: &Path) -> Result<StoredSession> {
    ensure_private_file(path)?;
    let bytes = std::fs::read(path).with_context(|| format!("read OAuth session {}", path.display()))?;
    let session: StoredSession =
        serde_json::from_slice(&bytes).with_context(|| format!("parse OAuth session {}", path.display()))?;
    if session.version != 1 || session.tokens.access_token.trim().is_empty() {
        anyhow::bail!("unsupported or incomplete OAuth session")
    }
    Ok(session)
}

fn ensure_private_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))?;
    set_mode_result(path, 0o700)?;
    Ok(())
}

fn ensure_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!("OAuth session {} is accessible by another user", path.display());
        }
    }
    #[cfg(windows)]
    {
        if !crate::util::winacl::is_restricted(path)? {
            anyhow::bail!("OAuth session {} is accessible by another user", path.display());
        }
    }
    Ok(())
}

/// Remember the endpoint with the transport settings that reached it.
pub fn save_last_endpoint(endpoint: &RememberedEndpoint) {
    let cfg = CliConfig {
        version: CONFIG_VERSION,
        last_host: Some(endpoint.host.clone()),
        last_port: Some(endpoint.port),
        last_ca_cert: endpoint.ca_cert.as_deref().and_then(pin_ca_path),
        last_plain: endpoint.plain,
        last_verify_server: endpoint.verify_server,
    };
    persist_config(&cfg);
}

/// Pin the CA to an absolute path; symlinks stay unresolved so rotation behind the link survives.
/// A path that no longer resolves is not remembered.
fn pin_ca_path(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().ok()?.join(path) };
    absolute.exists().then_some(absolute)
}

pub fn load_last_endpoint() -> Option<RememberedEndpoint> {
    let cfg = load_config_at(&config_path())?;
    remembered_endpoint(&cfg)
}

fn remembered_endpoint(cfg: &CliConfig) -> Option<RememberedEndpoint> {
    Some(RememberedEndpoint {
        host: cfg.last_host.clone()?,
        port: cfg.last_port.unwrap_or(DEFAULT_WSS_PORT),
        plain: cfg.last_plain,
        verify_server: cfg.last_verify_server,
        ca_cert: cfg.last_ca_cert.clone(),
    })
}

/// Read the persisted config. A newer CLI's file is returned untouched:
/// rewriting it from this version would drop that format's fields.
fn load_config_at(path: &Path) -> Option<CliConfig> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

fn persist_config(cfg: &CliConfig) {
    let path = config_path();
    // Never replace a newer CLI's file: this version would drop its fields.
    if let Some(existing) = load_config_at(&path) {
        if existing.version > CONFIG_VERSION {
            return;
        }
    }
    persist_config_at(&path, cfg);
}

fn persist_config_at(path: &Path, cfg: &CliConfig) {
    let Ok(content) = serde_json::to_string_pretty(cfg) else {
        return;
    };
    // Replace atomically: a parallel CLI may read at any time.
    let Some(dir) = path.parent() else {
        return;
    };
    let Ok(mut temp) = tempfile::NamedTempFile::new_in(dir) else {
        let _ = std::fs::write(path, content + "\n");
        set_mode(path, 0o600);
        return;
    };
    let written = set_mode_result(temp.path(), 0o600).is_ok()
        && temp.write_all(content.as_bytes()).is_ok()
        && temp.write_all(b"\n").is_ok();
    if !written {
        return;
    }
    if temp.persist(path).is_ok() {
        set_mode(path, 0o600);
    }
}

/// Resolve the daemon's effective plaintext state: the
/// APPMESH_REST_SSL_SSLEnabled env override wins over the config.yaml value,
/// mirroring the daemon (Configuration::applyEnvConfig for a bool target: a
/// numeric value enables when > 0, any other string enables only when exactly
/// "true"; an empty value therefore disables). Malformed input the daemon's
/// std::stoi would tolerate ("5x") is treated as non-numeric here.
fn env_ssl_plain(value: Option<&str>, file_plain: bool) -> bool {
    match value {
        None => file_plain,
        Some(v) => match v.parse::<i64>() {
            Ok(n) => n <= 0,
            Err(_) => v != "true",
        },
    }
}

struct ParsedDaemonConfig {
    working_dir: Option<String>,
    rest_address: Option<String>,
    wss_port: Option<u16>,
    ca_cert: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    verify_server: bool,
    plain: bool,
}

impl Default for ParsedDaemonConfig {
    fn default() -> Self {
        Self {
            working_dir: None,
            rest_address: None,
            wss_port: None,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            verify_server: true,
            plain: false,
        }
    }
}

fn yaml_non_empty_str(value: &serde_yaml::Value) -> Option<String> {
    value.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn yaml_u16(value: &serde_yaml::Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

fn yaml_bool(value: &serde_yaml::Value) -> Option<bool> {
    value.as_bool().or_else(|| match value.as_str()?.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    })
}

fn parse_daemon_config_file(path: &Path) -> Option<ParsedDaemonConfig> {
    let content = std::fs::read_to_string(path).ok()?;
    let root: serde_yaml::Value = serde_yaml::from_str(&content).ok()?;
    let mut cfg = ParsedDaemonConfig::default();

    if let Some(base) = root.get("BaseConfig") {
        cfg.working_dir = base.get("WorkingDirectory").and_then(yaml_non_empty_str);
    }
    if let Some(rest) = root.get("REST") {
        cfg.rest_address = rest.get("RestListenAddress").and_then(yaml_non_empty_str);
        cfg.wss_port = rest.get("WebSocketPort").and_then(yaml_u16);
        if let Some(ssl) = rest.get("SSL") {
            cfg.ca_cert = ssl.get("SSLCaPath").and_then(yaml_non_empty_str).map(PathBuf::from);
            cfg.client_cert = ssl.get("SSLClientCertificateFile").and_then(yaml_non_empty_str).map(PathBuf::from);
            cfg.client_key = ssl.get("SSLClientCertificateKeyFile").and_then(yaml_non_empty_str).map(PathBuf::from);
            if let Some(verify) = ssl.get("VerifyServer").and_then(yaml_bool) {
                cfg.verify_server = verify;
            }
            if let Some(enabled) = ssl.get("SSLEnabled").and_then(yaml_bool) {
                cfg.plain = !enabled;
            }
        }
    }
    Some(cfg)
}

fn same_file_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn default_install_home() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/opt/appmesh")
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\local\appmesh")
    }
}

/// Read daemon config.yaml for TLS config and WSS port.
pub fn load_daemon_config(explicit_home: Option<&Path>) -> (Option<(String, u16)>, DaemonTlsConfig) {
    // The env override applies even when no config file is found.
    let ssl_env = std::env::var(ENV_REST_SSL_ENABLED).ok();
    let home = detect_appmesh_home(explicit_home).unwrap_or_else(default_install_home);
    let initial_work_dir = detect_appmesh_work_dir(&home, None);

    let mut work_dir = initial_work_dir.clone();
    let mut parsed = ParsedDaemonConfig::default();

    if let Some(config_path) = detect_daemon_config_file(&home, &initial_work_dir) {
        if let Some(initial) = parse_daemon_config_file(&config_path) {
            parsed = initial;
            work_dir = detect_appmesh_work_dir(&home, parsed.working_dir.as_deref());
            if work_dir != initial_work_dir {
                let work_config = work_dir.join("config").join("config.yaml");
                if work_config.exists() && !same_file_path(&work_config, &config_path) {
                    if let Some(reparsed) = parse_daemon_config_file(&work_config) {
                        parsed = reparsed;
                    }
                }
            }
        }
    }

    // Mirror the daemon's APPMESH_REST_<Key> overrides so a shifted/custom
    // listener stays reachable even without a config.yaml or RestListenAddress.
    let env_wss_port = std::env::var("APPMESH_REST_WebSocketPort")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p > 0);
    let wss_port = env_wss_port.or(parsed.wss_port).unwrap_or(DEFAULT_WSS_PORT);
    let env_rest_addr = std::env::var("APPMESH_REST_RestListenAddress")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let address = env_rest_addr
        .or(parsed.rest_address)
        .or_else(|| (env_wss_port.is_some() || parsed.wss_port.is_some()).then(|| "127.0.0.1".to_string()))
        .map(|addr| {
            let host = if addr == "0.0.0.0" { "127.0.0.1".to_string() } else { addr };
            (host, wss_port)
        });

    let ca_cert = match parsed.ca_cert {
        Some(path) => Some(resolve_readable_path(&home, &work_dir, &path)),
        None => {
            let default_ca = resolve_readable_path(&home, &work_dir, Path::new("ssl/ca.pem"));
            default_ca.exists().then_some(default_ca)
        }
    };
    // Client cert/key are mTLS opt-in: a missing or unreadable file means no client
    // certificate, never a connection failure (root-only daemon keys stay out of a user CLI).
    let client_cert = parsed
        .client_cert
        .map(|p| resolve_readable_path(&home, &work_dir, &p))
        .filter(|p| is_readable_file(p));
    let client_key = parsed
        .client_key
        .map(|p| resolve_readable_path(&home, &work_dir, &p))
        .filter(|p| is_readable_file(p));
    let tls = DaemonTlsConfig {
        ca_cert,
        client_cert,
        client_key,
        verify_server: parsed.verify_server,
        plain: env_ssl_plain(ssl_env.as_deref(), parsed.plain),
    };

    (address, tls)
}

/// The CA the CLI verifies engine TLS with, for error messages: a bare
/// connection error usually means this config-resolved CA belongs to a
/// stale install (an old /opt/appmesh outranks a relocated tree). An explicit
/// --ca-cert outranks the daemon config, so the message must name that path.
pub fn engine_ca_path(explicit_home: Option<&Path>, cli_ca_cert: Option<&Path>) -> String {
    if let Some(path) = cli_ca_cert {
        return path.display().to_string();
    }
    load_daemon_config(explicit_home)
        .1
        .ca_cert
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "SDK default CA discovery".to_string())
}

fn detect_appmesh_home(explicit_home: Option<&Path>) -> Option<PathBuf> {
    let env_home = std::env::var(ENV_INSTALL_HOME).ok();
    let exe_path = std::env::current_exe().ok();
    detect_appmesh_home_with(explicit_home, env_home.as_deref(), exe_path.as_deref(), &default_install_home())
}

/// Priority: --home > APPMESH_HOME(exists) > exe tree with config layout > OS default(exists) > exe tree.
fn detect_appmesh_home_with(
    explicit_home: Option<&Path>,
    env_home: Option<&str>,
    exe_path: Option<&Path>,
    default_home: &Path,
) -> Option<PathBuf> {
    if let Some(home) = explicit_home {
        return Some(home.to_path_buf());
    }
    if let Some(home) = env_home.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(home);
        if path.exists() {
            return Some(path);
        }
    }
    let exe_home = exe_path.and_then(|exe| {
        let resolved = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
        resolved.parent()?.parent().map(Path::to_path_buf)
    });
    if let Some(ref dir) = exe_home {
        if dir.join("config").join("config.yaml").exists()
            || dir.join("work").join("config").join("config.yaml").exists()
        {
            return Some(dir.clone());
        }
    }
    if default_home.exists() {
        return Some(default_home.to_path_buf());
    }
    exe_home
}

fn detect_appmesh_work_dir(home: &Path, yaml_work_dir: Option<&str>) -> PathBuf {
    let env_work = std::env::var(ENV_WORK_DIR).ok();
    let env_base = std::env::var(ENV_BASE_WORK_DIR).ok();
    detect_appmesh_work_dir_with(home, env_work.as_deref(), env_base.as_deref(), yaml_work_dir)
}

fn detect_appmesh_work_dir_with(
    home: &Path,
    env_work_dir: Option<&str>,
    env_base_work_dir: Option<&str>,
    yaml_work_dir: Option<&str>,
) -> PathBuf {
    let chosen = [env_work_dir, env_base_work_dir, yaml_work_dir]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty());
    match chosen {
        Some(raw) => {
            let path = PathBuf::from(raw);
            if path.is_absolute() {
                path
            } else {
                home.join(path)
            }
        }
        None => home.join("work"),
    }
}

fn detect_daemon_config_file(home: &Path, work_dir: &Path) -> Option<PathBuf> {
    [
        work_dir.join("config").join("config.yaml"),
        home.join("config").join("config.yaml"),
        home.join("config.yaml"),
    ]
    .into_iter()
    .find(|p| p.exists())
}

fn resolve_readable_path(home: &Path, work_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    let work_path = work_dir.join(path);
    if work_path.exists() {
        return work_path;
    }
    home.join(path)
}

fn is_readable_file(path: &Path) -> bool {
    std::fs::File::open(path).map(|file| file.metadata().map(|meta| meta.is_file()).unwrap_or(false)).unwrap_or(false)
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(windows)]
    {
        if mode & 0o077 == 0 {
            let _ = crate::util::winacl::restrict_to_current_user(path);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, mode);
    }
}

fn set_mode_result(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("secure permissions on {}", path.display()))?;
    }
    #[cfg(windows)]
    {
        if mode & 0o077 == 0 {
            crate::util::winacl::restrict_to_current_user(path)?;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_env {
    use std::ffi::{OsStr, OsString};
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Serializes env-sensitive tests and restores modified variables on drop.
    pub(crate) struct EnvGuard {
        _lock: MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvGuard {
        pub(crate) fn lock() -> Self {
            Self { _lock: ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner()), saved: Vec::new() }
        }

        fn save_once(&mut self, key: &'static str) {
            if !self.saved.iter().any(|(k, _)| *k == key) {
                self.saved.push((key, std::env::var_os(key)));
            }
        }

        pub(crate) fn set(&mut self, key: &'static str, value: impl AsRef<OsStr>) {
            self.save_once(key);
            std::env::set_var(key, value);
        }

        pub(crate) fn remove(&mut self, key: &'static str) {
            self.save_once(key);
            std::env::remove_var(key);
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.saved.iter().rev() {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_env::EnvGuard;
    use super::*;

    fn write_config(path: &Path, json: &str) {
        std::fs::write(path, json).expect("write test config");
    }

    #[test]
    fn env_ssl_plain_mirrors_the_daemon_coercion() {
        // Unset: the config.yaml value decides.
        assert!(!env_ssl_plain(None, false));
        assert!(env_ssl_plain(None, true));
        // "false" and any non-"true" string switch to plain, like the daemon.
        assert!(env_ssl_plain(Some("false"), false));
        assert!(env_ssl_plain(Some("false"), true));
        assert!(env_ssl_plain(Some(""), true));
        assert!(env_ssl_plain(Some("TRUE"), false));
        assert!(!env_ssl_plain(Some("true"), true));
        assert!(!env_ssl_plain(Some("true"), false));
        // Numeric coercion: > 0 keeps TLS, zero or negative goes plain.
        assert!(!env_ssl_plain(Some("1"), true));
        assert!(!env_ssl_plain(Some("+5"), true));
        assert!(env_ssl_plain(Some("0"), false));
        assert!(env_ssl_plain(Some("00"), false));
        assert!(env_ssl_plain(Some("-2"), false));
    }

    #[test]
    fn endpoint_transport_settings_roundtrip() {
        let dir = tempfile::tempdir().expect("create config directory");
        let path = dir.path().join("config.json");
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "-----BEGIN CERTIFICATE-----\n").expect("write CA");

        persist_config_at(
            &path,
            &CliConfig {
                version: CONFIG_VERSION,
                last_host: Some("10.0.0.5".into()),
                last_port: Some(6063),
                last_ca_cert: Some(ca.clone()),
                last_plain: false,
                last_verify_server: false,
            },
        );
        let cfg = load_config_at(&path).expect("reload config");
        assert_eq!(cfg.last_host.as_deref(), Some("10.0.0.5"));
        assert_eq!(cfg.last_ca_cert.as_deref(), Some(ca.as_path()));
        assert!(!cfg.last_plain);
        assert!(!cfg.last_verify_server, "an explicit verify choice must survive");
    }

    #[test]
    fn plain_endpoint_settings_roundtrip() {
        let dir = tempfile::tempdir().expect("create config directory");
        let path = dir.path().join("config.json");

        persist_config_at(
            &path,
            &CliConfig {
                version: CONFIG_VERSION,
                last_host: Some("gateway.example".into()),
                last_port: Some(6063),
                last_ca_cert: None,
                last_plain: true,
                last_verify_server: true,
            },
        );
        let cfg = load_config_at(&path).expect("reload config");
        assert!(cfg.last_plain, "the no-TLS choice must survive");
        assert_eq!(cfg.last_host.as_deref(), Some("gateway.example"));
    }

    #[test]
    fn stored_fields_load_as_written() {
        // The loader never repairs or drops fields; an unusable CA path
        // surfaces later as the CA loader's own error.
        let dir = tempfile::tempdir().expect("create config directory");
        let path = dir.path().join("config.json");
        let missing = dir.path().join("gone.pem");
        write_config(
            &path,
            &format!(
                r#"{{"version":2,"last_host":"10.0.0.5","last_port":6063,"last_ca_cert":{},"last_verify_server":false}}"#,
                serde_json::to_string(&missing).expect("serialize path")
            ),
        );

        let cfg = load_config_at(&path).expect("load config");
        assert_eq!(cfg.last_host.as_deref(), Some("10.0.0.5"));
        assert_eq!(cfg.last_ca_cert.as_deref(), Some(missing.as_path()));
    }

    #[test]
    fn newer_config_is_never_rewritten() {
        // A later CLI may add fields; reading must not drop or repair them.
        let dir = tempfile::tempdir().expect("create config directory");
        let path = dir.path().join("config.json");
        let missing = dir.path().join("gone.pem");
        let content = format!(
            r#"{{"version":99,"last_host":"10.0.0.5","last_port":6063,"last_ca_cert":{},"future_field":true}}"#,
            serde_json::to_string(&missing).expect("serialize path")
        );
        write_config(&path, &content);

        let cfg = load_config_at(&path).expect("load future config");
        assert_eq!(cfg.version, 99);
        assert_eq!(cfg.last_host.as_deref(), Some("10.0.0.5"));
        assert_eq!(cfg.last_ca_cert.as_deref(), Some(missing.as_path()));
        assert_eq!(std::fs::read_to_string(&path).expect("read future config"), content);
    }

    #[test]
    fn remembered_ca_is_pinned_to_an_absolute_path() {
        let dir = tempfile::tempdir().expect("create config directory");
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "-----BEGIN CERTIFICATE-----\n").expect("write CA");

        assert_eq!(pin_ca_path(&ca), Some(ca.clone()));
        assert_eq!(pin_ca_path(&dir.path().join("missing.pem")), None);
    }

    #[cfg(unix)]
    #[test]
    fn remembered_ca_keeps_symlink_indirection() {
        // Rotation swaps the certificate behind a stable symlink.
        let dir = tempfile::tempdir().expect("create config directory");
        let target = dir.path().join("ca-2026.pem");
        std::fs::write(&target, "-----BEGIN CERTIFICATE-----\n").expect("write CA");
        let link = dir.path().join("ca.pem");
        std::os::unix::fs::symlink(&target, &link).expect("create CA symlink");

        assert_eq!(pin_ca_path(&link), Some(link));
    }

    fn test_session(endpoint: &str) -> StoredSession {
        StoredSession::new(
            endpoint.to_string(),
            OAuthConfig::new("https://auth.example", "https://auth.example", "appmesh-cli"),
            TokenSet {
                access_token: "access-token".into(),
                refresh_token: Some("refresh-token".into()),
                expires_at: Some(4_102_444_800),
                refresh_at: None,
                token_type: "Bearer".into(),
                scope: None,
            },
            None,
        )
    }

    fn write_session(path: &Path, session: &StoredSession) {
        let bytes = serde_json::to_vec_pretty(session).expect("serialize test session");
        std::fs::write(path, bytes).expect("write test session");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("restrict test session");
        }
    }

    #[test]
    fn load_session_skips_broken_candidate_files() {
        let dir = tempfile::tempdir().expect("create session directory");
        let other = test_session("wss://other:6063");
        let wanted = test_session("wss://engine:6063");
        write_session(&dir.path().join("other.json"), &other);
        write_session(&dir.path().join("wanted.json"), &wanted);
        // Corrupt JSON must not abort the scan for the remaining candidates.
        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, "{ not valid json").expect("write broken session");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o600)).expect("restrict broken session");
        }

        let loaded = load_session_from(dir.path(), "wss://engine:6063").expect("broken candidate must not fail the load");
        assert_eq!(loaded.as_ref().map(|session| session.engine_endpoint.as_str()), Some("wss://engine:6063"));
        assert!(load_session_from(dir.path(), "wss://missing:6063").expect("scan succeeds").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn load_session_never_uses_loose_permission_files() {
        let dir = tempfile::tempdir().expect("create session directory");
        let wanted = test_session("wss://engine:6063");
        write_session(&dir.path().join("wanted.json"), &wanted);
        let leaky = dir.path().join("leaky.json");
        let leaky_session = test_session("wss://engine:6063");
        let bytes = serde_json::to_vec_pretty(&leaky_session).expect("serialize leaky session");
        std::fs::write(&leaky, bytes).expect("write leaky session");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&leaky, std::fs::Permissions::from_mode(0o644)).expect("loosen leaky session");
        }

        // The loose file is skipped, not fatal, and never returned.
        let loaded = load_session_from(dir.path(), "wss://engine:6063").expect("one safe candidate keeps the load usable");
        assert!(loaded.is_some(), "safe candidate must still be found");

        std::fs::remove_file(dir.path().join("wanted.json")).expect("drop safe candidate");
        let result = load_session_from(dir.path(), "wss://engine:6063");
        assert!(result.is_err(), "a session file with group/other bits must never be used");
    }

    #[test]
    fn load_session_errors_only_when_every_candidate_fails() {
        let dir = tempfile::tempdir().expect("create session directory");
        assert!(load_session_from(dir.path(), "wss://engine:6063").expect("empty directory is not an error").is_none());

        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, "not json at all").expect("write broken session");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o600)).expect("restrict broken session");
        }
        assert!(load_session_from(dir.path(), "wss://engine:6063").is_err());
    }

    #[test]
    fn state_root_overrides_the_cli_state_dirs() {
        // Without the override the OS locations keep the existing layout.
        if let Some(base) = dirs::config_dir() {
            assert_eq!(resolve_config_dir(None), base.join(app_dir_name()));
        }
        if let Some(base) = dirs::data_local_dir() {
            assert_eq!(resolve_session_dir(None), base.join(app_dir_name()).join("oauth"));
        }
        // APPMESH_CLI_HOME becomes the state root with the same layout inside it.
        let cli_home = tempfile::tempdir().expect("create cli state root");
        assert_eq!(resolve_config_dir(Some(cli_home.path())), cli_home.path().join(app_dir_name()));
        assert_eq!(resolve_session_dir(Some(cli_home.path())), cli_home.path().join(app_dir_name()).join("oauth"));
    }

    #[test]
    fn cli_home_and_install_home_are_independent() {
        let mut env = EnvGuard::lock();
        let cli_state = tempfile::tempdir().expect("create cli state dir");
        let install = tempfile::tempdir().expect("create install dir");

        env.remove(ENV_CLI_HOME);
        env.set(ENV_INSTALL_HOME, install.path());
        assert_eq!(state_root(), None, "APPMESH_HOME must never redirect CLI state");
        assert_eq!(detect_appmesh_home(None), Some(install.path().to_path_buf()));

        env.set(ENV_CLI_HOME, format!("  {}  ", cli_state.path().display()));
        assert_eq!(state_root(), Some(cli_state.path().to_path_buf()));
        assert_eq!(config_dir(), cli_state.path().join(app_dir_name()));
        assert_eq!(session_dir(), cli_state.path().join(app_dir_name()).join("oauth"));
        assert_eq!(
            detect_appmesh_home(None),
            Some(install.path().to_path_buf()),
            "APPMESH_CLI_HOME must not affect detect_appmesh_home"
        );

        env.remove(ENV_INSTALL_HOME);
        assert_ne!(detect_appmesh_home(None).as_deref(), Some(cli_state.path()));

        env.set(ENV_CLI_HOME, "   ");
        assert_eq!(state_root(), None);
    }

    #[test]
    fn detect_appmesh_home_precedence() {
        let env_dir = tempfile::tempdir().expect("create env dir");
        let exe_root = tempfile::tempdir().expect("create exe install dir");
        let os_default = tempfile::tempdir().expect("create fake os default");
        let missing = os_default.path().join("does-not-exist");

        let exe_bin = exe_root.path().join("bin").join("appm");
        std::fs::create_dir_all(exe_bin.parent().unwrap()).unwrap();
        std::fs::write(&exe_bin, b"").unwrap();
        let exe_cfg = exe_root.path().join("config").join("config.yaml");
        std::fs::create_dir_all(exe_cfg.parent().unwrap()).unwrap();
        std::fs::write(&exe_cfg, "REST: {}\n").unwrap();
        let canonical_exe_root = std::fs::canonicalize(exe_root.path()).unwrap();

        // 1. Explicit --home wins over everything (even when nonexistent).
        assert_eq!(
            detect_appmesh_home_with(
                Some(&missing),
                Some(env_dir.path().to_str().unwrap()),
                Some(&exe_bin),
                os_default.path(),
            ),
            Some(missing.clone())
        );

        // 2. Existing APPMESH_HOME beats exe tree with config layout and OS default.
        assert_eq!(
            detect_appmesh_home_with(None, Some(env_dir.path().to_str().unwrap()), Some(&exe_bin), os_default.path()),
            Some(env_dir.path().to_path_buf())
        );

        // 3. Exe tree with config/config.yaml beats existing OS default (and skips missing/empty env).
        assert_eq!(
            detect_appmesh_home_with(None, Some(missing.to_str().unwrap()), Some(&exe_bin), os_default.path()),
            Some(canonical_exe_root.clone())
        );
        assert_eq!(
            detect_appmesh_home_with(None, Some("   "), Some(&exe_bin), os_default.path()),
            Some(canonical_exe_root.clone())
        );

        // 3b. Exe tree with work/config/config.yaml also beats existing OS default.
        std::fs::remove_file(&exe_cfg).unwrap();
        let exe_work_cfg = exe_root.path().join("work").join("config").join("config.yaml");
        std::fs::create_dir_all(exe_work_cfg.parent().unwrap()).unwrap();
        std::fs::write(&exe_work_cfg, "REST: {}\n").unwrap();
        assert_eq!(
            detect_appmesh_home_with(None, None, Some(&exe_bin), os_default.path()),
            Some(canonical_exe_root.clone())
        );

        // 4. Without config layout in exe tree, existing OS default wins.
        std::fs::remove_file(&exe_work_cfg).unwrap();
        assert_eq!(
            detect_appmesh_home_with(None, None, Some(&exe_bin), os_default.path()),
            Some(os_default.path().to_path_buf())
        );

        // 5. Final fallback: exe parent-parent when OS default is absent.
        assert_eq!(detect_appmesh_home_with(None, None, Some(&exe_bin), &missing), Some(canonical_exe_root));
        // Raw exe path fallback when canonicalize fails.
        let synthetic_exe = missing.join("install").join("bin").join("appm");
        assert_eq!(
            detect_appmesh_home_with(None, None, Some(&synthetic_exe), &missing),
            Some(missing.join("install"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn detect_appmesh_home_canonicalizes_exe_symlink() {
        let install = tempfile::tempdir().expect("create install dir");
        let link_dir = tempfile::tempdir().expect("create symlink dir");
        let os_default = tempfile::tempdir().expect("create fake os default");

        let real_bin = install.path().join("bin").join("appm");
        std::fs::create_dir_all(real_bin.parent().unwrap()).unwrap();
        std::fs::write(&real_bin, b"").unwrap();
        let cfg = install.path().join("config").join("config.yaml");
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(&cfg, "REST: {}\n").unwrap();

        let link = link_dir.path().join("appm");
        std::os::unix::fs::symlink(&real_bin, &link).expect("create exe symlink");

        let expected = std::fs::canonicalize(install.path()).unwrap();
        assert_eq!(detect_appmesh_home_with(None, None, Some(&link), os_default.path()), Some(expected));
    }

    #[test]
    fn detect_appmesh_work_dir_precedence_and_relative_resolution() {
        let home = PathBuf::from("/opt/custom-appmesh");
        let abs_work = if cfg!(windows) { r"C:\var\appmesh-work" } else { "/var/appmesh-work" };
        let abs_base = if cfg!(windows) { r"C:\var\base-work" } else { "/var/base-work" };

        assert_eq!(
            detect_appmesh_work_dir_with(&home, Some(abs_work), Some("base"), Some("yaml")),
            PathBuf::from(abs_work)
        );
        assert_eq!(
            detect_appmesh_work_dir_with(&home, Some("rel-work"), Some(abs_base), Some("yaml")),
            home.join("rel-work")
        );
        assert_eq!(
            detect_appmesh_work_dir_with(&home, Some("  "), Some(abs_base), Some("yaml")),
            PathBuf::from(abs_base)
        );
        assert_eq!(
            detect_appmesh_work_dir_with(&home, None, Some("rel-base"), Some("yaml")),
            home.join("rel-base")
        );
        assert_eq!(detect_appmesh_work_dir_with(&home, None, Some(""), Some("rel-yaml")), home.join("rel-yaml"));
        assert_eq!(detect_appmesh_work_dir_with(&home, None, None, Some("")), home.join("work"));
        assert_eq!(detect_appmesh_work_dir_with(&home, None, None, None), home.join("work"));

        let mut env = EnvGuard::lock();
        env.set(ENV_BASE_WORK_DIR, "env-base");
        env.set(ENV_WORK_DIR, "env-work");
        assert_eq!(detect_appmesh_work_dir(&home, Some("yaml")), home.join("env-work"));
        env.remove(ENV_WORK_DIR);
        assert_eq!(detect_appmesh_work_dir(&home, Some("yaml")), home.join("env-base"));
        env.remove(ENV_BASE_WORK_DIR);
        assert_eq!(detect_appmesh_work_dir(&home, Some("yaml")), home.join("yaml"));
    }

    #[test]
    fn detect_daemon_config_file_order() {
        let dir = tempfile::tempdir().expect("create temp install");
        let home = dir.path();
        let work_dir = home.join("custom-work");

        let work_cfg = work_dir.join("config").join("config.yaml");
        let home_cfg = home.join("config").join("config.yaml");
        let root_cfg = home.join("config.yaml");
        std::fs::create_dir_all(work_cfg.parent().unwrap()).unwrap();
        std::fs::create_dir_all(home_cfg.parent().unwrap()).unwrap();
        std::fs::write(&work_cfg, "REST: {}\n").unwrap();
        std::fs::write(&home_cfg, "REST: {}\n").unwrap();
        std::fs::write(&root_cfg, "REST: {}\n").unwrap();

        assert_eq!(detect_daemon_config_file(home, &work_dir), Some(work_cfg.clone()));
        std::fs::remove_file(&work_cfg).unwrap();
        assert_eq!(detect_daemon_config_file(home, &work_dir), Some(home_cfg.clone()));
        std::fs::remove_file(&home_cfg).unwrap();
        assert_eq!(detect_daemon_config_file(home, &work_dir), Some(root_cfg.clone()));
        std::fs::remove_file(&root_cfg).unwrap();
        assert_eq!(detect_daemon_config_file(home, &work_dir), None);
    }

    #[test]
    fn resolve_readable_path_prefers_work_dir_then_home() {
        let dir = tempfile::tempdir().expect("create temp install");
        let home = dir.path();
        let work_dir = home.join("work");

        let abs = home.join("absolute.pem");
        assert_eq!(resolve_readable_path(home, &work_dir, &abs), abs);

        let rel = Path::new("ssl/ca.pem");
        let home_ca = home.join(rel);
        let work_ca = work_dir.join(rel);
        std::fs::create_dir_all(home_ca.parent().unwrap()).unwrap();
        std::fs::write(&home_ca, "home-ca").unwrap();
        assert_eq!(resolve_readable_path(home, &work_dir, rel), home_ca);

        std::fs::create_dir_all(work_ca.parent().unwrap()).unwrap();
        std::fs::write(&work_ca, "work-ca").unwrap();
        assert_eq!(resolve_readable_path(home, &work_dir, rel), work_ca);
    }

    #[test]
    fn load_daemon_config_resolves_work_dir_and_ssl() {
        let mut env = EnvGuard::lock();
        env.remove(ENV_WORK_DIR);
        env.remove(ENV_BASE_WORK_DIR);
        env.remove(ENV_REST_SSL_ENABLED);

        let dir = tempfile::tempdir().expect("create custom install");
        let home = dir.path();
        let custom_work = home.join("data-work");

        std::fs::create_dir_all(home.join("config")).unwrap();
        std::fs::create_dir_all(home.join("ssl")).unwrap();
        std::fs::create_dir_all(custom_work.join("ssl")).unwrap();
        std::fs::write(home.join("ssl/ca.pem"), "home-ca").unwrap();
        std::fs::write(custom_work.join("ssl/ca.pem"), "work-ca").unwrap();
        std::fs::write(home.join("ssl/client.pem"), "client-cert").unwrap();
        std::fs::write(home.join("ssl/client-key.pem"), "client-key").unwrap();

        std::fs::write(
            home.join("config/config.yaml"),
            r#"BaseConfig:
  WorkingDirectory: data-work
REST:
  RestListenAddress: 0.0.0.0
  WebSocketPort: 6063
  SSL:
    SSLEnabled: true
    SSLCaPath: ssl/ca.pem
    SSLClientCertificateFile: ssl/client.pem
    SSLClientCertificateKeyFile: ssl/client-key.pem
    VerifyServer: false
"#,
        )
        .unwrap();

        let (addr, tls) = load_daemon_config(Some(home));
        assert_eq!(addr, Some(("127.0.0.1".to_string(), 6063)));
        assert_eq!(tls.ca_cert, Some(custom_work.join("ssl/ca.pem")));
        assert_eq!(tls.client_cert, Some(home.join("ssl/client.pem")));
        assert_eq!(tls.client_key, Some(home.join("ssl/client-key.pem")));
        assert!(!tls.verify_server);
        assert!(!tls.plain);

        // When work_dir/config/config.yaml exists, it is re-parsed and overrides home/config/config.yaml.
        std::fs::create_dir_all(custom_work.join("config")).unwrap();
        std::fs::write(
            custom_work.join("config/config.yaml"),
            r#"REST:
  RestListenAddress: 127.0.0.1
  WebSocketPort: 7443
  SSL:
    SSLEnabled: false
    VerifyServer: true
"#,
        )
        .unwrap();
        let (addr, tls) = load_daemon_config(Some(home));
        assert_eq!(addr, Some(("127.0.0.1".to_string(), 7443)));
        assert_eq!(tls.ca_cert, Some(custom_work.join("ssl/ca.pem")));
        assert!(tls.verify_server);
        assert!(tls.plain);

        // Env SSL override still takes precedence over config.yaml.
        env.set(ENV_REST_SSL_ENABLED, "true");
        let (_, tls) = load_daemon_config(Some(home));
        assert!(!tls.plain);

        // Even with no config.yaml, local ssl/ca.pem and env SSL override are picked up.
        let bare = tempfile::tempdir().expect("create bare install");
        std::fs::create_dir_all(bare.path().join("ssl")).unwrap();
        std::fs::write(bare.path().join("ssl/ca.pem"), "bare-ca").unwrap();
        env.set(ENV_REST_SSL_ENABLED, "0");
        let (addr, tls) = load_daemon_config(Some(bare.path()));
        assert_eq!(addr, None);
        assert_eq!(tls.ca_cert, Some(bare.path().join("ssl/ca.pem")));
        assert!(tls.plain);
    }

    #[cfg(unix)]
    #[test]
    fn load_daemon_config_skips_unreadable_client_key() {
        use std::os::unix::fs::PermissionsExt;

        let mut env = EnvGuard::lock();
        env.remove(ENV_WORK_DIR);
        env.remove(ENV_BASE_WORK_DIR);
        env.remove(ENV_REST_SSL_ENABLED);

        // A packaged daemon keeps client-key.pem root-only; a user CLI must not
        // treat the unreadable file as a configured mTLS pair and fail to build.
        let dir = tempfile::tempdir().expect("create install");
        let home = dir.path();
        std::fs::create_dir_all(home.join("config")).unwrap();
        std::fs::create_dir_all(home.join("ssl")).unwrap();
        std::fs::write(home.join("ssl/client.pem"), "client-cert").unwrap();
        let key = home.join("ssl/client-key.pem");
        std::fs::write(&key, "client-key").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root ignores permission bits; containers run the suite as root.
        if std::fs::File::open(&key).is_ok() {
            return;
        }
        std::fs::write(
            home.join("config/config.yaml"),
            r#"REST:
  SSL:
    SSLEnabled: true
    SSLClientCertificateFile: ssl/client.pem
    SSLClientCertificateKeyFile: ssl/client-key.pem
"#,
        )
        .unwrap();

        let (_, tls) = load_daemon_config(Some(home));
        assert_eq!(tls.client_cert, Some(home.join("ssl/client.pem")));
        assert_eq!(tls.client_key, None);
    }

    #[test]
    fn engine_ca_path_prefers_explicit_cli_ca() {
        let mut env = EnvGuard::lock();
        env.remove(ENV_WORK_DIR);
        env.remove(ENV_BASE_WORK_DIR);
        env.remove(ENV_REST_SSL_ENABLED);

        let dir = tempfile::tempdir().expect("create install dir");
        let home = dir.path();
        std::fs::create_dir_all(home.join("ssl")).unwrap();
        let daemon_ca = home.join("ssl/ca.pem");
        std::fs::write(&daemon_ca, "daemon-ca").unwrap();
        let cli_ca = home.join("explicit-ca.pem");

        // The CA that verified the connection is the path the diagnostic names.
        assert_eq!(engine_ca_path(Some(home), Some(&cli_ca)), cli_ca.display().to_string());
        // Without the flag, the daemon-resolved CA remains the reported default.
        assert_eq!(engine_ca_path(Some(home), None), daemon_ca.display().to_string());
    }

    fn principal_session(endpoint: &str, principal: &str) -> StoredSession {
        let mut session = test_session(endpoint);
        session.principal = Some(principal.to_string());
        session
    }

    #[cfg(unix)]
    #[test]
    fn save_supersedes_the_endpoint_and_secures_the_files() {
        let dir = tempfile::tempdir().expect("create session directory");
        let mut first = principal_session("wss://engine:6063", "admin@appmesh.local");
        // A different issuer hashes to a different file at the same endpoint.
        first.oauth = OAuthConfig::new("https://other-auth", "https://other-auth", "appmesh-cli");
        save_session_in(dir.path(), &first).expect("save first profile");

        let second = principal_session("wss://engine:6063", "admin@appmesh.local");
        save_session_in(dir.path(), &second).expect("save second profile");

        // Exactly one session remains for the endpoint, and the private modes hold.
        let loaded = load_session_from(dir.path(), "wss://engine:6063").expect("load surviving session");
        let loaded = loaded.expect("one session survives the supersede");
        assert_eq!(loaded.principal.as_deref(), Some("admin@appmesh.local"));
        use std::os::unix::fs::PermissionsExt;
        let json_count = std::fs::read_dir(dir.path())
            .expect("list sessions")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().extension().and_then(|value| value.to_str()) == Some("json"))
            .count();
        assert_eq!(json_count, 1, "the superseded profile must be removed");
        let file = session_file_at(dir.path(), &loaded);
        let mode = std::fs::metadata(&file).expect("session file metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "session files stay owner-only");
        let dir_mode = std::fs::metadata(dir.path()).expect("session dir metadata").permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "the session directory stays owner-only");
    }

    #[test]
    fn replacement_notice_names_only_other_principals() {
        let notice_for = |displaced: &[&str], current: Option<&str>| {
            replacement_notice(
                "wss://engine:6063",
                &displaced.iter().map(|name| name.to_string()).collect::<Vec<_>>(),
                current,
            )
        };
        // Displacing another principal is exactly the silent swap to surface.
        let notice = notice_for(&["admin@appmesh.local"], Some("guest@appmesh.local")).expect("must notice the swap");
        assert!(notice.contains("admin@appmesh.local"), "the replaced principal must be named: {}", notice);
        assert!(notice.contains("wss://engine:6063"));
        // Re-logging on as the same principal replaces nothing worth reporting.
        assert!(notice_for(&["guest@appmesh.local"], Some("guest@appmesh.local")).is_none());
        assert!(notice_for(&[], Some("guest@appmesh.local")).is_none());
        // An unnamed current principal must still warn about the one displaced.
        let notice = notice_for(&["admin@appmesh.local"], None).expect("unknown principal still displaces");
        assert!(notice.contains("admin@appmesh.local"));
        // Several displaced profiles are named once, on one line.
        let notice = notice_for(
            &["admin@appmesh.local", "viewer@appmesh.local", "admin@appmesh.local"],
            Some("guest@appmesh.local"),
        )
        .expect("must notice the swap");
        assert_eq!(notice.matches("admin@appmesh.local").count(), 1, "duplicates collapse: {}", notice);
        assert!(notice.contains("viewer@appmesh.local"));
        assert!(!notice.contains('\n'), "the notice stays on one line");
    }

    #[test]
    fn token_update_writes_only_while_the_disk_grant_is_ours() {
        let mut session = test_session("wss://engine:6063");
        session.tokens.refresh_token = Some("r1".into());

        // The disk still holds the grant this refresh consumed: safe to write.
        assert_eq!(decide_session_update(Some("r1"), Some(&session), &session), SessionUpdate::Write);
        // No refresh grant on either side (access-token-only session): still safe.
        let mut grantless = session.clone();
        grantless.tokens.refresh_token = None;
        assert_eq!(decide_session_update(None, Some(&grantless), &grantless), SessionUpdate::Write);

        // A parallel CLI rotated the grant: adopt its token set, never clobber it.
        let mut rotated = session.clone();
        rotated.tokens.access_token = "parallel-access".into();
        rotated.tokens.refresh_token = Some("r2".into());
        assert_eq!(
            decide_session_update(Some("r1"), Some(&rotated), &session),
            SessionUpdate::Adopt(rotated.tokens.clone())
        );

        // The session file is gone (logon replaced or removed it): touch nothing.
        assert_eq!(decide_session_update(Some("r1"), None, &session), SessionUpdate::Skip);

        // Another identity owns the endpoint now: never clobber or adopt it.
        let mut rebound = session.clone();
        rebound.oauth = OAuthConfig::new("https://other-auth", "https://other-auth", "appmesh-cli");
        assert_eq!(decide_session_update(Some("r1"), Some(&rebound), &session), SessionUpdate::Skip);
    }

    #[test]
    fn session_lock_names_its_holder_and_releases() {
        let dir = tempfile::tempdir().expect("create session directory");
        let path = dir.path().join("engine.lock");
        {
            let _guard = SessionLock::acquire_at(&path).expect("acquire fresh lock");
            let content = std::fs::read_to_string(&path).expect("read lock file");
            assert_eq!(content.trim(), std::process::id().to_string());
            // A live holder is never stale, however old the file may look.
            assert!(!lock_holder_dead(&path));
        }
        assert!(!path.exists(), "drop must remove a lock we still own");
    }

    #[cfg(unix)]
    #[test]
    fn session_lock_steals_only_dead_holders() {
        let dir = tempfile::tempdir().expect("create session directory");
        // A dead pid (an exited child) is recoverable immediately.
        let mut child = std::process::Command::new("true").spawn().expect("spawn short-lived child");
        let dead_pid = child.id();
        child.wait().expect("reap child");
        eventually(|| lock_holder_dead(&dead_lock_file(dir.path(), dead_pid)), "dead holder must be detected");

        // A live holder blocks the steal.
        let mut child = std::process::Command::new("sleep").arg("10").spawn().expect("spawn live child");
        let live = dir.path().join("live.lock");
        std::fs::write(&live, child.id().to_string()).expect("write live-holder lock");
        assert!(!lock_holder_dead(&live));
        let _ = child.kill();
        let _ = child.wait();

        // A lock with no readable pid falls back to the age window: fresh is not stale.
        let empty = dir.path().join("empty.lock");
        std::fs::write(&empty, "").expect("write empty lock");
        assert!(!lock_holder_dead(&empty));

        // acquire_at recovers the dead holder's lock without the stale wait.
        let stolen = SessionLock::acquire_at(&dead_lock_file(dir.path(), dead_pid)).expect("steal dead holder's lock");
        drop(stolen);
    }

    #[test]
    fn session_lock_drop_keeps_a_stolen_lock() {
        let dir = tempfile::tempdir().expect("create session directory");
        let path = dir.path().join("engine.lock");
        let guard = SessionLock::acquire_at(&path).expect("acquire fresh lock");
        // A waiter stole the file while we held it: our drop must not remove
        // theirs (pid 0 names no real process on any platform).
        std::fs::write(&path, "0").expect("overwrite with another holder");
        drop(guard);
        assert_eq!(std::fs::read_to_string(&path).expect("stolen lock survives").trim(), "0");
    }

    fn dead_lock_file(dir: &Path, pid: u32) -> PathBuf {
        let path = dir.join("dead.lock");
        std::fs::write(&path, pid.to_string()).expect("write dead-holder lock");
        path
    }

    fn eventually(condition: impl Fn() -> bool, what: &str) {
        for _ in 0..100 {
            if condition() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("{}", what);
    }
}

use anyhow::{bail, Context, Result};
use appmesh::{OAuthClient, OAuthConfig, TokenProvider};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tokio::net::{TcpListener, TcpStream};

use crate::app::{Cli, LoginfoArgs, LogoffArgs, LogonArgs};
use crate::client::{api_key_configured, build_client, build_client_with_auth, get_current_endpoint};
use crate::output::format::short_principal;
use crate::util::config::{self, StoredSession, ENV_AUTH_ACCESS_URL, ENV_AUTH_ALLOW_HTTP};
use crate::util::display_env::has_display;

#[derive(Debug, Deserialize)]
struct EngineAuthConfig {
    issuer: String,
    audience: String,
    public_client_id: String,
    #[serde(default)]
    browser_entry: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    flows: Vec<String>,
    #[serde(default = "default_true")]
    refresh_token: bool,
    #[serde(default)]
    first_admin_enrollment: FirstAdminEnrollment,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
struct FirstAdminEnrollment {
    #[serde(default)]
    available: bool,
    subject: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginMethod {
    Browser,
    Device,
}

fn select_login_method(flows: &[String], display: bool) -> Option<LoginMethod> {
    let supports = |flow: &str| flows.iter().any(|candidate| candidate == flow);
    if supports("authorization_code_pkce") && display {
        Some(LoginMethod::Browser)
    } else if supports("device_code") {
        Some(LoginMethod::Device)
    } else {
        None
    }
}

fn login_scopes(scopes: &[String], refresh_token: bool) -> Vec<String> {
    if refresh_token {
        return scopes.to_vec();
    }
    let filtered: Vec<String> = scopes.iter().filter(|scope| scope.as_str() != "offline_access").cloned().collect();
    if filtered.is_empty() {
        appmesh::DEFAULT_OAUTH_SCOPES
            .iter()
            .filter(|scope| **scope != "offline_access")
            .map(|scope| (*scope).to_string())
            .collect()
    } else {
        filtered
    }
}

fn env_allows_plain_http() -> bool {
    std::env::var(ENV_AUTH_ALLOW_HTTP)
        .map(|value| !matches!(value.trim().to_ascii_lowercase().as_str(), "" | "0" | "false" | "no"))
        .unwrap_or(false)
}

pub async fn logon(cli: &Cli, args: &LogonArgs) -> Result<i32> {
    if api_key_configured(cli) {
        eprintln!("Note: --api-key signs requests but does not replace sign-in; continuing with interactive sign-in.");
    }
    let engine = build_client(cli).await?;
    let engine_endpoint = get_current_endpoint(cli)?;
    let advertised: EngineAuthConfig = serde_json::from_value(engine.get_auth_config_https(None).await.context(format!(
        "Engine OAuth discovery failed (TLS CA: {})",
        config::engine_ca_path(cli.home.as_deref(), cli.ca_cert.as_deref())
    ))?)
    .context("Engine returned invalid OAuth configuration")?;
    let first_admin_enrollment = advertised.first_admin_enrollment;
    let issuer = advertised.issuer;
    let access_url = args
        .auth_access_url
        .clone()
        .or_else(|| std::env::var(ENV_AUTH_ACCESS_URL).ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| issuer.clone());

    let oauth_ca = config::engine_ca_path(cli.home.as_deref(), cli.ca_cert.as_deref());
    let engine_host = url::Url::parse(&engine_endpoint).ok().and_then(|u| u.host_str().map(str::to_string));
    let auth_host = url::Url::parse(&access_url).ok().and_then(|u| u.host_str().map(str::to_string));
    let local_auth = auth_host
        .as_deref()
        .map(|host| {
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            bare.eq_ignore_ascii_case("localhost")
                || bare == "127.0.0.1"
                || bare == "::1"
                || engine_host.as_deref().is_some_and(|engine| engine.trim_start_matches('[').trim_end_matches(']').eq_ignore_ascii_case(bare))
        })
        .unwrap_or(false);
    let mut oauth_config = OAuthConfig::new(issuer, access_url, advertised.public_client_id)
        .audience(advertised.audience)
        .scopes(login_scopes(&advertised.scopes, advertised.refresh_token))
        .allow_plain_http(args.auth_allow_http || env_allows_plain_http());
    if (cli.ca_cert.is_some() || local_auth) && std::path::Path::new(&oauth_ca).is_file() {
        oauth_config = oauth_config.ca_cert(oauth_ca);
    }
    let oauth_config = match advertised.browser_entry.trim().is_empty() {
        true => oauth_config,
        false => oauth_config.browser_entry(advertised.browser_entry.trim()),
    };
    let oauth = OAuthClient::discover(oauth_config.clone()).await.context("Authentication service discovery failed")?;

    let tokens = if args.browser {
        browser_login(&oauth, args.login_timeout).await?
    } else if args.device {
        device_login(&oauth).await?
    } else {
        match select_login_method(&advertised.flows, has_display()) {
            Some(LoginMethod::Browser) => browser_login(&oauth, args.login_timeout).await?,
            Some(LoginMethod::Device) => device_login(&oauth).await?,
            None => bail!("The selected Engine does not advertise a supported sign-in flow"),
        }
    };

    engine.client().set_token(&tokens.access_token);
    let mut principal = engine.client().get_current_principal().await.context("Engine rejected the access token")?;
    if should_enroll_first_admin(&first_admin_enrollment, &principal) {
        if cli.forward_to.is_some() {
            bail!(
                "First administrator setup cannot use --forward-to. Run 'appm logon' once on the authentication owner host."
            );
        }
        principal = engine
            .client()
            .enroll_first_admin()
            .await
            .context("First administrator setup failed. Run 'appm logon' once on the authentication owner host")?;
        eprintln!("Assigned the first App Mesh administrator.");
    }
    let principal_name = principal
        .get("display_name")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .or_else(|| {
            principal
                .get("principal_id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| !id.is_empty())
                .map(short_principal)
        })
        .unwrap_or_else(|| "authenticated principal".to_string());
    let session = StoredSession::new(engine_endpoint.clone(), oauth_config, tokens, Some(principal_name.clone()));
    config::save_session(&session)?;
    crate::client::remember_engine_endpoint(cli)?;

    eprintln!("Logged on to <{}> as {}.", engine_endpoint, principal_name);
    Ok(0)
}

fn should_enroll_first_admin(enrollment: &FirstAdminEnrollment, principal: &serde_json::Value) -> bool {
    enrollment.available
        && enrollment
            .subject
            .as_deref()
            .is_some_and(|expected| principal.get("subject").and_then(serde_json::Value::as_str) == Some(expected))
}

/// After a successful revocation request: the issuer revokes the refresh-token
/// family, but the access token is a stateless JWT that stays valid until its
/// expiry, so the sign-off must not claim it was revoked.
const REVOKED_NOTICE: &str = "The refresh token was revoked. The current access token remains valid until expiry.";

fn logoff_message(engine_endpoint: &str, revocation: &str) -> String {
    format!("Local sign-in session cleared for <{}>. {}", engine_endpoint, revocation)
}

pub async fn logoff(cli: &Cli, args: &LogoffArgs) -> Result<i32> {
    let engine_endpoint = get_current_endpoint(cli)?;
    let Some(session) = config::load_session(&engine_endpoint)? else {
        eprintln!("No local sign-in session exists for <{}>.", engine_endpoint);
        return Ok(0);
    };

    let mut revocation_message = "Token revocation was skipped by request.".to_string();
    let mut revocation_failed = false;
    if !args.local_only {
        match OAuthClient::discover(session.oauth.clone()).await {
            Ok(oauth) => {
                oauth.restore(session.tokens.clone())?;
                match oauth.revoke().await {
                    Ok(true) => revocation_message = REVOKED_NOTICE.into(),
                    Ok(false) => {
                        revocation_message = "The authentication service does not support revocation. The access token \
								remains valid until expiry."
                            .into()
                    }
                    Err(error) => {
                        revocation_failed = true;
                        revocation_message =
                            format!("Token revocation failed ({}). The access token may remain valid until expiry.", error)
                    }
                }
            }
            Err(error) => {
                revocation_failed = true;
                revocation_message = format!(
	"The authentication service was unavailable for revocation ({}). The access token may remain valid until expiry.",
												  error)
            }
        }
    }

    config::delete_session(&session)?;
    eprintln!("{}", logoff_message(&engine_endpoint, &revocation_message));
    Ok(if revocation_failed { 1 } else { 0 })
}

pub async fn loginfo(cli: &Cli, _args: &LoginfoArgs) -> Result<i32> {
    let engine_endpoint = get_current_endpoint(cli)?;
    let client = build_client_with_auth(cli).await?;
    let principal =
        client.client().get_current_principal().await.context("The stored sign-in session is not valid at the Engine")?;
    let session = config::load_session(&engine_endpoint)?;

    println!("Engine: {}", engine_endpoint);
    if let Some(principal_id) = principal.get("principal_id").and_then(serde_json::Value::as_str) {
        println!("Principal: {}", principal_id);
    }
    if let Some(display_name) =
        principal.get("display_name").and_then(serde_json::Value::as_str).filter(|name| !name.is_empty())
    {
        println!("Display name: {}", display_name);
    }
    if let Some(expires_at) = session.and_then(|session| session.tokens.expires_at) {
        println!("Access token expires at: {}", format_token_expiry(expires_at));
    }
    Ok(0)
}

fn format_token_expiry(epoch: u64) -> String {
    let Ok(seconds) = i64::try_from(epoch) else {
        return epoch.to_string();
    };
    let Ok(timestamp) = jiff::Timestamp::from_second(seconds) else {
        return epoch.to_string();
    };
    timestamp.to_zoned(jiff::tz::TimeZone::system()).strftime("%Y-%m-%d %H:%M:%S %Z").to_string()
}

async fn device_login(oauth: &OAuthClient) -> Result<appmesh::TokenSet> {
    // Dex binds the S256 challenge at the device authorization request and
    // requires the verifier at the token poll; the SDK attaches both.
    let device = oauth.request_device_authorization_with_pkce().await?;
    let verification_uri = device
        .verification_uri_complete
        .as_deref()
        .or(device.verification_uri.as_deref())
        .unwrap_or("the verification URL supplied by the authentication service");
    eprintln!("Open {}", verification_uri);
    eprintln!("Enter code: {}", device.user_code);
    oauth.wait_for_device_authorization(&device).await.context("Device authorization failed")
}

async fn browser_login(oauth: &OAuthClient, timeout_seconds: u64) -> Result<appmesh::TokenSet> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.context("bind OAuth loopback callback")?;
    let port = listener.local_addr()?.port();
    let request = oauth.authorization_request(&format!("http://127.0.0.1:{}/callback", port))?;

    if let Err(error) = open_system_browser(&request.authorization_url) {
        eprintln!("Could not open the system browser: {}", error);
        eprintln!("Open this URL manually: {}", request.authorization_url);
    } else {
        eprintln!("Opened the system browser for sign-in.");
    }

    let code = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_seconds.max(1)),
        wait_for_callback(&listener, &request.state),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Timed out while waiting for the browser callback"))??;
    oauth.exchange_authorization_code(&code, &request).await.context("Authorization code exchange failed")
}

const CALLBACK_HEAD_LIMIT: usize = 16 * 1024;

enum HeadProgress {
    Incomplete,
    Complete,
    Overflow,
}

/// Accumulates the raw bytes of a callback request head across TCP segments.
/// Browsers can split the head across segment boundaries, so one read must not
/// be trusted to deliver the request line and headers in full.
struct CallbackHead {
    bytes: Vec<u8>,
}

impl CallbackHead {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn push(&mut self, chunk: &[u8]) -> HeadProgress {
        self.bytes.extend_from_slice(chunk);
        if find_head_end(&self.bytes).is_some() {
            HeadProgress::Complete
        } else if self.bytes.len() > CALLBACK_HEAD_LIMIT {
            HeadProgress::Overflow
        } else {
            HeadProgress::Incomplete
        }
    }

    fn into_head(self) -> Result<String> {
        let end = find_head_end(&self.bytes).context("OAuth callback head was incomplete")?;
        std::str::from_utf8(&self.bytes[..end]).context("OAuth callback was not UTF-8").map(str::to_string)
    }
}

fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

async fn read_callback_head(stream: &mut TcpStream) -> Result<Option<String>> {
    let mut head = CallbackHead::new();
    let mut chunk = vec![0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.context("read OAuth callback")?;
        if read == 0 {
            return Ok(None);
        }
        match head.push(&chunk[..read]) {
            HeadProgress::Complete => return head.into_head().map(Some),
            HeadProgress::Overflow => return Ok(None),
            HeadProgress::Incomplete => {}
        }
    }
}

async fn wait_for_callback(listener: &TcpListener, expected_state: &str) -> Result<String> {
    loop {
        let (mut stream, peer) = listener.accept().await.context("accept OAuth callback")?;
        if !peer.ip().is_loopback() {
            respond(&mut stream, "403 Forbidden", "Loopback clients only.").await?;
            continue;
        }
        let Some(request) = read_callback_head(&mut stream).await? else {
            respond(&mut stream, "400 Bad Request", "Invalid OAuth callback.").await?;
            continue;
        };
        let mut request_parts = request.lines().next().into_iter().flat_map(str::split_whitespace);
        let (Some(method), Some(target), Some(version)) = (request_parts.next(), request_parts.next(), request_parts.next())
        else {
            respond(&mut stream, "400 Bad Request", "Invalid OAuth callback.").await?;
            continue;
        };
        if method != "GET" || !version.starts_with("HTTP/1.") || request_parts.next().is_some() {
            respond(&mut stream, "400 Bad Request", "Invalid OAuth callback.").await?;
            continue;
        }
        let callback = url::Url::parse(&format!("http://127.0.0.1{}", target)).context("parse OAuth callback")?;
        if callback.path() != "/callback" {
            respond(&mut stream, "404 Not Found", "Not found.").await?;
            continue;
        }
        let params: Vec<(String, String)> = callback.query_pairs().into_owned().collect();
        let states: Vec<&str> = params.iter().filter(|(key, _)| key == "state").map(|(_, value)| value.as_str()).collect();
        if states.len() != 1 || states[0] != expected_state {
            respond(&mut stream, "400 Bad Request", "OAuth state did not match; retrying.").await?;
            continue;
        }
        if let Some(error) = single_callback_value(&params, "error")? {
            respond(&mut stream, "400 Bad Request", "Sign-in was not completed.").await?;
            bail!("Authorization failed: {}", sanitize_callback_value(error));
        }
        let code = single_callback_value(&params, "code")?
            .filter(|code| !code.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("The callback did not include an authorization code"))?;
        respond(&mut stream, "200 OK", "App Mesh login completed. You can close this window.").await?;
        return Ok(code);
    }
}

fn single_callback_value<'a>(params: &'a [(String, String)], name: &str) -> Result<Option<&'a str>> {
    let mut values = params.iter().filter(|(key, _)| key == name).map(|(_, value)| value.as_str());
    let first = values.next();
    if values.next().is_some() {
        bail!("The callback included duplicate {} parameters", name);
    }
    Ok(first)
}

fn sanitize_callback_value(value: &str) -> String {
    value.chars().filter(|character| !character.is_control()).take(128).collect()
}

async fn respond(stream: &mut TcpStream, status: &str, body: &str) -> Result<()> {
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\n\r\n{}",
        status,
        body.len(),
        body
    );

    stream.write_all(response.as_bytes()).await.context("write OAuth callback response")?;
    stream.shutdown().await.context("close OAuth callback response")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        format_token_expiry, login_scopes, logoff_message, select_login_method, should_enroll_first_admin,
        CallbackHead, EngineAuthConfig, FirstAdminEnrollment, HeadProgress, LoginMethod, CALLBACK_HEAD_LIMIT,
        REVOKED_NOTICE,
    };

    fn flows(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| entry.to_string()).collect()
    }

    #[test]
    fn login_method_prefers_browser_on_desktop() {
        let advertised = flows(&["authorization_code_pkce", "device_code"]);
        assert_eq!(select_login_method(&advertised, true), Some(LoginMethod::Browser));
        assert_eq!(select_login_method(&advertised, false), Some(LoginMethod::Device));
    }

    #[test]
    fn login_method_skips_browser_without_display() {
        let advertised = flows(&["authorization_code_pkce", "device_code"]);
        assert_eq!(select_login_method(&advertised, false), Some(LoginMethod::Device));
    }

    #[test]
    fn login_method_uses_device_flow_without_pkce() {
        let advertised = flows(&["device_code"]);
        assert_eq!(select_login_method(&advertised, true), Some(LoginMethod::Device));
    }

    #[test]
    fn login_method_rejects_unknown_flows() {
        assert_eq!(select_login_method(&[], true), None);
        assert_eq!(select_login_method(&flows(&["client_credentials"]), false), None);
        assert_eq!(select_login_method(&flows(&["password"]), false), None);
    }

    #[test]
    fn logoff_message_names_what_revocation_actually_ended() {
        let message = logoff_message("wss://engine:6063", REVOKED_NOTICE);
        assert!(message.contains("Local sign-in session cleared for <wss://engine:6063>"));
        assert!(message.contains("refresh token was revoked"), "must name the revoked grant: {}", message);
        assert!(
            message.contains("access token remains valid until expiry"),
            "must state the access token lifetime: {}",
            message
        );
        assert!(!message.contains("Tokens were revoked"), "the access token is not revoked: {}", message);
    }

    #[test]
    fn auth_config_defaults_refresh_token_for_old_daemons() {
        let config: EngineAuthConfig = serde_json::from_value(serde_json::json!(
						  {"issuer" : "https://auth.example", "audience" : "appmesh", "public_client_id" : "appmesh-cli"}))
        .expect("old daemon config must parse");
        assert!(config.refresh_token);

        let config: EngineAuthConfig = serde_json::from_value(serde_json::json!({
            "issuer" : "https://auth.example",
            "audience" : "appmesh",
            "public_client_id" : "appmesh-cli",
            "refresh_token" : false
        }))
        .expect("new daemon config must parse");
        assert!(!config.refresh_token);
    }

    #[test]
    fn login_scopes_drop_offline_access_when_refresh_disabled() {
        let advertised = flows(&["openid", "profile", "offline_access"]);
        let filtered = login_scopes(&advertised, false);
        assert_eq!(filtered, flows(&["openid", "profile"]));
        assert_eq!(login_scopes(&advertised, true), advertised);
    }

    #[test]
    fn login_scopes_never_passes_an_empty_set() {
        let filtered = login_scopes(&[], false);
        assert!(!filtered.is_empty());
        assert!(filtered.iter().any(|scope| scope == "openid"));
        assert!(!filtered.iter().any(|scope| scope == "offline_access"));
        assert_eq!(login_scopes(&flows(&["offline_access"]), false), filtered);
    }

    #[test]
    fn token_expiry_is_human_readable() {
        let formatted = format_token_expiry(1_783_000_000);
        assert_ne!(formatted, "1783000000", "raw epoch must not be shown as-is");
        assert!(formatted.contains(':'), "expected HH:MM:SS in {}", formatted);
        assert!(formatted.contains("2026-07"), "unexpected date in {}", formatted);
    }

    #[test]
    fn token_expiry_out_of_range_falls_back_to_epoch() {
        assert_eq!(format_token_expiry(u64::MAX), u64::MAX.to_string());
    }

    #[test]
    fn first_admin_enrollment_requires_open_window_and_exact_subject() {
        let enrollment = FirstAdminEnrollment { available: true, subject: Some("packaged-subject".into()) };
        let packaged = serde_json::json!({"subject" : "packaged-subject"});
        let other = serde_json::json!({"subject" : "other-subject"});
        assert!(should_enroll_first_admin(&enrollment, &packaged));
        assert!(!should_enroll_first_admin(&enrollment, &other));

        let closed = FirstAdminEnrollment { available: false, subject: Some("packaged-subject".into()) };
        assert!(!should_enroll_first_admin(&closed, &packaged));
    }

    #[test]
    fn callback_head_assembles_across_reads() {
        let request = b"GET /callback?code=xyz&state=s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let (first, second) = request.split_at(request.len() - 3);

        let mut head = CallbackHead::new();
        assert!(matches!(head.push(first), HeadProgress::Incomplete));
        assert!(matches!(head.push(second), HeadProgress::Complete));
        let assembled = head.into_head().expect("complete head must parse");
        assert!(
            assembled.starts_with("GET /callback?code=xyz&state=s HTTP/1.1"),
            "request line must survive reassembly: {}",
            assembled
        );
        assert!(!assembled.contains("\r\n\r\n"), "terminator must not leak into the head");
    }

    #[test]
    fn callback_head_assembles_one_byte_at_a_time() {
        let request = b"HEAD /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let mut head = CallbackHead::new();
        for byte in request.iter().take(request.len() - 1) {
            assert!(
                matches!(head.push(&[*byte]), HeadProgress::Incomplete),
                "head must stay incomplete before the final blank line"
            );
        }
        assert!(matches!(head.push(b"\r\n\r\n"), HeadProgress::Complete));
        let assembled = head.into_head().expect("complete head must parse");
        assert!(assembled.starts_with("HEAD /favicon.ico HTTP/1.1"));
    }

    #[test]
    fn callback_head_rejects_unbounded_streams() {
        let mut head = CallbackHead::new();
        let flood = vec![b'X'; CALLBACK_HEAD_LIMIT + 1];
        assert!(matches!(head.push(&flood), HeadProgress::Overflow));
    }
}

fn open_system_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut command = std::process::Command::new("open");
        command.arg(url);
        command
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = std::process::Command::new("explorer.exe");
        command.arg(url);
        command
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut command = std::process::Command::new("xdg-open");
        command.arg(url);
        command
    };
    #[cfg(not(any(unix, target_os = "windows")))]
    bail!("automatic browser opening is not supported on this platform");

    let status = command.status().context("start system browser")?;
    // explorer.exe routinely exits with a non-zero status (typically 1) even
    // after successfully handing the URL to the default browser, so on Windows
    // only the inability to spawn the launcher counts as failure.
    if !status.success() && !cfg!(windows) {
        bail!("system browser launcher exited with {}", status);
    }
    Ok(())
}

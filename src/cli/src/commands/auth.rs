use anyhow::{bail, Context, Result};
use appmesh::{AppMeshError, OAuthClient, OAuthConfig, TokenProvider};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use crate::app::{Cli, LoginfoArgs, LogoffArgs, LogonArgs};
use crate::client::{api_key_configured, build_client, build_client_with_auth, get_current_endpoint};
use crate::output::format::short_principal;
use crate::util::config::{self, StoredSession, ENV_AUTH_ACCESS_URL, ENV_AUTH_ALLOW_HTTP};
use crate::util::display_env::has_display;
use crate::util::password::{prompt_password, prompt_username, read_password_stdin};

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
    // Daemons older than the refresh-token toggle omit the field; they issue
    // refresh tokens, so absence means enabled.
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

// The built-in password source matches packaged identities by email. Expand
// the packaged short names (admin and guest) to their email form.
const BUILTIN_EMAIL_DOMAIN: &str = "appmesh.local";

fn builtin_email(username: &str) -> Option<String> {
    (!username.contains('@')).then(|| format!("{username}@{BUILTIN_EMAIL_DOMAIN}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginMethod {
    Browser,
    Device,
    Password,
}

// Pick the sign-in flow from the advertised capabilities and the local display:
// a desktop browser round-trip beats a device-code hop, and the built-in
// password source is the last resort.
fn select_login_method(flows: &[String], display: bool) -> Option<LoginMethod> {
    let supports = |flow: &str| flows.iter().any(|candidate| candidate == flow);
    if supports("authorization_code_pkce") && display {
        Some(LoginMethod::Browser)
    } else if supports("device_code") {
        Some(LoginMethod::Device)
    } else if supports("password") {
        Some(LoginMethod::Password)
    } else {
        None
    }
}

// Refresh tokens are issued through the offline_access scope; when the Engine
// disables refresh tokens the login must not request a grant it never receives.
fn login_scopes(scopes: &[String], refresh_token: bool) -> Vec<String> {
    if refresh_token {
        return scopes.to_vec();
    }
    let filtered: Vec<String> = scopes.iter().filter(|scope| scope.as_str() != "offline_access").cloned().collect();
    if filtered.is_empty() {
        // An empty list would make the SDK apply its defaults, which include
        // offline_access; substitute the same defaults without it.
        appmesh::DEFAULT_OAUTH_SCOPES
            .iter()
            .filter(|scope| **scope != "offline_access")
            .map(|scope| (*scope).to_string())
            .collect()
    } else {
        filtered
    }
}

async fn password_login(oauth: &OAuthClient, args: &LogonArgs, builtin: bool) -> Result<appmesh::TokenSet> {
    let username = match args.username.as_deref() {
        Some(value) if !value.trim().is_empty() => value.trim().to_string(),
        Some(_) => bail!("Username cannot be empty"),
        None => prompt_username("Username: ")?,
    };
    if username.is_empty() {
        bail!("Username cannot be empty");
    }
    let password = Zeroizing::new(if args.password_stdin { read_password_stdin()? } else { prompt_password("Password: ")? });
    if password.is_empty() {
        bail!("Password cannot be empty");
    }
    match oauth.password_login(&username, password.as_str()).await {
        Ok(tokens) => Ok(tokens),
        Err(error) => {
            // Retry a rejected packaged short name once as <name>@<domain>,
            // only for the built-in source; a full email or a non-auth failure
            // surfaces the original error.
            let retry = builtin
                .then(|| builtin_email(&username))
                .flatten()
                .filter(|_| matches!(&error, AppMeshError::RequestFailed { status, .. } if status.as_u16() == 401));
            match retry {
                Some(email) => {
                    // The retried identity is user input; keep it out of the log.
                    eprintln!("Built-in password login rejected the short name; retrying with its email form");
                    oauth.password_login(&email, password.as_str()).await.context("Built-in password login failed")
                }
                None => Err(error).context("Built-in password login failed"),
            }
        }
    }
}

// Cluster issuers are plain HTTP on a protected network; the opt-in keeps the
// default fail-closed for every other deployment.
fn env_allows_plain_http() -> bool {
    std::env::var(ENV_AUTH_ALLOW_HTTP)
        .map(|value| !matches!(value.trim().to_ascii_lowercase().as_str(), "" | "0" | "false" | "no"))
        .unwrap_or(false)
}

pub async fn logon(cli: &Cli, args: &LogonArgs) -> Result<i32> {
    if api_key_configured(cli) {
        // The key signs requests after sign-in; saying this up front keeps the
        // interactive flow below from reading as if the key were being ignored.
        eprintln!("Note: --api-key signs requests but does not replace sign-in; continuing with interactive sign-in.");
    }
    let engine = build_client(cli).await?;
    let engine_endpoint = get_current_endpoint(cli)?;
    // Discovery goes over the HTTPS side channel: the WSS transport presents its
    // bearer only at upgrade time, so it must stay unconnected until a token exists.
    // It never forwards: a forwarded request requires a bearer, which logon does
    // not have yet, and the token flow needs the gateway-side configuration that
    // every cluster node shares.
    let advertised: EngineAuthConfig = serde_json::from_value(engine.get_auth_config_https(None).await.context(format!(
        "Engine OAuth discovery failed (TLS CA: {})",
        config::engine_ca_path(cli.home.as_deref(), cli.ca_cert.as_deref())
    ))?)
    .context("Engine returned invalid OAuth configuration")?;
    let builtin_password = advertised.flows.iter().any(|flow| flow == "password");
    let first_admin_enrollment = advertised.first_admin_enrollment;
    let issuer = advertised.issuer;
    let access_url = args
        .auth_access_url
        .clone()
        .or_else(|| std::env::var(ENV_AUTH_ACCESS_URL).ok())
        // The advertised browser_entry is a redirect origin for browsers, not a
        // client discovery route: it carries no issuer path and may use TLS the
        // CLI does not trust. Discovery defaults to the issuer itself.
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
    // The advertised browser entry is a front-channel origin only: the SDK maps
    // login and device verification URLs onto it so the browser gets the entry
    // that serves the login assets and the callback relay. Discovery and token
    // requests keep using the access URL.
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
        let explicit_password = args.password || args.password_stdin || args.username.is_some();
        let method = if explicit_password {
            if !builtin_password {
                bail!("The selected Engine does not enable built-in password login. Use --device or --browser.");
            }
            LoginMethod::Password
        } else {
            match select_login_method(&advertised.flows, has_display()) {
                Some(method) => method,
                None => bail!("The selected Engine does not advertise a supported sign-in flow"),
            }
        };
        match method {
            LoginMethod::Browser => browser_login(&oauth, args.login_timeout).await?,
            LoginMethod::Device => device_login(&oauth).await?,
            LoginMethod::Password => password_login(&oauth, args, builtin_password).await?,
        }
    };

    // Validate the access token at the resource server before reporting success. The
    // refresh token remains only in the OAuth/CLI session and is never installed.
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
        // No usable display name: fall back to the shortened principal ID so the
        // success line never claims an empty identity.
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
    // The endpoint proved reachable and authenticated, so it may become the
    // remembered default even when it was passed explicitly with -H.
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
    // Bearer-token automation carries no local sign-in session; token expiry is
    // only reported when one exists.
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

/// Render an epoch-second token expiry in the system timezone. The raw integer
/// is kept as the fallback so an unformattable value is never hidden.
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

/// Upper bound for a callback request head, matching the previous single-read buffer.
const CALLBACK_HEAD_LIMIT: usize = 16 * 1024;

enum HeadProgress {
    /// More TCP segments are needed before the head can be parsed.
    Incomplete,
    /// The CRLFCRLF terminator arrived; the head is complete.
    Complete,
    /// The peer exceeded the size limit without ever completing the head.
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

    /// The complete head, without the terminator or any bytes that follow it.
    fn into_head(self) -> Result<String> {
        let end = find_head_end(&self.bytes).context("OAuth callback head was incomplete")?;
        std::str::from_utf8(&self.bytes[..end]).context("OAuth callback was not UTF-8").map(str::to_string)
    }
}

fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Read the callback request head incrementally until the CRLFCRLF terminator,
/// EOF, or the size cap. Peers that never deliver a complete head yield None so
/// they get a 400 and the caller keeps waiting for the real callback; overall
/// time is bounded by the login timeout around `wait_for_callback`.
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
        builtin_email, format_token_expiry, login_scopes, logoff_message, select_login_method, should_enroll_first_admin,
        CallbackHead, EngineAuthConfig, FirstAdminEnrollment, HeadProgress, LoginMethod, CALLBACK_HEAD_LIMIT,
        REVOKED_NOTICE,
    };

    fn flows(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| entry.to_string()).collect()
    }

    #[test]
    fn login_method_prefers_browser_on_desktop() {
        let advertised = flows(&["authorization_code_pkce", "device_code", "password"]);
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
        let advertised = flows(&["device_code", "password"]);
        assert_eq!(select_login_method(&advertised, true), Some(LoginMethod::Device));
    }

    #[test]
    fn login_method_falls_back_to_password_as_last_resort() {
        let advertised = flows(&["password"]);
        assert_eq!(select_login_method(&advertised, true), Some(LoginMethod::Password));
        assert_eq!(select_login_method(&advertised, false), Some(LoginMethod::Password));
    }

    #[test]
    fn login_method_rejects_unknown_flows() {
        assert_eq!(select_login_method(&[], true), None);
        assert_eq!(select_login_method(&flows(&["client_credentials"]), false), None);
    }

    #[test]
    fn logoff_message_names_what_revocation_actually_ended() {
        // The local session always goes away; only the refresh-token family is
        // revoked, so the line must not claim the live access token was too.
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
        // Daemons predating the toggle omit refresh_token; they issue refresh
        // tokens, so the CLI must treat absence as enabled.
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
        // offline_access is what makes the issuer hand out a refresh token; a
        // daemon with refresh_token=false must never see it requested.
        let advertised = flows(&["openid", "profile", "offline_access"]);
        let filtered = login_scopes(&advertised, false);
        assert_eq!(filtered, flows(&["openid", "profile"]));
        assert_eq!(login_scopes(&advertised, true), advertised);
    }

    #[test]
    fn login_scopes_never_passes_an_empty_set() {
        // An empty scope list would make the SDK re-apply its defaults, which
        // include offline_access; the fallback must supply defaults without it.
        let filtered = login_scopes(&[], false);
        assert!(!filtered.is_empty());
        assert!(filtered.iter().any(|scope| scope == "openid"));
        assert!(!filtered.iter().any(|scope| scope == "offline_access"));
        assert_eq!(login_scopes(&flows(&["offline_access"]), false), filtered);
    }

    #[test]
    fn builtin_email_maps_short_names() {
        // The built-in password source rejects bare "admin" and matches by email.
        assert_eq!(builtin_email("admin").as_deref(), Some("admin@appmesh.local"));
        assert_eq!(builtin_email("guest").as_deref(), Some("guest@appmesh.local"));
    }

    #[test]
    fn builtin_email_never_rewrites_addresses() {
        // Appending a second domain would retry a doomed request and mask the
        // original failure.
        assert_eq!(builtin_email("admin@appmesh.local"), None);
    }

    #[test]
    fn token_expiry_is_human_readable() {
        // 1783000000 is 2026-07-02T04:26:40Z; any local offset (max ±14h) keeps
        // the rendered date in July 2026, so the assertion holds in every tz.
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
        // The terminator and request line arrive in separate reads: the head must
        // only be parsed once the final blank line has been received.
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

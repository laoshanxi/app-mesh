// client_http.rs

use async_trait::async_trait;
use base64::Engine;
use bytes::Bytes;
use log::{debug, error, info, warn};
use reqwest::{Client as ReqwestClient, Method, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::task::JoinHandle;

use crate::constants::*;
use crate::error::AppMeshError;
use crate::models::*;
use crate::oauth::TokenProvider;
use crate::request_signature::{is_file_endpoint, is_stream_endpoint, new_nonce, RequestSigner};
use crate::requester::Requester;
use crate::response_ext::ResponseExt;
use crate::subscribe::EventCallback;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[cfg(unix)]
use nix::unistd::{chown, Gid, Group, Uid, User as UnixUser};

type Result<T> = std::result::Result<T, AppMeshError>;

// ---------------------------------------------------------------------------
// Helper: build small header/query maps without per-call HashMap::new boilerplate
// ---------------------------------------------------------------------------
macro_rules !hmap
{
	() =>{HashMap::new ()};
	($($k:expr => $v:expr),+ $(,)?) => {{
        let mut m = HashMap::with_capacity(8);
	$(m.insert($k.to_string(), $v.to_string());) + m
}
}
;
}

// ---------------------------------------------------------------------------
// HTTPRequester
// ---------------------------------------------------------------------------

/// HTTP-based requester implementation
pub struct HTTPRequester {
    url: String,
    client: ReqwestClient,
    /// SSE streams outlive any total request timeout (a follow runs until its
    /// end event); this client drops it and keeps a read timeout instead.
    stream_client: ReqwestClient,
    access_token: Arc<RwLock<Option<String>>>,
    forward_to: Arc<Mutex<Option<String>>>,
    signer: RwLock<Option<RequestSigner>>,
}

impl HTTPRequester {
    /// Creates an HTTP requester for `url` with the given TLS verification, optional client certificate, and request
    /// timeout.
    pub fn new(
        url: String,
        ssl_verify: Option<String>,
        ssl_client_cert: Option<(String, String)>,
        timeout: Option<Duration>,
        danger_accept_invalid_certs: bool,
    ) -> Result<Self> {
        let timeout = timeout.unwrap_or(Duration::from_secs(60));
        // Engine SDK sessions deliberately have no cookie store. Browser application
        // state is a separate concern; SDK authentication is RFC 6750 Bearer-only.
        let verify = if danger_accept_invalid_certs {
            crate::tls_config::SslVerify::False
        } else {
            crate::tls_config::resolve_ssl_verify(ssl_verify)?
        };
        let client_cert = ssl_client_cert.map(|(cert, key)| crate::tls_config::ClientCert::Pair(cert, key));
        let tls_builder = |builder: reqwest::ClientBuilder| -> Result<reqwest::ClientBuilder> {
            crate::tls_config::configure_reqwest_tls(builder, &verify, client_cert.as_ref())
                .map_err(AppMeshError::ConfigurationError)
        };
        let client = tls_builder(ReqwestClient::builder().timeout(timeout))?.build()?;
        // No total timeout (the server ends the stream itself and pings every
        // 15s); a 60s read timeout still detects a dead peer between pings.
        let stream_client = tls_builder(ReqwestClient::builder().read_timeout(Duration::from_secs(60)))?.build()?;

        Ok(Self {
            url,
            client,
            stream_client,
            access_token: Arc::new(RwLock::new(None)),
            forward_to: Arc::new(Mutex::new(None)),
            signer: RwLock::new(None),
        })
    }

    /// Convert reqwest::Response to http::Response<Bytes>
    async fn to_http_response(resp: reqwest::Response) -> Result<http::Response<Bytes>> {
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.bytes().await?;

        let mut builder = http::Response::builder().status(status);
        if let Some(header_map) = builder.headers_mut() {
            *header_map = headers;
        }

        builder.body(body).map_err(|e| AppMeshError::RequestFailed {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("Failed to build response: {}", e),
        })
    }

    fn add_common_headers(&self, headers: &mut HashMap<String, String>) {
        headers.entry(HTTP_HEADER_KEY_USER_AGENT.to_string()).or_insert_with(|| HTTP_USER_AGENT.to_string());

        if let Some(token) = self.access_token.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            headers
                .entry(HTTP_HEADER_JWT_AUTHORIZATION.to_string())
                .or_insert_with(|| format!("{}{}", HTTP_HEADER_AUTH_BEARER, token));
        }

        // Poisoning is benign here (guarded state stays valid), so recover the guard.
        // Sent as given: a bare host is resolved to the server's own service port; the
        // client-side port may be a host-side mapping that does not exist on the target.
        if let Some(forward_to) = self.forward_to.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            headers.insert(HTTP_HEADER_KEY_FORWARDING_HOST.to_string(), forward_to.clone());
        }
        // Fresh per-request nonce for the daemon's replay protection (enforce by
        // default), even when request signing is not enabled. An explicit signer
        // rewrites the same header with the nonce it signs.
        headers.entry(HTTP_HEADER_KEY_X_NONCE.to_string()).or_insert_with(new_nonce);
    }

    /// The body hash to sign with, or `None` when no signer is configured.
    /// Applies the file-endpoint exemption (those endpoints sign the empty
    /// string regardless of the streamed/buffered body).
    fn signing_body_sha(&self, path: &str, body: Option<&[u8]>) -> Option<String> {
        self.signer.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(|_| RequestSigner::body_sha256_hex(path, body))
    }

    /// Merge caller headers with the common ones and, when a signer is
    /// installed, the four signature headers (which take precedence, so a
    /// caller cannot override a fresh signature with a stale one).
    fn build_request_headers(
        &self,
        method: &Method,
        path: &str,
        headers: Option<HashMap<String, String>>,
        query: Option<&HashMap<String, String>>,
        signed_body_sha256: Option<String>,
    ) -> HashMap<String, String> {
        let mut all_headers = headers.unwrap_or_default();
        self.add_common_headers(&mut all_headers);
        if let Some(body_sha256) = signed_body_sha256 {
            if let Some(signer) = self.signer.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
                // Fresh timestamp and nonce per request: a retry after a token
                // refresh must never replay a nonce.
                let signature_headers =
                    signer.sign_request_with_body_hash(method.as_str(), path, query, &body_sha256, &new_nonce());
                for (k, v) in signature_headers {
                    all_headers.insert(k, v);
                }
            }
        }
        all_headers
    }

    /// Execute a request and return the raw `reqwest::Response` without buffering the body.
    // Private two-caller helper; the shapes mirror the Requester::send signature.
    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        method: Method,
        path: &str,
        body: Option<reqwest::Body>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
        signed_body_sha256: Option<String>,
    ) -> Result<reqwest::Response> {
        self.execute_on(&self.client, method, path, body, headers, query, fail_on_error, signed_body_sha256).await
    }

    /// [`Self::execute`] on a caller-chosen client handle: SSE streams use the
    /// no-total-timeout client so a long follow is not cut short.
    #[allow(clippy::too_many_arguments)]
    async fn execute_on(
        &self,
        client: &ReqwestClient,
        method: Method,
        path: &str,
        body: Option<reqwest::Body>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
        signed_body_sha256: Option<String>,
    ) -> Result<reqwest::Response> {
        // Signed requests carry a percent-only encoded query on the wire
        // (space → %20, never '+'): reqwest's `.query()` form-encodes a space
        // as '+', which the daemon keeps literal, so the daemon-visible decoded
        // values would differ from the signed ones. Unsigned requests keep the
        // library-default `.query()` serialization untouched.
        let signing = signed_body_sha256.is_some();
        // Sign the exact URL reqwest sends: the url crate normalizes escapes, and
        // `Url::join` would drop a base path prefix from the signed path.
        let mut url = format!("{}{}", self.url, path);
        if signing {
            if let Some(encoded) = query.as_ref().and_then(crate::request_signature::encode_query) {
                url.push('?');
                url.push_str(&encoded);
            }
        }
        let wire_path =
            reqwest::Url::parse(&url).ok().map(|parsed| parsed.path().to_string()).unwrap_or_else(|| path.to_string());
        debug!("{} {} {}", method, path, url);

        let mut req = client.request(method.clone(), &url);

        let all_headers = self.build_request_headers(&method, &wire_path, headers, query.as_ref(), signed_body_sha256);
        for (k, v) in all_headers {
            req = req.header(k, v);
        }

        if let Some(body) = body {
            req = req.body(body)
        }

        if !signing {
            if let Some(query) = query {
                req = req.query(&query);
            }
        }

        let resp = req.send().await?;

        if fail_on_error && !resp.status().is_success() && resp.status() != StatusCode::PRECONDITION_REQUIRED {
            let status = resp.status();
            let text = resp.text().await?;
            error!("HTTP {} error for {} {}", status, method, path);
            return Err(AppMeshError::RequestFailed { status, message: text });
        }

        Ok(resp)
    }
}

#[async_trait]
impl Requester for HTTPRequester {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
    ) -> Result<http::Response<Bytes>> {
        let signed_body_sha256 = self.signing_body_sha(path, body);
        let body = body.map(|b| reqwest::Body::from(b.to_vec()));
        let resp = self.execute(method, path, body, headers, query, fail_on_error, signed_body_sha256).await?;
        Self::to_http_response(resp).await
    }

    async fn send_streaming(
        &self,
        method: Method,
        path: &str,
        body: Option<reqwest::Body>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
    ) -> Result<Option<reqwest::Response>> {
        // A streaming body cannot be hashed without buffering it. The streamed
        // file and SSE endpoints are exempt (empty-string hash); a body-less
        // request hashes the empty string; anything else cannot be signed.
        let signed_body_sha256 = {
            let signer = self.signer.read().unwrap_or_else(|e| e.into_inner());
            match signer.as_ref() {
                None => None,
                Some(_) if body.is_none() || is_file_endpoint(path) || is_stream_endpoint(path) => {
                    Some(RequestSigner::body_sha256_hex(path, None))
                }
                Some(_) => {
                    return Err(AppMeshError::ConfigurationError(
                        "a streamed request body cannot be HMAC-signed; use a buffered body or a file endpoint".into(),
                    ))
                }
            }
        };
        Ok(Some(
            self.execute_on(&self.stream_client, method, path, body, headers, query, fail_on_error, signed_body_sha256)
                .await?,
        ))
    }

    fn request_signer(&self) -> Option<RequestSigner> {
        self.signer.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_request_signer(&self, signer: Option<RequestSigner>) {
        *self.signer.write().unwrap_or_else(|e| e.into_inner()) = signer;
    }

    fn set_forward_to(&self, url: Option<String>) {
        *self.forward_to.lock().unwrap_or_else(|e| e.into_inner()) = url;
    }

    fn get_forward_to(&self) -> Option<String> {
        self.forward_to.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn handle_token_update(&self, token: Option<String>) {
        *self.access_token.write().unwrap_or_else(|e| e.into_inner()) = token;
    }

    fn get_access_token(&self) -> Option<String> {
        self.access_token.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

// ---------------------------------------------------------------------------
// AppMeshClient
// ---------------------------------------------------------------------------

/// Main AppMesh client for interacting with the AppMesh service.
///
/// Construct via [`crate::ClientBuilder`].
pub struct AppMeshClient {
    pub(crate) req: Box<dyn Requester>,
    url: String,
    /// Whether automatic token refresh is enabled.
    auto_refresh: AtomicBool,
    /// Handle to the background token-refresh task (if running).
    refresh_handle: Mutex<Option<JoinHandle<()>>>,
    /// Serializes renewals. Rotation makes a refresh token single-use, so two concurrent
    /// renewals would present the same one and the loser would be told it is revoked.
    renew_lock: tokio::sync::Mutex<()>,
    /// Optional external token source. It owns refresh/revocation; the Engine client
    /// receives only the current access token.
    token_provider: Mutex<Option<Arc<dyn TokenProvider>>>,
    /// Namespace attached as `X-AppMesh-Namespace` on legacy app requests.
    namespace: Mutex<Option<String>>,
}

impl std::fmt::Debug for AppMeshClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppMeshClient")
            .field("url", &self.url)
            .field("requester", &"<dyn Requester>")
            .field("auto_refresh", &self.auto_refresh.load(Ordering::Relaxed))
            .finish()
    }
}

// -- Construction -----------------------------------------------------------

impl AppMeshClient {
    /// Create a new HTTP-backed client (crate-internal; public construction
    /// goes through [`crate::ClientBuilder`], which validates inputs).
    pub(crate) fn new(
        url: Option<String>,
        ssl_verify: Option<String>,
        ssl_client_cert: Option<(String, String)>,
        timeout: Option<Duration>,
        danger_accept_invalid_certs: bool,
    ) -> Result<Arc<Self>> {
        let url = url.unwrap_or_else(|| DEFAULT_HTTP_URL.to_string());
        let requester = HTTPRequester::new(url.clone(), ssl_verify, ssl_client_cert, timeout, danger_accept_invalid_certs)?;
        Ok(Arc::new(Self {
            req: Box::new(requester),
            url,
            auto_refresh: AtomicBool::new(false),
            refresh_handle: Mutex::new(None),
            renew_lock: tokio::sync::Mutex::new(()),
            token_provider: Mutex::new(None),
            namespace: Mutex::new(None),
        }))
    }

    /// Create an `AppMeshClient` with a custom [`Requester`] (for TCP / WSS).
    pub(crate) fn with_requester(requester: Box<dyn Requester>, url: String) -> Arc<Self> {
        Arc::new(Self {
            req: requester,
            url,
            auto_refresh: AtomicBool::new(false),
            refresh_handle: Mutex::new(None),
            renew_lock: tokio::sync::Mutex::new(()),
            token_provider: Mutex::new(None),
            namespace: Mutex::new(None),
        })
    }

    /// Enable or disable background token auto-refresh.
    pub fn set_provider_auto_refresh(self: &Arc<Self>, enable: bool) {
        self.auto_refresh.store(enable, Ordering::Relaxed);
        if !enable {
            self.cancel_refresh_task();
        } else if self.get_access_token().is_some() {
            self.schedule_token_refresh();
        }
    }

    /// Close the client and release resources.
    pub fn close(&self) {
        self.cancel_refresh_task();
        self.req.close();
    }

    /// Cancel the running refresh task, if any.
    fn cancel_refresh_task(&self) {
        if let Some(h) = self.refresh_handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
    }

    /// Set the cluster forwarding host (`X-Target-Host`), sent as given: a bare host is
    /// resolved to the server's own service port.
    ///
    /// It applies to every call, the streaming ones included. The TCP and WSS clients
    /// dial the agent REST listener ([`DEFAULT_AGENT_PORT`]) for a forwarded stream; an
    /// HTTP client on the engine's own listener (port 6063) fails with the daemon's 400.
    pub fn set_forward_to(&self, url: Option<String>) {
        self.req.set_forward_to(url);
    }

    /// Install or remove the HMAC-SHA256 request signer (opt-in).
    ///
    /// When set, every request carries `X-Request-Key`, `X-Timestamp`,
    /// `X-Nonce`, and `X-Signature` per `docs/source/Security.md`. The secret
    /// stays in memory and is never logged. Pass `None` to stop signing.
    pub fn set_request_signer(&self, signer: Option<RequestSigner>) {
        self.req.set_request_signer(signer);
    }

    /// Get the cluster forwarding host.
    pub fn get_forward_to(&self) -> Option<String> {
        self.req.get_forward_to()
    }

    /// Set the namespace sent as `X-AppMesh-Namespace` on legacy app requests.
    /// `None` (the default) leaves the header off, so the server uses `default`.
    pub fn set_namespace(&self, namespace: Option<String>) {
        *self.namespace.lock().unwrap_or_else(|e| e.into_inner()) = namespace.filter(|value| !value.is_empty());
    }

    /// Get the namespace attached to legacy app requests, if set.
    pub fn get_namespace(&self) -> Option<String> {
        self.namespace.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Attach the configured namespace to legacy app-path requests unless the
    /// caller already supplied the header.
    fn with_namespace_header(
        &self,
        path: &str,
        headers: Option<HashMap<String, String>>,
    ) -> Option<HashMap<String, String>> {
        if !is_legacy_app_path(path) {
            return headers;
        }
        let Some(namespace) = self.get_namespace() else {
            return headers;
        };
        let mut headers = headers.unwrap_or_default();
        if !headers.keys().any(|name| name.eq_ignore_ascii_case(HTTP_HEADER_KEY_X_APPMESH_NAMESPACE)) {
            headers.insert(HTTP_HEADER_KEY_X_APPMESH_NAMESPACE.to_string(), namespace);
        }
        Some(headers)
    }

    /// Execute a raw request (useful for advanced use cases).
    pub async fn raw_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
    ) -> Result<http::Response<Bytes>> {
        self.send(method, path, body, headers, query, fail_on_error).await
    }

    /// Install an external access-token provider. The provider is consulted before
    /// every request, and only its access token is ever attached to Engine traffic.
    pub fn set_token_provider(&self, provider: Option<Arc<dyn TokenProvider>>) {
        *self.token_provider.lock().unwrap_or_else(|error| error.into_inner()) = provider;
    }

    pub(crate) fn get_token_provider(&self) -> Option<Arc<dyn TokenProvider>> {
        self.token_provider.lock().unwrap_or_else(|error| error.into_inner()).clone()
    }

    /// Whether the transport's event demuxer is currently running.
    pub fn demuxer_running(&self) -> bool {
        self.req.get_demuxer().map(|d| d.is_running()).unwrap_or(false)
    }

    /// Push a fresh provider-managed bearer to the requester, if a provider is
    /// attached. Mirrors the Python SDK's `_ensure_demuxer`, which consults the
    /// provider before the WSS upgrade instead of reusing the last stored token.
    async fn refresh_requester_token(&self) -> Result<()> {
        self.prepare_bearer().await.map(|_| ())
    }

    /// Push a fresh provider-managed bearer into the requester and return the
    /// provider; `Ok(None)` without a provider (TCP/WSS SSE side channels read that token).
    pub(crate) async fn prepare_bearer(&self) -> Result<Option<(Arc<dyn TokenProvider>, String)>> {
        let provider = self.token_provider.lock().unwrap_or_else(|error| error.into_inner()).clone();
        if let Some(provider) = provider {
            let token = provider.access_token().await?;
            self.req.handle_token_update(Some(token.clone()));
            return Ok(Some((provider, token)));
        }
        Ok(None)
    }

    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
    ) -> Result<http::Response<Bytes>> {
        let headers = self.with_namespace_header(path, headers);
        let Some((provider, sent_token)) = self.prepare_bearer().await? else {
            return self.req.send(method, path, body, headers, query, fail_on_error).await;
        };

        // Keep the first response available so a static/non-refreshable provider still
        // reports the Engine's 401. The body is a borrowed byte slice that the requester
        // copies per send, so every request here is replayable; the retry gate is the
        // provider's refresh grant (Python SDK parity: refresh once after a 401 when
        // the request body can be re-sent). The rejected token is passed along so the
        // provider can coalesce racing refreshes instead of issuing a second grant.
        // A signed request only spends the single-use refresh token when the server
        // pins the 401 on the bearer (should_refresh_on_unauthorized).
        let signed = self.req.request_signer().is_some();
        let response = self.req.send(method.clone(), path, body, headers.clone(), query.clone(), false).await?;
        let www_authenticate = response.headers().get("WWW-Authenticate").and_then(|v| v.to_str().ok());
        if response.status() == StatusCode::UNAUTHORIZED
            && provider.can_refresh()
            && crate::request_signature::should_refresh_on_unauthorized(signed, www_authenticate)
        {
            if let Ok(tokens) = provider.refresh_access_token(&sent_token).await {
                self.req.handle_token_update(Some(tokens.access_token));
                return self.req.send(method, path, body, headers, query, fail_on_error).await;
            }
        }
        if fail_on_error && !response.status().is_success() && response.status() != StatusCode::PRECONDITION_REQUIRED {
            return Err(AppMeshError::RequestFailed {
                status: response.status(),
                message: String::from_utf8_lossy(response.body()).into_owned(),
            });
        }
        Ok(response)
    }
}

// -- Authentication ---------------------------------------------------------

impl AppMeshClient {
    /// Get the current access token, if any.
    pub fn get_access_token(&self) -> Option<String> {
        self.req.get_access_token()
    }

    /// Set a caller-owned access token without contacting Engine.
    /// Engine validates it when an API request is made.
    pub fn set_token(self: &Arc<Self>, token: &str) {
        self.req.handle_token_update(Some(token.to_string()));
        if self.auto_refresh.load(Ordering::Relaxed) {
            self.schedule_token_refresh();
        }
    }

    /// Clear the locally attached bearer without calling Engine or the authentication service.
    pub fn clear_token(&self) {
        self.cancel_refresh_task();
        self.req.handle_token_update(None);
    }

    /// Revoke through the installed token provider and clear local bearer state.
    pub async fn revoke_provider_tokens(&self) -> Result<()> {
        self.cancel_refresh_task();
        let provider = self.token_provider.lock().unwrap_or_else(|e| e.into_inner()).take();
        let result = match provider {
            Some(provider) => provider.revoke().await.map(|_| ()),
            None => Ok(()),
        };
        self.req.handle_token_update(None);
        result
    }

    /// Refresh through the installed provider. Refresh tokens never go to Engine.
    pub async fn refresh_provider_token(&self) -> Result<()> {
        let _guard = self.renew_lock.lock().await;
        let provider = self
            .token_provider
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
            .ok_or_else(|| AppMeshError::AuthenticationFailed("no token provider is installed".into()))?;
        let tokens = provider.force_refresh().await?;
        self.req.handle_token_update(Some(tokens.access_token));
        Ok(())
    }

    /// Start background token auto-refresh.
    ///
    /// Renews once the token has consumed `TOKEN_REFRESH_LIFETIME_RATIO` of its lifetime;
    /// failed renewals retry with bounded backoff.
    pub fn schedule_token_refresh(self: &Arc<Self>) {
        if !self.auto_refresh.load(Ordering::Relaxed) {
            return;
        }

        // Cancel any existing refresh task first
        self.cancel_refresh_task();

        let weak = Arc::downgrade(self);

        let handle = tokio::spawn(async move {
            let mut failures: u32 = 0;
            loop {
                let (mut sleep_duration, mut due) = {
                    let Some(client) = weak.upgrade() else { break };
                    if !client.auto_refresh.load(Ordering::Relaxed) {
                        break;
                    }
                    Self::compute_refresh_plan(&client)
                };
                if failures > 0 {
                    // Retry on the backoff schedule, not the stale plan.
                    sleep_duration = Self::refresh_retry_delay(failures);
                    due = true;
                }

                tokio::time::sleep(sleep_duration).await;

                // Re-acquire the client (it may have been dropped)
                let Some(client) = weak.upgrade() else { break };
                if !client.auto_refresh.load(Ordering::Relaxed) {
                    break;
                }
                if !due {
                    continue;
                }

                debug!("Auto-refresh: attempting token renewal");
                match client.refresh_provider_token().await {
                    Ok(()) => {
                        if failures > 0 {
                            info!("Auto-refresh: token renewal recovered after {} failure(s)", failures);
                        }
                        failures = 0;
                        debug!("Auto-refresh: token renewed successfully");
                    }
                    Err(e) => {
                        failures = failures.saturating_add(1);
                        // Log sparsely: a daemon outage must not flood at the backoff rate.
                        // Not is_multiple_of: that needs Rust 1.87 and this crate declares
                        // no MSRV, so it would silently raise the bar for consumers.
                        #[allow(clippy::manual_is_multiple_of)]
                        if failures == 1 || failures % TOKEN_REFRESH_LOG_EVERY == 0 {
                            warn!("Auto-refresh: token renewal failed (attempt {}): {}", failures, e);
                        }
                    }
                }
            }
            debug!("Auto-refresh: background task exiting");
        });

        *self.refresh_handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    /// Seconds before expiry at which to renew: a fraction of the token's own lifetime,
    /// floored at `TOKEN_REFRESH_MARGIN_SECS`.
    fn refresh_margin(token: &str, exp: u64, iat: u64, now: u64) -> u64 {
        let lifetime = if iat > 0 && exp > iat { exp - iat } else { exp.saturating_sub(now) };
        let margin = ((lifetime as f64 * (1.0 - TOKEN_REFRESH_LIFETIME_RATIO)) as u64).max(TOKEN_REFRESH_MARGIN_SECS);

        // Jitter derived from the token: stable across polls, distinct per client.
        let mut hash: u32 = 2166136261; // FNV-1a
        for b in token.as_bytes() {
            hash ^= *b as u32;
            hash = hash.wrapping_mul(16777619);
        }
        let spread = margin as f64 * TOKEN_REFRESH_JITTER_RATIO;
        let offset = ((hash % 2001) as f64 / 1000.0 - 1.0) * spread;
        let jittered = ((margin as f64) + offset).max(1.0) as u64;

        // Clamp last: the floor (and its jitter) must never exceed the token's own life,
        // or the loop would spin at ~1Hz.
        if lifetime > 0 {
            jittered.min(lifetime / 2)
        } else {
            jittered
        }
    }

    /// How long to sleep, and whether a renewal is due afterwards. Sleep is capped at
    /// `TOKEN_REFRESH_INTERVAL_SECS` so a token replaced elsewhere is noticed.
    fn compute_refresh_plan(client: &AppMeshClient) -> (Duration, bool) {
        let poll = Duration::from_secs(TOKEN_REFRESH_INTERVAL_SECS);

        let Some(jwt_str) = client.get_access_token() else {
            // A held refresh token can still mint a new access token; with neither
            // credential there is nothing to renew, so just idle.
            let has_provider = client.token_provider.lock().unwrap_or_else(|error| error.into_inner()).is_some();
            return if has_provider { (Duration::from_secs(1), true) } else { (poll, false) };
        };

        // Unreadable lifetime: fall back to the fixed cadence.
        let Some((exp, iat)) = Self::decode_jwt_times(&jwt_str) else {
            return (poll, true);
        };

        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let refresh_at = exp.saturating_sub(Self::refresh_margin(&jwt_str, exp, iat, now));
        if refresh_at <= now {
            return (Duration::from_secs(1), true); // at or past the refresh point
        }
        let wait = refresh_at - now;
        if wait > TOKEN_REFRESH_INTERVAL_SECS {
            (poll, false) // not due yet; wake up only to re-evaluate
        } else {
            (Duration::from_secs(wait), true)
        }
    }

    /// Bounded exponential backoff for the nth consecutive renewal failure (n >= 1).
    fn refresh_retry_delay(failures: u32) -> Duration {
        let shift = failures.saturating_sub(1).min(16);
        let secs = TOKEN_REFRESH_RETRY_BASE_SECS.saturating_mul(1u64 << shift).min(TOKEN_REFRESH_RETRY_MAX_SECS);
        Duration::from_secs(secs)
    }

    /// Decode the `exp` and `iat` claims from a JWT without signature verification.
    /// `iat` is 0 when the claim is absent; callers must cope.
    fn decode_jwt_times(token: &str) -> Option<(u64, u64)> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return None;
        }

        // Decode the payload (second part) using base64 URL-safe no-pad
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
        let payload: Value = serde_json::from_slice(&payload_bytes).ok()?;
        let exp = payload.get("exp")?.as_u64()?;
        let iat = payload.get("iat").and_then(|v| v.as_u64()).unwrap_or(0);
        Some((exp, iat))
    }
}

// -- Principal and authorization management --------------------------------

impl AppMeshClient {
    /// Returns the principal the current token authenticates as.
    pub async fn get_current_principal(&self) -> Result<Value> {
        let resp = self.send(Method::GET, "/appmesh/principals/self", None, None, None, true).await?;
        resp.json()
    }

    /// Lists all registered principals.
    pub async fn list_principals(&self) -> Result<Value> {
        let resp = self.send(Method::GET, "/appmesh/principals", None, None, None, true).await?;
        resp.json()
    }

    /// Creates or updates a principal permission mapping.
    pub async fn update_principal(&self, principal_id: &str, policy: Value) -> Result<()> {
        let body_bytes = serde_json::to_vec(&policy)?;
        self.send(
            Method::PATCH,
            &format!("/appmesh/principals/{}", encode_path_segment(principal_id)),
            Some(&body_bytes),
            Some(hmap! {HTTP_HEADER_CONTENT_TYPE => "application/json"}),
            None,
            true,
        )
        .await?;
        Ok(())
    }

    /// Deletes a principal.
    pub async fn delete_principal(&self, principal_id: &str) -> Result<()> {
        self.send(
            Method::DELETE,
            &format!("/appmesh/principals/{}", encode_path_segment(principal_id)),
            None,
            None,
            None,
            true,
        )
        .await?;
        Ok(())
    }

    /// Returns the effective permissions for the current verified principal.
    pub async fn get_effective_permissions(&self) -> Result<Vec<String>> {
        let resp = self.send(Method::GET, "/appmesh/principals/self/permissions", None, None, None, true).await?;
        json_string_array(&resp.json()?)
    }

    /// Lists every permission known to the server.
    pub async fn list_permissions(&self) -> Result<Vec<String>> {
        let resp = self.send(Method::GET, "/appmesh/permissions", None, None, None, true).await?;
        json_string_array(&resp.json()?)
    }

    /// Lists all roles and their permission sets.
    pub async fn list_roles(&self) -> Result<HashMap<String, Vec<String>>> {
        let resp = self.send(Method::GET, "/appmesh/roles", None, None, None, true).await?;
        let json: Value = resp.json()?;
        let mut roles = HashMap::new();
        if let Some(obj) = json.as_object() {
            for (key, value) in obj {
                if let Some(arr) = value.as_array() {
                    let perms: Vec<String> = arr.iter().filter_map(|v| v.as_str().map(String::from)).collect();
                    roles.insert(key.clone(), perms);
                }
            }
        }
        Ok(roles)
    }

    /// Creates or updates a role permission mapping.
    pub async fn update_role(&self, role: &str, permissions: Vec<String>) -> Result<()> {
        let body_bytes = serde_json::to_vec(&permissions)?;
        self.send(
            Method::PUT,
            &format!("/appmesh/roles/{}", encode_path_segment(role)),
            Some(&body_bytes),
            Some(hmap! {HTTP_HEADER_CONTENT_TYPE => "application/json"}),
            None,
            true,
        )
        .await?;
        Ok(())
    }

    /// Deletes a role.
    pub async fn delete_role(&self, role: &str) -> Result<()> {
        self.send(Method::DELETE, &format!("/appmesh/roles/{}", encode_path_segment(role)), None, None, None, true).await?;
        Ok(())
    }
}

/// Legacy app routes that take their namespace from `X-AppMesh-Namespace`.
fn is_legacy_app_path(path: &str) -> bool {
    path == "/appmesh/apps"
        || path.starts_with("/appmesh/apps/")
        || path == "/appmesh/app"
        || path.starts_with("/appmesh/app/")
}

/// Parse a JSON array of strings, failing loudly on a malformed (non-array) body.
fn json_string_array(json: &Value) -> Result<Vec<String>> {
    json.as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .ok_or_else(|| AppMeshError::SerializationError(format!("Expected JSON array, got: {}", json)))
}

/// Parse a numeric response header. A present-but-malformed value is an error:
/// defaulting to 0 would report a failed process as successful.
fn parse_numeric_header<T: std::str::FromStr>(name: &str, value: &http::HeaderValue) -> Result<T> {
    value
        .to_str()
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AppMeshError::SerializationError(format!("Malformed {} response header: {:?}", name, value)))
}

/// Percent-encode a URL path segment: space becomes `%20` and `+` becomes
/// `%2B`. Form encoding is wrong in a path — the daemon reads a `+` back as a
/// literal plus.
pub(crate) fn encode_path_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => encoded.push(byte as char),
            _ => {
                encoded.push('%');
                encoded.push(HEX[(byte >> 4) as usize] as char);
                encoded.push(HEX[(byte & 0x0F) as usize] as char);
            }
        }
    }
    encoded
}

/// Percent-encode a full remote file path for the X-File-Path header:
/// each '/'-separated segment is encoded, so separators stay literal and the
/// daemon's single decode restores the exact path (space is %20, not '+').
pub(crate) fn encode_file_path(path: &str) -> String {
    path.split('/').map(encode_path_segment).collect::<Vec<_>>().join("/")
}

// -- Application Management -------------------------------------------------

impl AppMeshClient {
    /// List all applications.
    pub async fn list_apps(&self) -> Result<Vec<Application>> {
        let resp = self.send(Method::GET, "/appmesh/apps", None, None, None, true).await?;
        let apps: Vec<Application> = resp.json()?;
        Ok(apps)
    }

    /// Get a single application by name.
    pub async fn get_app(&self, name: &str) -> Result<Application> {
        let resp =
            self.send(Method::GET, &format!("/appmesh/apps/{}", encode_path_segment(name)), None, None, None, true).await?;
        resp.json()
    }

    /// Get incremental stdout/stderr for a running or completed process.
    ///
    /// `output_position` is the next cursor to read from, and `exit_code` is populated once the
    /// process has already finished. `timeout` controls server-side long polling. `max_size` is
    /// the max read buffer size in bytes (wire query `stdout_maxsize`).
    pub async fn get_app_output(
        &self,
        name: &str,
        stdout_position: i64,
        stdout_index: i32,
        max_size: i32,
        process_uuid: Option<&str>,
        timeout: Option<i32>,
    ) -> Result<AppOutput> {
        let mut query = hmap!();
        if stdout_index > 0 {
            query.insert(HTTP_QUERY_KEY_STDOUT_INDEX.into(), stdout_index.to_string());
        }
        if stdout_position > 0 {
            query.insert(HTTP_QUERY_KEY_STDOUT_POSITION.into(), stdout_position.to_string());
        }
        if max_size > 0 {
            query.insert(HTTP_QUERY_KEY_STDOUT_MAXSIZE.into(), max_size.to_string());
        }
        if let Some(uuid) = process_uuid {
            query.insert(HTTP_QUERY_KEY_PROCESS_UUID.into(), uuid.to_string());
        }
        if let Some(t) = timeout {
            query.insert(HTTP_QUERY_KEY_TIMEOUT.into(), t.to_string());
        }

        let resp = self
            .send(
                Method::GET,
                &format!("/appmesh/apps/{}/output", encode_path_segment(name)),
                None,
                None,
                Some(query),
                false,
            )
            .await?;

        // Now we can read headers *and* body without cloning, thanks to &self on ResponseExt
        let mut out =
            AppOutput { status_code: resp.status().as_u16(), output: resp.text()?, output_position: None, exit_code: None };

        if let Some(pos) = resp.headers().get(HTTP_HEADER_KEY_OUTPUT_POS) {
            out.output_position = Some(parse_numeric_header(HTTP_HEADER_KEY_OUTPUT_POS, pos)?);
        }
        if let Some(code) = resp.headers().get(HTTP_HEADER_KEY_EXIT_CODE) {
            out.exit_code = Some(parse_numeric_header(HTTP_HEADER_KEY_EXIT_CODE, code)?);
        }

        Ok(out)
    }

    /// Check application health (returns `true` if healthy).
    pub async fn check_app_health(&self, name: &str) -> Result<bool> {
        let resp = self
            .send(Method::GET, &format!("/appmesh/apps/{}/health", encode_path_segment(name)), None, None, None, true)
            .await?;
        let text = resp.text()?;
        Ok(text.trim() == "0")
    }

    /// Add or update an application (type-safe), optionally subscribing to events atomically.
    ///
    /// When `subscribe_events` is `Some`, a subscription is created before the app starts,
    /// ensuring no events are missed. The returned `Application.subscription_id` will be set.
    /// Requires TCP or WebSocket transport.
    ///
    /// Events pushed before the response returns are buffered by the demuxer per
    /// subscription ID; use [`Self::register_app_with_callback`] to register an event
    /// callback and receive them.
    pub async fn register_app(&self, app: &Application, subscribe_events: Option<&[&str]>) -> Result<Application> {
        self.register_app_with_callback(app, subscribe_events, None).await
    }

    /// Add or update an application, subscribing to events atomically and wiring a
    /// local event callback (matching the Python SDK's `register_app(callback=...)`).
    ///
    /// The daemon creates the subscription before starting the app, so events (e.g.
    /// START on a fast app) can be pushed before the add-app response returns; the
    /// demuxer buffers them per subscription ID and this method registers `callback`
    /// for the returned `Application.subscription_id`, flushing the buffer so no
    /// events are lost. Requires TCP or WebSocket transport.
    pub async fn register_app_with_callback(
        &self,
        app: &Application,
        subscribe_events: Option<&[&str]>,
        callback: Option<EventCallback>,
    ) -> Result<Application> {
        let name = app.name.as_deref().ok_or_else(|| AppMeshError::ConfigurationError("App name required".into()))?;
        let body_bytes = serde_json::to_vec(app)?;
        if subscribe_events.is_some() {
            if self.req.supports_demuxer() {
                // START may arrive before the add-app response on a persistent
                // connection, so the demuxer must own the read side first. The
                // provider-managed bearer is pushed first so a WSS upgrade (when
                // not yet connected) authenticates with a fresh token.
                self.refresh_requester_token().await?;
                self.req.enable_demuxer().await?;
            } else {
                warn!("subscribe_events has no effect over HTTP; use the TCP or WSS client to receive events");
            }
        }
        let query = subscribe_events.map(|events| {
            let mut q = HashMap::new();
            q.insert("subscribe_events".to_string(), events.join(","));
            q
        });
        let resp = self
            .send(
                Method::PUT,
                &format!("/appmesh/apps/{}", encode_path_segment(name)),
                Some(&body_bytes),
                Some(hmap! {HTTP_HEADER_CONTENT_TYPE => "application/json"}),
                query,
                true,
            )
            .await?;
        let result: Application = resp.json()?;
        if let (Some(cb), Some(sub_id)) = (callback, result.subscription_id.clone()) {
            // Flush any events buffered for this subscription (they raced the response).
            if let Some(demuxer) = self.req.get_demuxer() {
                demuxer.register_event_callback(&sub_id, cb);
            }
        }
        Ok(result)
    }

    /// Add or update an application from raw JSON (advanced).
    pub async fn register_app_raw(&self, app: Value) -> Result<Application> {
        let name =
            app[JSON_KEY_APP_NAME].as_str().ok_or_else(|| AppMeshError::ConfigurationError("App name required".into()))?;
        let body_bytes = serde_json::to_vec(&app)?;
        let resp = self
            .send(
                Method::PUT,
                &format!("/appmesh/apps/{}", encode_path_segment(name)),
                Some(&body_bytes),
                Some(hmap! {HTTP_HEADER_CONTENT_TYPE => "application/json"}),
                None,
                true,
            )
            .await?;
        resp.json()
    }

    /// Subscribe to real-time events for a specific app (or all apps if name is "*" or empty).
    ///
    /// When a `callback` is provided the underlying transport's message demuxer is
    /// enabled (TCP/WSS only) and the callback is registered for the returned
    /// subscription ID.  Events will be dispatched asynchronously until
    /// [`Self::unsubscribe`] is called.
    ///
    /// Fails with [`AppMeshError::UnsupportedFeature`] on the HTTP transport: it has no
    /// demuxer, so a subscription ID would be returned without any event ever arriving.
    pub async fn subscribe(
        &self,
        app_name: &str,
        events: Option<&[&str]>,
        callback: Option<EventCallback>,
    ) -> Result<SubscriptionResult> {
        if !self.req.supports_demuxer() {
            return Err(AppMeshError::UnsupportedFeature {
                feature: "subscribe".to_string(),
                transport: "HTTP".to_string(),
            });
        }
        let path = if !app_name.is_empty() && app_name != "*" {
            format!("/appmesh/apps/{}/subscribe", encode_path_segment(app_name))
        } else {
            "/appmesh/apps/subscribe".to_string()
        };
        let query = events.map(|e| {
            let mut q = HashMap::new();
            q.insert("events".to_string(), e.join(","));
            q
        });
        // Enable the demuxer before the request even when no callback was supplied:
        // otherwise an event racing the response can be consumed by the direct reader.
        // A provider-managed bearer is pushed first so the WSS upgrade (when the
        // transport is not yet connected) authenticates with a fresh token.
        self.refresh_requester_token().await?;
        self.req.enable_demuxer().await?;

        let resp = self.send(Method::POST, &path, None, None, query, true).await?;
        let result: SubscriptionResult = resp.json()?;

        // Events carry the server subscription ID, so any that raced the response
        // are buffered per sub_id; registering here flushes them in order.
        if let Some(cb) = callback {
            if let Some(demuxer) = self.req.get_demuxer() {
                demuxer.register_event_callback(&result.subscription_id, cb);
            }
        }

        Ok(result)
    }

    /// Unsubscribe from events by subscription ID. Returns `false` when the daemon had
    /// already dropped it (its app was removed): unsubscribe is idempotent.
    ///
    /// Also unregisters the event callback from the demuxer (if active) — only
    /// after the server confirmed, so a failed DELETE keeps the callback able
    /// to receive events (Python SDK order).
    pub async fn unsubscribe(&self, subscription_id: &str) -> Result<bool> {
        let mut query = HashMap::new();
        query.insert("subscription_id".to_string(), subscription_id.to_string());
        let resp = self.send(Method::DELETE, "/appmesh/apps/subscribe", None, None, Some(query), false).await?;
        match resp.status() {
            StatusCode::OK => {
                if let Some(demuxer) = self.req.get_demuxer() {
                    demuxer.unregister_event_callback(subscription_id);
                }
                Ok(true)
            }
            StatusCode::NOT_FOUND => {
                if let Some(demuxer) = self.req.get_demuxer() {
                    demuxer.unregister_event_callback(subscription_id);
                }
                Ok(false)
            }
            status => Err(AppMeshError::RequestFailed { status, message: resp.text().unwrap_or_default() }),
        }
    }

    /// Deletes an application; returns `false` when it did not exist.
    pub async fn delete_app(&self, name: &str) -> Result<bool> {
        let resp = self
            .send(Method::DELETE, &format!("/appmesh/apps/{}", encode_path_segment(name)), None, None, None, false)
            .await?;
        match resp.status() {
            StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => {
                let text = resp.text()?;
                Err(crate::error::AppMeshError::RequestFailed { status, message: text })
            }
        }
    }

    /// Enables scheduling of an application.
    pub async fn enable_app(&self, name: &str) -> Result<()> {
        self.send(Method::POST, &format!("/appmesh/apps/{}/enable", encode_path_segment(name)), None, None, None, true)
            .await?;
        Ok(())
    }

    /// Disables scheduling of an application; current runs are stopped by the server.
    pub async fn disable_app(&self, name: &str) -> Result<()> {
        self.send(Method::POST, &format!("/appmesh/apps/{}/disable", encode_path_segment(name)), None, None, None, true)
            .await?;
        Ok(())
    }
}

// -- Run Application --------------------------------------------------------

impl AppMeshClient {
    /// Run an application synchronously and return `(exit_code, stdout)`.
    ///
    /// `exit_code` is populated from the `X-Exit-Code` header when present.
    ///
    /// Output longer than one page ([`SYNC_RUN_OUTPUT_PAGE_BYTES`]) is paged in from the
    /// run's output endpoint, so the result is complete.
    pub async fn run_app(&self, app: &Application, max_time: i32, lifecycle: i32) -> Result<(Option<i32>, String)> {
        self.run_app_with_max_output(app, max_time, lifecycle, None).await
    }

    /// Run an application synchronously with an optional ceiling on the returned output.
    ///
    /// `max_output_bytes` (`None`: unlimited): output past the ceiling (exactly at it is
    /// fine) returns [`AppMeshError::OutputLimitExceeded`] and the run instance is kept.
    /// The collected bytes are decoded once (UTF-8, lossy), so a character split across
    /// pages survives.
    pub async fn run_app_with_max_output(
        &self,
        app: &Application,
        max_time: i32,
        lifecycle: i32,
        max_output_bytes: Option<u64>,
    ) -> Result<(Option<i32>, String)> {
        // The blocking variant of the merged run route: `sync=1` makes the
        // daemon answer only once the process exited.
        let mut query = hmap! {
            HTTP_QUERY_KEY_SYNC => "1",
            HTTP_QUERY_KEY_TIMEOUT => max_time,
        };
        // A lifecycle value <= 0 means "none declared": the key stays out of the
        // request so the daemon's exit grace governs the run instance instead of
        // an armed removal hold (the daemon treats a present key as declared).
        if lifecycle > 0 {
            query.insert(HTTP_QUERY_KEY_LIFECYCLE.to_string(), lifecycle.to_string());
        }
        let body_bytes = serde_json::to_vec(app)?;

        let resp = self
            .send(
                Method::POST,
                "/appmesh/apps/run",
                Some(&body_bytes),
                Some(hmap! {HTTP_HEADER_CONTENT_TYPE => "application/json"}),
                Some(query),
                false,
            )
            .await?;

        if resp.status() != StatusCode::OK {
            return Err(AppMeshError::RequestFailed { status: resp.status(), message: resp.text().unwrap_or_default() });
        }

        let mut code = None;
        if let Some(h) = resp.headers().get(HTTP_HEADER_KEY_EXIT_CODE) {
            code = Some(parse_numeric_header(HTTP_HEADER_KEY_EXIT_CODE, h)?);
        }
        // A full first page keeps the run instance alive for the rest of the output;
        // untruncated runs carry none of these headers and were already removed.
        let truncated = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok());
        if let (Some(run_name), Some("1")) =
            (truncated(HTTP_HEADER_KEY_X_APP_NAME), truncated(HTTP_HEADER_KEY_OUTPUT_TRUNCATED))
        {
            let output = self.read_truncated_run_output(&resp, run_name, max_output_bytes).await?;
            return Ok((code, output));
        }
        if let Some(max) = max_output_bytes {
            if resp.bytes().len() as u64 > max {
                return Err(AppMeshError::OutputLimitExceeded {
                    max_output_bytes: max,
                    app_name: String::new(),
                    retention_seconds: 0,
                });
            }
        }
        Ok((code, resp.text()?))
    }

    /// Collects the output pages that follow a full sync-run reply page.
    ///
    /// Deletes the run instance once the output was read completely (best effort); it is
    /// kept when the ceiling is exceeded.
    async fn read_truncated_run_output(
        &self,
        first: &http::Response<Bytes>,
        run_name: &str,
        max_output_bytes: Option<u64>,
    ) -> Result<String> {
        let mut content = first.bytes().to_vec();
        let position = match first.headers().get(HTTP_HEADER_KEY_OUTPUT_POS) {
            Some(pos) => parse_numeric_header(HTTP_HEADER_KEY_OUTPUT_POS, pos)?,
            None => content.len() as i64,
        };
        let mut position = position;
        // Exactly at the ceiling is accepted; the check must precede the "complete" exit.
        fn check_ceiling(len: usize, max_output_bytes: Option<u64>, run_name: &str) -> Result<()> {
            match max_output_bytes {
                Some(max) if len as u64 > max => Err(AppMeshError::OutputLimitExceeded {
                    max_output_bytes: max,
                    app_name: run_name.to_string(),
                    retention_seconds: SYNC_RUN_TRUNCATED_RETENTION_SECONDS,
                }),
                _ => Ok(()),
            }
        }
        let mut complete = false;
        let result: Result<()> = async {
            check_ceiling(content.len(), max_output_bytes, run_name)?;
            loop {
                let query = hmap! {HTTP_QUERY_KEY_STDOUT_POSITION => position.to_string()};
                let resp = self
                    .send(
                        Method::GET,
                        &format!("/appmesh/apps/{}/output", encode_path_segment(run_name)),
                        None,
                        None,
                        Some(query),
                        false,
                    )
                    .await?;
                let status = resp.status();
                if status != StatusCode::OK {
                    return Err(AppMeshError::RequestFailed { status, message: resp.text()? });
                }
                let page = resp.bytes();
                content.extend_from_slice(page);
                // The cursor advances by raw bytes, not characters.
                position += page.len() as i64;
                check_ceiling(content.len(), max_output_bytes, run_name)?;
                if page.len() < SYNC_RUN_OUTPUT_PAGE_BYTES {
                    complete = true;
                    return Ok(());
                }
            }
        }
        .await;

        if complete {
            if let Err(e) = self.delete_app(run_name).await {
                debug!("Failed to remove sync run application '{}': {}", run_name, e);
            }
        }
        result?;
        Ok(String::from_utf8_lossy(&content).into_owned())
    }

    /// Convenience: run a shell command synchronously. No app name is sent, so
    /// the daemon assigns a unique temporary name per call.
    pub async fn run_sync(&self, command: &str, max_time: i32, lifecycle: i32) -> Result<(Option<i32>, String)> {
        self.run_sync_with_max_output(command, max_time, lifecycle, None).await
    }

    /// Convenience: run a shell command synchronously with an output ceiling; see
    /// [`Self::run_app_with_max_output`].
    pub async fn run_sync_with_max_output(
        &self,
        command: &str,
        max_time: i32,
        lifecycle: i32,
        max_output_bytes: Option<u64>,
    ) -> Result<(Option<i32>, String)> {
        let app = Application { command: Some(command.to_string()), shell: Some(true), ..Default::default() };
        self.run_app_with_max_output(&app, max_time, lifecycle, max_output_bytes).await
    }

    /// Run an application asynchronously and return an [`AppRun`] handle.
    ///
    /// The handle captures the current forwarding target so later polling can keep talking to the
    /// same cluster node.
    pub async fn run_app_nowait(self: &Arc<Self>, app: &Application, max_time: i32, lifecycle: i32) -> Result<AppRun> {
        let mut query = hmap! {
            HTTP_QUERY_KEY_TIMEOUT => max_time,
        };
        // Same declared-lifecycle rule as the sync run: <= 0 keeps the key out of
        // the request so the daemon's default exit grace governs the run instance.
        if lifecycle > 0 {
            query.insert(HTTP_QUERY_KEY_LIFECYCLE.to_string(), lifecycle.to_string());
        }
        let body_bytes = serde_json::to_vec(app)?;

        let resp = self
            .send(
                Method::POST,
                "/appmesh/apps/run",
                Some(&body_bytes),
                Some(hmap! {HTTP_HEADER_CONTENT_TYPE => "application/json"}),
                Some(query),
                true,
            )
            .await?;

        let json: Value = resp.json()?;
        Ok(AppRun {
            client: Arc::clone(self),
            app_name: json[JSON_KEY_APP_NAME]
                .as_str()
                .ok_or_else(|| AppMeshError::Other("Missing app name".into()))?
                .to_string(),
            proc_uid: json[JSON_KEY_PROCESS_UUID]
                .as_str()
                .ok_or_else(|| AppMeshError::Other("Missing process UUID".into()))?
                .to_string(),
            forward_to: self.req.get_forward_to(),
        })
    }

    /// Convenience: run a shell command asynchronously. No app name is sent, so
    /// the daemon assigns a unique temporary name per call; [`AppRun::app_name`]
    /// carries the server-assigned name.
    pub async fn run_async(self: &Arc<Self>, command: &str, max_time: i32, lifecycle: i32) -> Result<AppRun> {
        let app = Application { command: Some(command.to_string()), shell: Some(true), ..Default::default() };
        self.run_app_nowait(&app, max_time, lifecycle).await
    }

    /// Wait for an async run to complete, optionally invoking a callback with incremental stdout.
    /// Uses the subscribe-based wait on TCP/WSS; HTTP falls back to polling.
    ///
    /// While waiting, the client's forwarding target is temporarily set to the snapshot
    /// captured by [`AppMeshClient::run_app_nowait`] (and restored afterwards), so polling
    /// keeps talking to the cluster node that runs the process.
    ///
    /// Returns:
    /// - `Ok(Some(code))` — process exited (code may be negative for signal kills)
    /// - `Ok(None)` — caller-side timeout
    /// - `Err(AppMeshError::AppRemoved)` — app removed before EXIT was observed
    /// - `Err(AppMeshError::TransportDisconnected)` — TCP/WSS connection lost
    ///
    /// On success, this method makes a best-effort attempt to delete the temporary run app.
    pub async fn wait_for_run(&self, run: &AppRun, stdout_handler: OutputHandler, timeout: i32) -> Result<Option<i32>> {
        let original_forward_to = self.req.get_forward_to();
        self.req.set_forward_to(run.forward_to.clone());
        let result = self.wait_for_run_inner(run, stdout_handler, timeout).await;
        self.req.set_forward_to(original_forward_to);
        result
    }

    async fn wait_for_run_inner(&self, run: &AppRun, stdout_handler: OutputHandler, timeout: i32) -> Result<Option<i32>> {
        if self.req.supports_demuxer() {
            return crate::wait_subscribe::wait_for_run_subscribe(self, run, stdout_handler, timeout).await;
        }

        let mut last_output_position = 0i64;
        let wait_started_at = std::time::Instant::now();

        loop {
            let app_out =
                self.get_app_output(&run.app_name, last_output_position, 0, 10240, Some(&run.proc_uid), Some(1)).await?;

            // Advance only on an explicit position: a missing header means no new
            // output, and resetting the cursor would re-deliver from byte 0.
            if let Some(pos) = app_out.output_position {
                last_output_position = pos;
            }

            if !app_out.output.is_empty() {
                if let Some(ref handler) = stdout_handler {
                    handler(&app_out.output, last_output_position);
                }
            }

            // Real completion: clean up the temp run app.
            if app_out.exit_code.is_some() {
                let _ = self.delete_app(&run.app_name).await;
                return Ok(app_out.exit_code);
            }

            // Transport error or timeout: the app may still be running, so do not
            // delete it (matches the Go SDK, which removes the app only on a real exit).
            // A 404 is different: the daemon purges the run registration shortly
            // after exit, which must surface as AppRemoved, not a caller-side timeout.
            if app_out.status_code == StatusCode::NOT_FOUND.as_u16() {
                return Err(AppMeshError::AppRemoved);
            }
            if app_out.status_code != StatusCode::OK.as_u16()
                || (timeout > 0 && wait_started_at.elapsed().as_secs() >= timeout as u64)
            {
                return Ok(None);
            }

            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Run a task by sending JSON data to a running app and returning its response body.
    pub async fn run_task(&self, name: &str, payload: Value, timeout: i32) -> Result<String> {
        let timeout = if timeout <= 0 { 300 } else { timeout };
        let query = hmap! {HTTP_QUERY_KEY_TIMEOUT => timeout};
        let body_bytes = task_body_bytes(payload)?;

        let resp = self
            .send(
                Method::POST,
                &format!("/appmesh/apps/{}/task", encode_path_segment(name)),
                Some(&body_bytes),
                // openapi types the task body as application/octet-stream; the
                // payload is JSON bytes sent unlabeled, matching the other SDKs.
                None,
                Some(query),
                true,
            )
            .await?;
        resp.text()
    }

    /// Cancel a running task.
    pub async fn cancel_task(&self, name: &str) -> Result<bool> {
        let resp = self
            .send(Method::DELETE, &format!("/appmesh/apps/{}/task", encode_path_segment(name)), None, None, None, false)
            .await?;
        match resp.status() {
            StatusCode::OK => Ok(true),
            StatusCode::ALREADY_REPORTED | StatusCode::NOT_FOUND => Ok(false),
            status => Err(AppMeshError::RequestFailed { status, message: resp.text().unwrap_or_default() }),
        }
    }

    /// Query map of the output stream route (Python `follow_output`).
    pub(crate) fn output_stream_query(
        stdout_position: i64,
        process_uuid: &str,
        follow: bool,
        timeout: i32,
    ) -> HashMap<String, String> {
        let mut query = hmap! {
            HTTP_QUERY_KEY_STDOUT_POSITION => stdout_position,
            HTTP_QUERY_KEY_FOLLOW => if follow { "true" } else { "false" },
            HTTP_QUERY_KEY_TIMEOUT => timeout,
        };
        if !process_uuid.is_empty() {
            query.insert(HTTP_QUERY_KEY_PROCESS_UUID.into(), process_uuid.to_string());
        }
        query
    }

    /// Query map of the streaming task route.
    pub(crate) fn task_stream_query(timeout: i32) -> HashMap<String, String> {
        hmap! {HTTP_QUERY_KEY_TIMEOUT => timeout}
    }

    /// Stream an application's stdout incrementally over server-sent events
    /// (`GET /appmesh/apps/{name}/output/stream`; docs/source/Streaming.md).
    ///
    /// Replays from `stdout_position`, then (with `follow`) yields new output
    /// until process exit, app removal, or `timeout`; the server reconciles the
    /// replay/live boundary, so no position bookkeeping is needed.
    ///
    /// Each [`SseStream::next`] returns one stdout chunk; after `None` the
    /// terminal marker is in [`SseStream::end`] (`exit_code`/`position` set on
    /// a natural exit). An `error`/`timeout` end fails with
    /// [`AppMeshError::RequestFailed`]/[`AppMeshError::ConnectionError`].
    pub async fn follow_output(
        &self,
        app_name: &str,
        stdout_position: i64,
        process_uuid: &str,
        follow: bool,
        timeout: i32,
    ) -> Result<SseStream> {
        let path = format!("/appmesh/apps/{}/output/stream", encode_path_segment(app_name));
        let query = Self::output_stream_query(stdout_position, process_uuid, follow, timeout);
        self.prepare_bearer().await?;
        let headers = self.with_namespace_header(&path, None);
        // SSE cannot ride a framed (TCP/WSS) transport; those clients use their REST side channel.
        let Some(resp) = self.req.send_streaming(Method::GET, &path, None, headers, Some(query), false).await? else {
            return Err(AppMeshError::UnsupportedFeature {
                feature: "follow_output".into(),
                transport: "framed (use the TCP/WSS client side channel)".into(),
            });
        };
        Ok(SseStream::new(SseKind::Output, check_sse_response(resp).await?))
    }

    /// Streaming task RPC (`POST /appmesh/apps/{name}/task/stream`): the
    /// counterpart of [`Self::run_task`] for continuous-output services (LLM
    /// agents) whose worker pushes partials with `AppMeshWorker::send_task_partial`.
    ///
    /// Each [`SseStream::next`] returns one partial; the final payload (the
    /// string `run_task` returns) is in [`StreamEnd::result`] on reason "final".
    pub async fn run_task_stream(&self, app_name: &str, payload: Value, timeout: i32) -> Result<SseStream> {
        let timeout = if timeout <= 0 { 300 } else { timeout };
        let path = format!("/appmesh/apps/{}/task/stream", encode_path_segment(app_name));
        let query = Self::task_stream_query(timeout);
        let body = task_body_bytes(payload)?;
        self.prepare_bearer().await?;
        let headers = self.with_namespace_header(&path, None);
        let Some(resp) = self
            .req
            .send_streaming(Method::POST, &path, Some(reqwest::Body::from(body)), headers, Some(query), false)
            .await?
        else {
            return Err(AppMeshError::UnsupportedFeature {
                feature: "run_task_stream".into(),
                transport: "framed (use the TCP/WSS client side channel)".into(),
            });
        };
        Ok(SseStream::new(SseKind::Task, check_sse_response(resp).await?))
    }

    /// Inject bytes into the stdin of a running application
    /// (`POST /appmesh/apps/{name}/input`).
    ///
    /// Requires `stdin: "pipe"` (the daemon holds the write end open), pairing
    /// writes with output read via [`Self::follow_output`]. `close` sends EOF
    /// after this write; a full pipe answers 412 — retry with the remainder.
    ///
    /// Returns the number of bytes written.
    pub async fn send_input(&self, app_name: &str, data: &[u8], close: bool, process_uuid: &str) -> Result<i64> {
        let mut headers = hmap! {HTTP_HEADER_CONTENT_TYPE => "application/octet-stream"};
        if close {
            headers.insert(HTTP_HEADER_KEY_X_INPUT_CLOSE.to_string(), "true".to_string());
        }
        let mut query = hmap!();
        if !process_uuid.is_empty() {
            query.insert(HTTP_QUERY_KEY_PROCESS_UUID.into(), process_uuid.to_string());
        }
        let resp = self
            .send(
                Method::POST,
                &format!("/appmesh/apps/{}/input", encode_path_segment(app_name)),
                Some(data),
                Some(headers),
                Some(query),
                true,
            )
            .await?;
        let json: Value = resp.json()?;
        Ok(json.get("bytes_written").and_then(Value::as_i64).unwrap_or(0))
    }

    /// Run a one-shot application remotely and stream its stdout incrementally
    /// (`run_app_nowait` + `follow_output` + `delete_app`) for continuous-output
    /// processes that `run_app` cannot show until completion.
    ///
    /// Each [`RunStream::next`] yields one stdout chunk; the temporary app is
    /// always deleted when the stream terminates or the handle is dropped.
    pub async fn run_app_stream(self: &Arc<Self>, app: &Application, max_time: i32, lifecycle: i32) -> Result<RunStream> {
        let run = self.run_app_nowait(app, max_time, lifecycle).await?;
        let stream = self.follow_output(&run.app_name, 0, &run.proc_uid, true, max_time.max(lifecycle)).await?;
        Ok(RunStream::new(stream, Arc::clone(self), run.app_name))
    }
}

// -- Streaming (SSE) ---------------------------------------------------------

/// Task payload bytes: a bare string is the payload itself — the daemon
/// delivers the body as-is (Python/JS SDKs send strings raw); any other JSON
/// value is sent as JSON.
pub(crate) fn task_body_bytes(data: Value) -> Result<Vec<u8>> {
    match data {
        Value::String(text) => Ok(text.into_bytes()),
        other => serde_json::to_vec(&other).map_err(AppMeshError::from),
    }
}

/// Terminal marker of a server-sent-events stream (the `end` frame; the value
/// a Python generator returns as `StreamEnd`). See docs/source/Streaming.md.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamEnd {
    /// exit | removed | timeout | eof | final | disconnected | error | closed (peer cut the stream).
    pub reason: String,
    /// Output streams: process exit code when the reason is "exit".
    pub exit_code: Option<i32>,
    /// Output streams: final stdout byte cursor.
    pub position: Option<i64>,
    /// Task streams: HTTP status carried by an "error" end frame (wire field `status`).
    pub http_status: Option<u16>,
    /// Error message of an "error" end frame.
    pub message: Option<String>,
    /// Task streams: final result payload (the string `run_task` would return).
    pub result: Option<String>,
}

impl StreamEnd {
    /// Build the marker from an `end` frame payload (Python `end_from_payload`).
    fn from_payload(payload: &Value, result: Option<String>) -> Self {
        Self {
            reason: payload.get("reason").and_then(Value::as_str).unwrap_or("closed").to_string(),
            exit_code: payload.get("exit_code").and_then(Value::as_i64).map(|v| v as i32),
            position: payload.get("position").and_then(Value::as_i64),
            http_status: payload.get("status").and_then(Value::as_u64).map(|v| v as u16),
            message: payload.get("message").and_then(Value::as_str).map(String::from),
            result,
        }
    }

    /// Turn an error/timeout terminal reason into the matching error
    /// (Python `raise_on_error_end`); the natural ends pass.
    fn check(&self) -> Result<()> {
        match self.reason.as_str() {
            "error" => {
                let status =
                    self.http_status.and_then(|s| StatusCode::from_u16(s).ok()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                Err(AppMeshError::RequestFailed {
                    status,
                    message: self.message.clone().unwrap_or_else(|| "stream failed with an error".into()),
                })
            }
            "timeout" => {
                Err(AppMeshError::ConnectionError(self.message.clone().unwrap_or_else(|| "stream timed out".into())))
            }
            "exit" | "removed" | "eof" | "final" | "disconnected" | "closed" => Ok(()),
            reason => Err(AppMeshError::Other(format!("stream ended with unknown reason: {}", reason))),
        }
    }
}

/// Which SSE route a stream reads.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SseKind {
    /// `GET .../output/stream`: `stdout` chunks; `end` carries exit_code/position.
    Output,
    /// `POST .../task/stream`: `partial` chunks; `final` + `end` carry the result.
    Task,
}

/// Incremental `text/event-stream` frame parser: a blank line dispatches a
/// frame, `event:`/`data:` lines set its fields, `:` lines are heartbeats
/// (Python `iter_sse_events`).
struct SseParser {
    event: String,
    data: Vec<u8>,
    has_data: bool,
}

impl SseParser {
    fn new() -> Self {
        Self { event: "message".to_string(), data: Vec::new(), has_data: false }
    }

    /// Feed one line (newline stripped); returns the frame once a blank line closes it.
    fn feed_line(&mut self, line: &str) -> Result<Option<(String, Value)>> {
        if line.is_empty() {
            let event = std::mem::replace(&mut self.event, "message".to_string());
            let data = std::mem::take(&mut self.data);
            let has_data = std::mem::replace(&mut self.has_data, false);
            if event == "message" && !has_data {
                return Ok(None);
            }
            let payload = if data.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(&data)
                    .map_err(|e| AppMeshError::SerializationError(format!("malformed SSE frame ({}): {}", event, e)))?
            };
            return Ok(Some((event, payload)));
        }
        if line.starts_with(':') {
            return Ok(None); // heartbeat comment (": ping")
        }
        if let Some(value) = line.strip_prefix("event:") {
            self.event = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("data:") {
            if self.has_data {
                self.data.push(b'\n'); // multi-line data joins with a newline
            }
            self.data.extend_from_slice(value.trim_start().as_bytes());
            self.has_data = true;
        }
        Ok(None)
    }
}

/// Pop one newline-terminated line from `pending` (the CR of a CR-LF pair
/// stripped); `None` when no complete line is buffered.
fn pop_line(pending: &mut Vec<u8>) -> Option<String> {
    let nl = pending.iter().position(|&b| b == b'\n')?;
    let mut line: Vec<u8> = pending.drain(..=nl).collect();
    line.pop(); // '\n'
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Some(String::from_utf8_lossy(&line).into_owned())
}

/// Incremental reader over a `text/event-stream` response opened by
/// [`AppMeshClient::follow_output`] or [`AppMeshClient::run_task_stream`].
pub struct SseStream {
    resp: reqwest::Response,
    parser: SseParser,
    pending: Vec<u8>,
    kind: SseKind,
    /// Task streams: the `final` payload, attached to the terminal marker.
    result: Option<String>,
    terminal: Option<StreamEnd>,
}

impl SseStream {
    pub(crate) fn new(kind: SseKind, resp: reqwest::Response) -> Self {
        Self { resp, parser: SseParser::new(), pending: Vec::new(), kind, result: None, terminal: None }
    }

    /// Yield the next incremental chunk; `None` once the terminal `end` frame
    /// arrived (then [`Self::end`] is `Some`). An `error`/`timeout` end fails
    /// with [`AppMeshError::RequestFailed`]/[`AppMeshError::ConnectionError`].
    pub async fn next(&mut self) -> Result<Option<String>> {
        if self.terminal.is_some() {
            return Ok(None);
        }
        loop {
            // Dispatch every complete line already buffered before reading more.
            while let Some(line) = pop_line(&mut self.pending) {
                if let Some((event, payload)) = self.parser.feed_line(&line)? {
                    if let Some(chunk) = self.dispatch(&event, payload)? {
                        return Ok(Some(chunk));
                    }
                    // The terminal end frame closes the stream; trailing lines are ignored.
                    if self.terminal.is_some() {
                        return Ok(None);
                    }
                }
            }
            match self.resp.chunk().await? {
                Some(chunk) => self.pending.extend_from_slice(&chunk),
                None => {
                    // Peer closed without a terminal end frame (Python "closed").
                    self.terminal = Some(StreamEnd { reason: "closed".into(), ..Default::default() });
                    return Ok(None);
                }
            }
        }
    }

    /// Map one dispatched frame to a chunk or the terminal marker.
    fn dispatch(&mut self, event: &str, payload: Value) -> Result<Option<String>> {
        let field = |payload: &Value, key: &str| payload.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        match self.kind {
            SseKind::Output => match event {
                "stdout" => Ok(Some(field(&payload, "output"))),
                "end" => self.finish(StreamEnd::from_payload(&payload, None)),
                _ => Ok(None),
            },
            SseKind::Task => match event {
                "partial" => Ok(Some(field(&payload, "data"))),
                "final" => {
                    self.result = payload.get("result").and_then(Value::as_str).map(String::from);
                    Ok(None)
                }
                "end" => {
                    let result = self.result.take();
                    self.finish(StreamEnd::from_payload(&payload, result))
                }
                _ => Ok(None),
            },
        }
    }

    /// Record the terminal marker and map its reason to the stream result.
    fn finish(&mut self, end: StreamEnd) -> Result<Option<String>> {
        self.terminal = Some(end.clone());
        end.check().map(|_| None)
    }

    /// The terminal marker, present once `next()` returned `None` or failed.
    pub fn end(&self) -> Option<&StreamEnd> {
        self.terminal.as_ref()
    }

    /// Consuming form of [`Self::end`].
    pub fn into_end(self) -> Option<StreamEnd> {
        self.terminal
    }
}

/// Output stream of a one-shot remote run ([`AppMeshClient::run_app_stream`]); the
/// temporary app is deleted when the stream terminates or the handle drops.
pub struct RunStream {
    stream: SseStream,
    client: Arc<AppMeshClient>,
    app_name: String,
    deleted: bool,
}

impl RunStream {
    pub(crate) fn new(stream: SseStream, client: Arc<AppMeshClient>, app_name: String) -> Self {
        Self { stream, client, app_name, deleted: false }
    }

    /// Next stdout chunk; `None` once the run finished (see [`Self::end`]).
    pub async fn next(&mut self) -> Result<Option<String>> {
        let item = self.stream.next().await;
        // The run ends on the terminal frame or a stream error alike: the
        // temporary app must not outlive the stream (Python deletes in `finally`).
        if item.is_err() || matches!(item, Ok(None)) {
            self.cleanup().await;
        }
        item
    }

    /// The terminal marker once the stream finished (see [`SseStream::end`]).
    pub fn end(&self) -> Option<&StreamEnd> {
        self.stream.end()
    }

    /// Best-effort delete of the temporary run application.
    async fn cleanup(&mut self) {
        if !self.deleted {
            self.deleted = true;
            let _ = self.client.delete_app(&self.app_name).await;
        }
    }
}

impl Drop for RunStream {
    fn drop(&mut self) {
        // A caller dropping mid-stream still leaves no orphan app behind;
        // without a runtime the delete is lost (the daemon reaps it by lifecycle).
        if !self.deleted {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let client = Arc::clone(&self.client);
                let app_name = std::mem::take(&mut self.app_name);
                handle.spawn(async move {
                    let _ = client.delete_app(&app_name).await;
                });
            } else {
                warn!("RunStream dropped outside a runtime; temporary app '{}' left for lifecycle cleanup", self.app_name);
            }
        }
    }
}

/// Fail a non-success stream response with the daemon's own message.
async fn check_sse_response(resp: reqwest::Response) -> Result<reqwest::Response> {
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(AppMeshError::RequestFailed { status, message: text });
    }
    Ok(resp)
}

/// Build the REST side channel (client + base URL) shared by the TCP and WSS
/// transports: same host as the framed transport, daemon REST port (default
/// 6063), no total request timeout (a follow runs until its end event), plus the
/// agent REST listener base a forwarded stream dials (see [`open_sse_side_channel`]).
pub(crate) fn build_sse_side_channel(
    host: &str,
    rest_port: Option<u16>,
    agent_port: Option<u16>,
    verify: &crate::tls_config::SslVerify,
    ssl_client_cert: Option<(String, String)>,
    plain: bool,
) -> Result<(ReqwestClient, String, String)> {
    let scheme = if plain { "http" } else { "https" };
    let base_url = format!("{}://{}:{}", scheme, host, rest_port.unwrap_or(DEFAULT_REST_PORT));
    let agent_base_url = format!("{}://{}:{}", scheme, host, agent_port.unwrap_or(DEFAULT_AGENT_PORT));
    let client_cert = ssl_client_cert.map(|(cert, key)| crate::tls_config::ClientCert::Pair(cert, key));
    let builder = if plain {
        ReqwestClient::builder()
    } else {
        crate::tls_config::configure_reqwest_tls(ReqwestClient::builder(), verify, client_cert.as_ref())
            .map_err(AppMeshError::ConfigurationError)?
    };
    // No total timeout (the server ends the stream itself and pings every 15s);
    // a 60s read timeout still detects a dead peer between pings.
    let client = builder
        .read_timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| AppMeshError::ConnectionError(format!("Failed to build REST side-channel client: {}", e)))?;
    Ok((client, base_url, agent_base_url))
}

/// Pick the listener a stream dials: a local one the engine REST listener
/// (`rest_base_url`), a forwarded one the agent REST listener
/// (`agent_base_url`), which relays `X-Target-Host` on stream routes.
///
/// # Errors
/// [`AppMeshError::UnsupportedFeature`] when a target is set but no agent listener
/// is known: the stream must fail rather than silently run on the local node.
pub(crate) fn sse_base_url<'a>(
    feature: &str,
    forward_to: Option<&str>,
    rest_base_url: &'a str,
    agent_base_url: Option<&'a str>,
) -> Result<&'a str> {
    match forward_to.filter(|target| !target.is_empty()) {
        None => Ok(rest_base_url),
        Some(target) => agent_base_url.ok_or_else(|| AppMeshError::UnsupportedFeature {
            feature: format!("{} through node forwarding (X-Target-Host: {})", feature, target),
            transport: "a client without an agent REST listener address (default port 6060)".into(),
        }),
    }
}

/// Open a `text/event-stream` request over a direct HTTPS connection: the
/// framed transports cannot carry a chunked stream, so TCP/WSS clients
/// redirect here (same side-channel shape as their file transfers;
/// Python `_sse_request`). Stream endpoints sign the empty-string body hash.
///
/// With `forward_to` set the request goes to `agent_base_url` with `X-Target-Host`;
/// without it the engine listener (`base_url`) serves the stream locally. The same
/// signed headers are valid on either listener: the signature omits the target host.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_sse_side_channel(
    http: &ReqwestClient,
    base_url: &str,
    agent_base_url: Option<&str>,
    forward_to: Option<&str>,
    token: &str,
    signer: Option<&RequestSigner>,
    user_agent: &str,
    namespace: Option<&str>,
    method: Method,
    path: &str,
    query: Option<&HashMap<String, String>>,
    body: Option<&[u8]>,
) -> Result<reqwest::Response> {
    let base_url = sse_base_url("streaming", forward_to, base_url, agent_base_url)?;
    let mut url = format!("{}{}", base_url, path);
    // Percent-only wire encoding (space → %20): the daemon keeps a literal '+',
    // so the daemon-visible decoded values match the signed ones.
    if let Some(encoded) = query.and_then(crate::request_signature::encode_query) {
        url.push('?');
        url.push_str(&encoded);
    }
    let mut req = http
        .request(method.clone(), &url)
        .header(HTTP_HEADER_KEY_USER_AGENT, user_agent)
        .header(HTTP_HEADER_JWT_AUTHORIZATION, format!("{}{}", HTTP_HEADER_AUTH_BEARER, token));
    if let Some(target) = forward_to.filter(|target| !target.is_empty()) {
        req = req.header(HTTP_HEADER_KEY_FORWARDING_HOST, target);
    }
    if let Some(namespace) = namespace.filter(|namespace| !namespace.is_empty()) {
        req = req.header(HTTP_HEADER_KEY_X_APPMESH_NAMESPACE, namespace);
    }
    if let Some(signer) = signer {
        for (key, value) in signer.sign_request(method.as_str(), path, query, None) {
            req = req.header(key, value);
        }
    } else {
        req = req.header(HTTP_HEADER_KEY_X_NONCE, new_nonce());
    }
    if let Some(body) = body {
        req = req.body(body.to_vec());
    }
    check_sse_response(req.send().await?).await
}

// -- System Management ------------------------------------------------------

impl AppMeshClient {
    /// Return the public OAuth/OIDC configuration advertised by the Engine.
    /// Login, refresh, and revocation still go directly to the authentication service.
    pub async fn get_auth_config(&self) -> Result<Value> {
        let resp = self.send(Method::GET, "/appmesh/auth/config", None, None, None, true).await?;
        resp.json()
    }

    /// Atomically enroll the current verified packaged administrator as the
    /// first App Mesh administrator. The Engine accepts this only from loopback
    /// on a built-in auth owner while the one-time enrollment window is open.
    pub async fn enroll_first_admin(&self) -> Result<Value> {
        let resp = self.send(Method::POST, "/appmesh/auth/enroll-first-admin", None, None, None, true).await?;
        resp.json()
    }

    /// Returns live host resource usage (CPU, memory, network).
    pub async fn get_host_resources(&self) -> Result<Value> {
        let resp = self.send(Method::GET, "/appmesh/resources", None, None, None, true).await?;
        resp.json()
    }

    /// Returns the daemon configuration document.
    pub async fn get_config(&self) -> Result<Value> {
        let resp = self.send(Method::GET, "/appmesh/config", None, None, None, true).await?;
        resp.json()
    }

    /// Replaces the daemon configuration document.
    pub async fn set_config(&self, config: Value) -> Result<Value> {
        let body_bytes = serde_json::to_vec(&config)?;
        let resp = self
            .send(
                Method::PUT,
                "/appmesh/config",
                Some(&body_bytes),
                Some(hmap! {HTTP_HEADER_CONTENT_TYPE => "application/json"}),
                None,
                true,
            )
            .await?;
        resp.json()
    }

    /// Sets the daemon log level (e.g. `DEBUG`, `INFO`).
    pub async fn set_log_level(&self, level: &str) -> Result<String> {
        let cfg = json!({JSON_KEY_BASE_CONFIG : {JSON_KEY_LOG_LEVEL : level}});
        let resp = self.set_config(cfg).await?;
        Ok(resp[JSON_KEY_BASE_CONFIG][JSON_KEY_LOG_LEVEL].as_str().unwrap_or(level).to_string())
    }

    /// Returns Prometheus metrics in text exposition format.
    pub async fn get_metrics(&self) -> Result<String> {
        let resp = self.send(Method::GET, "/appmesh/metrics", None, None, None, true).await?;
        resp.text()
    }
}

// -- Label Management -------------------------------------------------------

impl AppMeshClient {
    /// Lists the host labels used for placement constraints.
    pub async fn list_labels(&self) -> Result<Value> {
        let resp = self.send(Method::GET, "/appmesh/labels", None, None, None, true).await?;
        resp.json()
    }

    /// Creates or updates a host label.
    pub async fn update_label(&self, label: &str, value: &str) -> Result<()> {
        let query = hmap! {HTTP_QUERY_KEY_VALUE => value};
        self.send(Method::PUT, &format!("/appmesh/labels/{}", encode_path_segment(label)), None, None, Some(query), true)
            .await?;
        Ok(())
    }

    /// Deletes a host label.
    pub async fn delete_label(&self, label: &str) -> Result<()> {
        self.send(Method::DELETE, &format!("/appmesh/labels/{}", encode_path_segment(label)), None, None, None, true)
            .await?;
        Ok(())
    }
}

// -- File Management --------------------------------------------------------

fn is_json_reply(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("json"))
        .unwrap_or(false)
}

/// A JSON reply without Content-Disposition is a legacy placeholder, not content.
fn check_download_reply(headers: &reqwest::header::HeaderMap) -> Result<()> {
    if headers.get("content-disposition").is_none() && is_json_reply(headers) {
        return Err(AppMeshError::RequestFailed {
            status: StatusCode::NOT_FOUND,
            message: "File download is not supported by this server surface (legacy reply without content)".to_string(),
        });
    }
    Ok(())
}

/// A 200 JSON `{"message":...}` body is a legacy daemon's status reply: nothing was stored.
fn check_upload_reply(status: StatusCode, headers: &reqwest::header::HeaderMap, body: &str) -> Result<()> {
    if status == StatusCode::OK && is_json_reply(headers) && body.starts_with("{\"message\"") {
        return Err(AppMeshError::RequestFailed {
            status: StatusCode::NOT_FOUND,
            message: "File upload is not supported by this server surface (legacy reply without storage)".to_string(),
        });
    }
    Ok(())
}

impl AppMeshClient {
    /// Download a remote file (`preserve_permissions` applies returned POSIX
    /// metadata best-effort; empty `local_file` defaults to the remote basename).
    pub async fn download_file(&self, remote_file: &str, local_file: &str, preserve_permissions: bool) -> Result<()> {
        // Empty local_file: derive the local path from the remote file's basename.
        let local_file = if local_file.is_empty() {
            Path::new(remote_file).file_name().and_then(|n| n.to_str()).unwrap_or(remote_file)
        } else {
            local_file
        };
        let remote_path = encode_file_path(remote_file);
        let headers = hmap! {HTTP_HEADER_KEY_X_FILE_PATH => remote_path.as_str()};
        let fallback_headers = headers.clone();
        let local_path = Path::new(local_file);

        // Plain-HTTP transport: GET answers the file bytes.
        self.prepare_bearer().await?;
        if let Some(resp) = self.req.send_streaming(Method::GET, "/appmesh/files", None, Some(headers), None, false).await? {
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(AppMeshError::RequestFailed { status, message: text });
            }
            check_download_reply(resp.headers())?;
            let mut file = fs::File::create(local_path)?;
            let mut resp = resp;
            while let Some(chunk) = resp.chunk().await? {
                file.write_all(&chunk)?;
            }
            file.flush()?;

            if preserve_permissions {
                let _ = Self::apply_file_attributes(local_path, resp.headers());
            }
            return Ok(());
        }

        // Buffered fallback for transports without HTTP streaming.
        let resp = self.send(Method::GET, "/appmesh/files", None, Some(fallback_headers), None, true).await?;
        check_download_reply(resp.headers())?;
        fs::write(local_path, resp.bytes())?;
        if preserve_permissions {
            let _ = Self::apply_file_attributes(local_path, resp.headers());
        }
        Ok(())
    }

    /// Delete a remote file. The same path validation as upload/download
    /// applies on the daemon; a missing file fails with 404.
    pub async fn delete_file(&self, remote_file: &str) -> Result<()> {
        let remote_path = encode_file_path(remote_file);
        let headers = hmap! {HTTP_HEADER_KEY_X_FILE_PATH => remote_path.as_str()};
        self.prepare_bearer().await?;
        self.send(Method::DELETE, "/appmesh/files", None, Some(headers), None, true).await?;
        Ok(())
    }

    /// Upload a local file (`preserve_permissions` sends local POSIX metadata;
    /// empty `remote_file` defaults to the local basename). Plain-HTTP transport:
    /// POST streams the raw file bytes as the body.
    pub async fn upload_file(&self, local_file: &str, remote_file: &str, preserve_permissions: bool) -> Result<()> {
        self.upload_file_with(local_file, remote_file, preserve_permissions, false).await
    }

    /// [`Self::upload_file`] with `overwrite`: the daemon refuses an existing
    /// remote file with 409 unless the caller opts into replacing it.
    pub async fn upload_file_with(
        &self,
        local_file: &str,
        remote_file: &str,
        preserve_permissions: bool,
        overwrite: bool,
    ) -> Result<()> {
        let remote_file = if remote_file.is_empty() {
            Path::new(local_file).file_name().and_then(|n| n.to_str()).unwrap_or(local_file)
        } else {
            remote_file
        };
        let local_path = Path::new(local_file);
        if !local_path.exists() {
            return Err(AppMeshError::NotFound(format!("Local file not found: {}", local_file)));
        }

        let remote_path = encode_file_path(remote_file);
        let mut headers = hmap! {
            HTTP_HEADER_KEY_X_FILE_PATH => remote_path.as_str(),
        };
        if preserve_permissions {
            Self::get_file_attributes(local_path, &mut headers);
        }
        if overwrite {
            headers.insert(HTTP_HEADER_KEY_X_FILE_OVERWRITE.to_string(), "true".to_string());
        }
        let fallback_headers = headers.clone();

        self.prepare_bearer().await?;
        let file = tokio::fs::File::open(local_path).await?;
        if let Some(resp) = self
            .req
            .send_streaming(Method::POST, "/appmesh/files", Some(reqwest::Body::from(file)), Some(headers), None, false)
            .await?
        {
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(AppMeshError::RequestFailed { status, message: text });
            }
            let headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();
            check_upload_reply(status, &headers, &body)?;
            return Ok(());
        }

        // Buffered fallback for transports without HTTP streaming.
        let body_bytes = fs::read(local_file)?;
        let resp = self.send(Method::POST, "/appmesh/files", Some(&body_bytes), Some(fallback_headers), None, true).await?;
        check_upload_reply(resp.status(), resp.headers(), std::str::from_utf8(resp.body()).unwrap_or(""))?;
        Ok(())
    }

    /// Apply file attributes (mode, owner, group) from HTTP headers — Unix only.
    pub(crate) fn apply_file_attributes(
        #[cfg_attr(not(unix), allow(unused))] local_file: &Path,
        #[cfg_attr(not(unix), allow(unused))] headers: &http::HeaderMap,
    ) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if let (Some(u), Some(g)) = (
                headers.get(HTTP_HEADER_KEY_X_FILE_USER).and_then(|v| v.to_str().ok()),
                headers.get(HTTP_HEADER_KEY_X_FILE_GROUP).and_then(|v| v.to_str().ok()),
            ) {
                let uid = UnixUser::from_name(u).ok().flatten().map(|x| x.uid).or_else(|| u.parse().ok().map(Uid::from_raw));

                let gid = Group::from_name(g).ok().flatten().map(|x| x.gid).or_else(|| g.parse().ok().map(Gid::from_raw));

                if let (Some(uid), Some(gid)) = (uid, gid) {
                    chown(local_file, Some(uid), Some(gid))
                        .map_err(|e| AppMeshError::Other(format!("Failed to chown '{}': {}", local_file.display(), e)))?;
                }
            }

            if let Some(mode) = headers
                .get(HTTP_HEADER_KEY_X_FILE_MODE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|m| *m <= 0o777)
            {
                fs::set_permissions(local_file, fs::Permissions::from_mode(mode))?;
            }
        }

        Ok(())
    }

    /// Extract file attributes and populate headers — Unix only.
    pub(crate) fn get_file_attributes(
        #[cfg_attr(not(unix), allow(unused))] local_file: &Path,
        #[cfg_attr(not(unix), allow(unused))] headers: &mut HashMap<String, String>,
    ) {
        #[cfg(unix)]
        {
            let m = match fs::metadata(local_file) {
                Ok(m) => m,
                Err(_) => return,
            };

            headers.insert(HTTP_HEADER_KEY_X_FILE_MODE.into(), (m.permissions().mode() & 0o777).to_string());

            let uid = m.uid();
            let gid = m.gid();

            headers.insert(
                HTTP_HEADER_KEY_X_FILE_USER.into(),
                UnixUser::from_uid(Uid::from_raw(uid)).ok().flatten().map(|u| u.name).unwrap_or_else(|| uid.to_string()),
            );

            headers.insert(
                HTTP_HEADER_KEY_X_FILE_GROUP.into(),
                Group::from_gid(Gid::from_raw(gid)).ok().flatten().map(|g| g.name).unwrap_or_else(|| gid.to_string()),
            );
        }
    }
}

// -- ISO 8601 Duration Parsing ----------------------------------------------

impl AppMeshClient {
    /// Parse a timeout value that can be either integer seconds or an ISO 8601
    /// duration string (e.g., `"P1W"`, `"P2DT12H"`).
    pub fn parse_duration(timeout: &str) -> Result<i32> {
        // Try integer first
        if let Ok(secs) = timeout.parse::<i32>() {
            return Ok(secs);
        }
        // Try ISO 8601
        let dur = iso8601_duration::Duration::parse(timeout)
            .map_err(|e| AppMeshError::ConfigurationError(format!("Invalid duration '{}': {:?}", timeout, e)))?;
        // Approximate conversion (months ≈ 30 days, years ≈ 365 days)
        let secs = dur.year * 365.0 * 86400.0
            + dur.month * 30.0 * 86400.0
            + dur.day * 86400.0
            + dur.hour * 3600.0
            + dur.minute * 60.0
            + dur.second;
        Ok(secs as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_path_segment_percent_encodes() {
        // A `+` must reach the daemon as `%2B` and a space as `%20`: form
        // encoding would turn the space into a `+`, which the daemon reads
        // back as a literal plus.
        assert_eq!(encode_path_segment("a b"), "a%20b");
        assert_eq!(encode_path_segment("a+b"), "a%2Bb");
        // Unreserved characters stay literal.
        assert_eq!(encode_path_segment("App_1-2.~"), "App_1-2.~");
        // Principal IDs keep their separators encoded, never mangled.
        assert_eq!(encode_path_segment("system:appmesh"), "system%3Aappmesh");
        assert_eq!(encode_path_segment("oidc:ab@cd"), "oidc%3Aab%40cd");
    }

    // -- SSE stream framing ---------------------------------------------------

    #[test]
    fn test_sse_parser_frames_events_and_skips_heartbeats() {
        let mut parser = SseParser::new();
        // The 15s keep-alive comment never dispatches a frame.
        assert!(parser.feed_line(": ping").unwrap().is_none());
        assert!(parser.feed_line("event: stdout").unwrap().is_none());
        assert!(parser.feed_line("data: {\"position\":0,\"output\":\"token1 \"}").unwrap().is_none());
        let (event, payload) = parser.feed_line("").unwrap().unwrap();
        assert_eq!(event, "stdout");
        assert_eq!(payload["position"], 0);
        assert_eq!(payload["output"], "token1 ");
        // A comment-only block dispatches nothing and resets the frame state.
        assert!(parser.feed_line(": ping").unwrap().is_none());
        assert!(parser.feed_line("").unwrap().is_none());
    }

    #[test]
    fn test_sse_parser_joins_multi_line_data() {
        let mut parser = SseParser::new();
        parser.feed_line("event: end").unwrap();
        parser.feed_line("data: {\"reason\":\"exit\",").unwrap();
        parser.feed_line("data:  \"exit_code\":0,\"position\":21}").unwrap();
        let (event, payload) = parser.feed_line("").unwrap().unwrap();
        assert_eq!(event, "end");
        assert_eq!(payload["reason"], "exit");
        assert_eq!(payload["exit_code"], 0);
        assert_eq!(payload["position"], 21);
    }

    #[test]
    fn test_sse_parser_rejects_malformed_json() {
        let mut parser = SseParser::new();
        parser.feed_line("event: stdout").unwrap();
        parser.feed_line("data: {not json").unwrap();
        assert!(matches!(parser.feed_line(""), Err(AppMeshError::SerializationError(_))));
    }

    #[test]
    fn test_sse_end_from_payload_and_reason_mapping() {
        let payload = json!({"reason":"error","status":412,"message":"pipe full"});
        let end = StreamEnd::from_payload(&payload, Some("final payload".into()));
        assert_eq!(end.reason, "error");
        assert_eq!(end.http_status, Some(412));
        assert_eq!(end.result.as_deref(), Some("final payload"));
        match end.check() {
            Err(AppMeshError::RequestFailed { status, message }) => {
                assert_eq!(status, StatusCode::PRECONDITION_FAILED);
                assert_eq!(message, "pipe full");
            }
            _ => panic!("an error end must map to a request error"),
        }

        // A timeout end maps to a connection (timeout) error.
        let timeout = StreamEnd { reason: "timeout".into(), ..Default::default() };
        assert!(matches!(timeout.check(), Err(AppMeshError::ConnectionError(_))));
        // The natural ends pass through to the caller as the stream result.
        for reason in ["exit", "removed", "eof", "final", "disconnected", "closed"] {
            assert!(StreamEnd { reason: reason.into(), ..Default::default() }.check().is_ok());
        }
        // An unknown reason from a newer daemon fails loudly.
        assert!(matches!(
            StreamEnd { reason: "migrated".into(), ..Default::default() }.check(),
            Err(AppMeshError::Other(_))
        ));
    }

    #[test]
    fn test_pop_line_handles_lf_crlf_and_partials() {
        let mut pending = b"event: a\ndata: 1\r\n\r\npartial".to_vec();
        assert_eq!(pop_line(&mut pending).unwrap(), "event: a");
        assert_eq!(pop_line(&mut pending).unwrap(), "data: 1");
        assert_eq!(pop_line(&mut pending).unwrap(), "");
        // No newline yet: the partial line stays buffered.
        assert!(pop_line(&mut pending).is_none());
        assert_eq!(pending, b"partial");
    }

    // -- Request signing ------------------------------------------------------

    #[test]
    fn test_signer_attaches_signature_headers_to_built_request() {
        use crate::request_signature::{canonical_query, canonical_string};

        let requester =
            HTTPRequester::new("https://127.0.0.1:6060".to_string(), None, None, None, false).expect("requester");
        assert!(requester.signing_body_sha("/appmesh/apps/example", Some(b"body")).is_none());

        requester.set_request_signer(Some(RequestSigner::new("ak-http", "test-secret").expect("signer")));
        let body = br#"{"command":"echo hi"}"#;
        let mut query = HashMap::new();
        query.insert("b".to_string(), "2".to_string());
        query.insert("a".to_string(), "1".to_string());

        let headers = requester.build_request_headers(
            &Method::PUT,
            "/appmesh/apps/example",
            None,
            Some(&query),
            requester.signing_body_sha("/appmesh/apps/example", Some(body)),
        );

        let signer = RequestSigner::new("ak-http", "test-secret").expect("signer");
        assert_eq!(headers.get(HTTP_HEADER_KEY_X_REQUEST_KEY).unwrap(), "ak-http");
        let timestamp = headers.get(HTTP_HEADER_KEY_X_TIMESTAMP).unwrap();
        let nonce = headers.get(HTTP_HEADER_KEY_X_NONCE).unwrap();
        let signature = headers.get(HTTP_HEADER_KEY_X_SIGNATURE).unwrap();
        assert!(timestamp.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(nonce.len(), 32);

        // The attached signature must verify over the exact canonical string.
        let canonical = canonical_string(
            "PUT",
            "/appmesh/apps/example",
            &canonical_query(&query),
            &crate::request_signature::sha256_hex(body),
            timestamp,
            nonce,
        );
        assert!(signer.verify(&canonical, signature));

        // A caller-supplied stale signature header must not survive: the
        // signer's fresh headers take precedence.
        let mut hostile = HashMap::new();
        hostile.insert(HTTP_HEADER_KEY_X_SIGNATURE.to_string(), "deadbeef".to_string());
        let headers = requester.build_request_headers(
            &Method::PUT,
            "/appmesh/apps/example",
            Some(hostile),
            Some(&query),
            requester.signing_body_sha("/appmesh/apps/example", Some(body)),
        );
        assert_ne!(headers.get(HTTP_HEADER_KEY_X_SIGNATURE).unwrap(), "deadbeef");

        // Without a signer, no signature headers are attached at all.
        requester.set_request_signer(None);
        let plain = requester.build_request_headers(
            &Method::GET,
            "/appmesh/apps",
            None,
            None,
            requester.signing_body_sha("/appmesh/apps", None),
        );
        assert!(!plain.contains_key(HTTP_HEADER_KEY_X_SIGNATURE));

        // Streamed file endpoints hash the empty string even with a body.
        requester.set_request_signer(Some(RequestSigner::new("ak-http", "test-secret").expect("signer")));
        assert_eq!(
            requester.signing_body_sha("/appmesh/files", Some(b"file-bytes")).unwrap(),
            crate::request_signature::sha256_hex(b"")
        );
    }

    /// Wire-derived signing test: a raw loopback HTTP server captures the exact
    /// request bytes, and an independent mini-verifier (ring HMAC + hand-built
    /// canonical string, NOT this crate's canonical builder) recomputes the
    /// signature the daemon would check. A space-valued query value pins the
    /// percent-only wire encoding: reqwest's default `.query()` form-encoding
    /// (space → '+') would fail here, because the daemon keeps '+' literal.
    #[tokio::test]
    async fn test_signed_request_wire_form_verifies_with_independent_verifier() {
        use ring::hmac::{self, Key};
        use sha2::{Digest, Sha256};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{:02x}", b)).collect()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client connect");
            let mut raw = Vec::new();
            let mut chunk = [0u8; 2048];
            let header_end = loop {
                let n = socket.read(&mut chunk).await.expect("read headers");
                assert!(n > 0, "client closed before sending a full request");
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            };
            let header_block = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let content_length = header_block
                .lines()
                .find(|l| l.split(':').next().unwrap_or("").eq_ignore_ascii_case("content-length"))
                .and_then(|l| l.split(':').nth(1))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while raw.len() - header_end - 4 < content_length {
                let n = socket.read(&mut chunk).await.expect("read body");
                assert!(n > 0, "client closed before sending the full body");
                raw.extend_from_slice(&chunk[..n]);
            }
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await.expect("write response");
            raw
        });

        let requester = HTTPRequester::new(format!("http://{}", addr), None, None, None, false).expect("requester");
        requester.set_request_signer(Some(RequestSigner::new("ak-wire", "wire-secret").expect("signer")));

        let body = br#"{"command":"echo hi"}"#.to_vec();
        let mut query = HashMap::new();
        query.insert("q".to_string(), "two words".to_string());
        let resp = requester
            .send(Method::PUT, "/appmesh/apps/example", Some(&body), None, Some(query), true)
            .await
            .expect("request succeeds");
        assert_eq!(resp.status(), 200);

        let raw = server.await.expect("server finished");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let mut lines = text.split("\r\n");
        let request_line = lines.next().expect("request line");
        let mut parts = request_line.split(' ');
        assert_eq!(parts.next().unwrap(), "PUT");
        let wire_target = parts.next().expect("request target");
        let (wire_path, wire_query) = wire_target.split_once('?').expect("query on the wire");
        assert_eq!(wire_path, "/appmesh/apps/example", "the wire path is the signed path");
        assert!(!wire_query.contains('+'), "space must be %20 on the wire, never '+': {}", wire_query);
        assert!(wire_query.contains("q=two%20words"));

        let header = |name: &str| -> String {
            text.split("\r\n")
                .skip(1)
                .take_while(|l| !l.is_empty())
                .find(|l| l.split(':').next().unwrap_or("").eq_ignore_ascii_case(name))
                .and_then(|l| l.splitn(2, ':').nth(1))
                .map(|v| v.trim().to_string())
                .unwrap_or_else(|| panic!("header {} missing", name))
        };
        assert_eq!(header("x-request-key"), "ak-wire");
        let timestamp = header("x-timestamp");
        let nonce = header("x-nonce");
        let signature = header("x-signature");

        let body_bytes = &raw[raw.len() - body.len()..];
        assert_eq!(body_bytes, &body[..], "the signed body is the wire body");

        // Independent daemon-side verification: canonical string built by hand
        // (decoded query, sha256 of the wire body), HMAC recomputed with ring.
        let body_hash = hex(&Sha256::digest(body_bytes));
        let canonical = format!("PUT\n{}\nq=two words\n{}\n{}\n{}", wire_path, body_hash, timestamp, nonce);
        let expected = hex(hmac::sign(&Key::new(hmac::HMAC_SHA256, b"wire-secret"), canonical.as_bytes()).as_ref());
        assert_eq!(signature, expected, "signature must verify against the wire-derived canonical string");
    }

    /// A base URL with a path prefix (reverse-proxy deployments): the prefix is
    /// part of the wire path, so the signed path must equal the path on the
    /// request line (`Url::join` drops the prefix for absolute paths — signing
    /// it would 401 on the daemon).
    #[tokio::test]
    async fn test_signed_request_with_base_path_prefix_signs_the_sent_path() {
        use ring::hmac::{self, Key};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client connect");
            let mut raw = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                let n = socket.read(&mut chunk).await.expect("read headers");
                assert!(n > 0, "client closed before sending a full request");
                raw.extend_from_slice(&chunk[..n]);
                if raw.windows(4).position(|w| w == b"\r\n\r\n").is_some() {
                    break;
                }
            }
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await.expect("write response");
            String::from_utf8_lossy(&raw).into_owned()
        });

        let requester = HTTPRequester::new(format!("http://{addr}/pfx"), None, None, None, false).expect("requester");
        requester.set_request_signer(Some(RequestSigner::new("ak-pfx", "pfx-secret").expect("signer")));
        let resp =
            requester.send(Method::GET, "/appmesh/apps/example", None, None, None, true).await.expect("request succeeds");
        assert_eq!(resp.status(), 200);

        let text = server.await.expect("server finished");
        let request_line = text.split("\r\n").next().expect("request line");
        let wire_path = request_line.split(' ').nth(1).expect("request target");
        assert_eq!(wire_path, "/pfx/appmesh/apps/example", "the base path prefix must reach the wire");

        let header = |name: &str| -> String {
            text.split("\r\n")
                .skip(1)
                .take_while(|l| !l.is_empty())
                .find(|l| l.split(':').next().unwrap_or("").eq_ignore_ascii_case(name))
                .and_then(|l| l.splitn(2, ':').nth(1))
                .map(|v| v.trim().to_string())
                .unwrap_or_else(|| panic!("header {name} missing"))
        };
        let canonical = format!(
            "GET\n{}\n{}\n{}\n{}\n{}",
            wire_path,
            "",
            crate::request_signature::sha256_hex(b""),
            header("x-timestamp"),
            header("x-nonce")
        );
        let expected = hex_of(hmac::sign(&Key::new(hmac::HMAC_SHA256, b"pfx-secret"), canonical.as_bytes()).as_ref());
        assert_eq!(header("x-signature"), expected, "the signature must bind the prefixed wire path");
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn test_parse_numeric_header_rejects_malformed() {
        // A malformed numeric header must error, never default to 0 (= success).
        let malformed = http::HeaderValue::from_str("NaN").unwrap();
        assert!(parse_numeric_header::<i32>("X-Exit-Code", &malformed).is_err());
        let valid = http::HeaderValue::from_str("42").unwrap();
        assert_eq!(parse_numeric_header::<i32>("X-Exit-Code", &valid).unwrap(), 42);
    }

    #[test]
    fn test_decode_jwt_exp_valid() {
        // Build a minimal JWT: header.payload.signature
        // payload: {"sub":"admin","exp":1700000000}
        let payload = serde_json::json!({"sub" : "admin", "exp" : 1700000000u64});
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\"}");
        let token = format!("{}.{}.fake_sig", header_b64, payload_b64);

        let times = AppMeshClient::decode_jwt_times(&token);
        assert_eq!(times, Some((1700000000, 0)));
    }

    #[test]
    fn test_decode_jwt_exp_missing() {
        let payload = serde_json::json!({"sub" : "admin"});
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\"}");
        let token = format!("{}.{}.fake_sig", header_b64, payload_b64);

        assert_eq!(AppMeshClient::decode_jwt_times(&token), None);
    }

    #[test]
    fn test_decode_jwt_exp_invalid_token() {
        assert_eq!(AppMeshClient::decode_jwt_times("not-a-jwt"), None);
        assert_eq!(AppMeshClient::decode_jwt_times("a.b"), None);
        assert_eq!(AppMeshClient::decode_jwt_times(""), None);
    }

    /// Build an unsigned JWT carrying iat/exp, all the refresh pacing logic reads.
    fn make_jwt(iat: u64, exp: u64) -> String {
        let mut claims = serde_json::json!({"exp" : exp});
        if iat > 0 {
            claims["iat"] = serde_json::json!(iat);
        }
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\"}");
        format!("{}.{}.fake_sig", header_b64, payload_b64)
    }

    #[test]
    fn test_refresh_margin_scales_with_lifetime() {
        let now = 1_700_000_000u64;
        // 40% of lifetime, +/-10% of that margin.
        for (lifetime, low, high) in [(1800u64, 648u64, 792u64), (604_800, 217_728, 266_112)] {
            let exp = now + lifetime;
            let margin = AppMeshClient::refresh_margin(&make_jwt(now, exp), exp, now, now);
            assert!(margin >= low && margin <= high, "margin {} outside [{}, {}]", margin, low, high);
        }
        // Short tokens are floored at the 30s offset, not at 40% (= 24s).
        let exp = now + 60;
        let margin = AppMeshClient::refresh_margin(&make_jwt(now, exp), exp, now, now);
        assert!((27..=33).contains(&margin), "short-token margin {} not floored", margin);
    }

    #[test]
    fn test_refresh_margin_is_deterministic_per_token() {
        let now = 1_700_000_000u64;
        let exp = now + 3600;
        let token = make_jwt(now, exp);
        let first = AppMeshClient::refresh_margin(&token, exp, now, now);
        for _ in 0..10 {
            assert_eq!(AppMeshClient::refresh_margin(&token, exp, now, now), first);
        }
    }

    #[test]
    fn test_refresh_margin_spreads_across_tokens() {
        let now = 1_700_000_000u64;
        let exp = now + 3600;
        let distinct: std::collections::HashSet<u64> =
            (0..20).map(|i| AppMeshClient::refresh_margin(&format!("{}{}", make_jwt(now, exp), i), exp, now, now)).collect();
        assert!(distinct.len() > 5, "jitter must spread renewals, got {} distinct", distinct.len());
    }

    #[test]
    fn test_refresh_retry_delay_is_bounded() {
        let got: Vec<u64> = (1..=7).map(|n| AppMeshClient::refresh_retry_delay(n).as_secs()).collect();
        assert_eq!(got, vec![5, 10, 20, 40, 60, 60, 60]);
    }

    // -- S4: register_app_with_callback wiring ------------------------------------

    use crate::constants::EVENT_URI;
    use crate::subscribe::{MessageDemuxer, MessageReader};
    use crate::wire_messages::ResponseMessage;
    use tokio::sync::mpsc;

    /// Scripted demuxer read side: messages are fed through a channel, matching
    /// the mock-transport style of subscribe.rs tests.
    struct ScriptedReader {
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl MessageReader for ScriptedReader {
        async fn read_message(&self) -> std::result::Result<Option<Vec<u8>>, AppMeshError> {
            Ok(self.rx.lock().await.recv().await)
        }
    }

    /// Shared state so the test can drive events and inspect the requester
    /// after the client has taken ownership of it.
    struct MockDemuxerState {
        demuxer: Arc<MessageDemuxer>,
        reader: Arc<ScriptedReader>,
        event_tx: mpsc::UnboundedSender<Vec<u8>>,
        calls: Mutex<Vec<&'static str>>,
    }

    /// Requester double with a real demuxer: behaves like the TCP/WSS
    /// transports, and its `send` replays the daemon's atomic-subscribe race —
    /// START events are pushed before the add-app response is returned.
    struct MockDemuxerRequester {
        state: Arc<MockDemuxerState>,
    }

    fn event_frame(sub_id: &str, seq: u64) -> Vec<u8> {
        let event = AppEvent {
            subscription_id: sub_id.to_string(),
            event_type: "START".to_string(),
            app_name: "atomic-app".to_string(),
            timestamp: 1,
            sequence: seq,
            data: serde_json::Value::Null,
        };
        let resp = ResponseMessage {
            uuid: format!("evt-{}", seq),
            request_uri: EVENT_URI.to_string(),
            http_status: 200,
            body: serde_json::to_vec(&event).unwrap(),
            ..Default::default()
        };
        // Struct-map encoding, matching the daemon wire format.
        rmp_serde::to_vec_named(&resp).expect("serialize response")
    }

    #[async_trait::async_trait]
    impl Requester for MockDemuxerRequester {
        async fn send(
            &self,
            _method: Method,
            path: &str,
            _body: Option<&[u8]>,
            _headers: Option<HashMap<String, String>>,
            query: Option<HashMap<String, String>>,
            _fail_on_error: bool,
        ) -> Result<http::Response<Bytes>> {
            self.state.calls.lock().unwrap_or_else(|e| e.into_inner()).push("send");
            assert_eq!(path, "/appmesh/apps/atomic-app");
            assert_eq!(query.as_ref().and_then(|q| q.get("subscribe_events")).map(String::as_str), Some("START,EXIT"));
            // The daemon pushes START before the add-app response returns.
            self.state.event_tx.send(event_frame("sub-atomic", 1)).unwrap();
            self.state.event_tx.send(event_frame("sub-atomic", 2)).unwrap();
            // Make the race deterministic: both events must sit in the
            // pre-registration buffer before the response is returned, so the
            // client can only deliver them via register_event_callback's flush.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while self.state.demuxer.buffered_event_count("sub-atomic") < 2 {
                assert!(tokio::time::Instant::now() < deadline, "events were not buffered");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let body = serde_json::to_vec(&json!({"name" : "atomic-app", "subscription_id" : "sub-atomic"})).unwrap();
            Ok(http::Response::builder().status(200).body(Bytes::from(body)).unwrap())
        }

        fn handle_token_update(&self, _token: Option<String>) {}

        async fn enable_demuxer(&self) -> Result<()> {
            self.state.calls.lock().unwrap_or_else(|e| e.into_inner()).push("enable_demuxer");
            self.state.demuxer.start(self.state.reader.clone());
            Ok(())
        }

        fn supports_demuxer(&self) -> bool {
            true
        }

        fn get_demuxer(&self) -> Option<Arc<MessageDemuxer>> {
            Some(self.state.demuxer.clone())
        }
    }

    // Conformance: S4 — atomic register_app(subscribe_events, callback): the demuxer
    // is enabled before the request, the callback is registered on the
    // response's subscription_id, and events the daemon pushed ahead of the
    // response are flushed in order before later live events;
    // see docs/source/SDKContract.md.
    #[tokio::test]
    async fn conformance_s4_register_app_with_callback_flushes_buffered_events() {
        let (event_tx, event_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let state = Arc::new(MockDemuxerState {
            demuxer: Arc::new(MessageDemuxer::new()),
            reader: Arc::new(ScriptedReader { rx: tokio::sync::Mutex::new(event_rx) }),
            event_tx,
            calls: Mutex::new(Vec::new()),
        });
        let client = AppMeshClient::with_requester(
            Box::new(MockDemuxerRequester { state: state.clone() }),
            "http://localhost".to_string(),
        );

        let (cb_tx, mut cb_rx) = mpsc::unbounded_channel::<AppEvent>();
        let callback: EventCallback = Arc::new(move |event: AppEvent| {
            let _ = cb_tx.send(event);
        });

        let app = Application::builder("atomic-app").command("true").build();
        let result = client
            .register_app_with_callback(&app, Some(&["START", "EXIT"]), Some(callback))
            .await
            .expect("register_app_with_callback failed");
        assert_eq!(result.subscription_id.as_deref(), Some("sub-atomic"));

        // The demuxer must own the read side before the request is sent.
        assert_eq!(*state.calls.lock().unwrap_or_else(|e| e.into_inner()), vec!["enable_demuxer", "send"]);

        // A live event sent after registration must land after the flushed ones.
        state.event_tx.send(event_frame("sub-atomic", 3)).unwrap();

        for expected in 1..=3u64 {
            let got = tokio::time::timeout(Duration::from_secs(2), cb_rx.recv())
                .await
                .expect("timed out waiting for event")
                .expect("dispatch worker dropped");
            assert_eq!(got.sequence, expected);
            assert_eq!(got.subscription_id, "sub-atomic");
        }
        state.demuxer.stop();
    }
}


use crate::client_http::{
    build_sse_side_channel, encode_file_path, encode_path_segment, open_sse_side_channel, task_body_bytes, AppMeshClient,
    RunStream, SseKind, SseStream,
};
use crate::constants::*;
use crate::error::AppMeshError;
use crate::models::*;
use crate::request_signature::{sign_wire_message, RequestSigner};
use crate::requester::Requester;
use crate::subscribe::{MessageDemuxer, MessageReader};
use crate::tls_config::ClientCert;
use crate::wire_messages::{RequestMessage, ResponseMessage};
use crate::wss_transport::WSSTransport;

use async_trait::async_trait;
use bytes::Bytes;
use reqwest::{Method, StatusCode};
use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Adapts the async `WSSTransport` to the `MessageReader` trait.
///
/// Each `read_message` call acquires the tokio mutex, reads one message, and
/// releases the lock.
struct WSSMessageReader {
    reader: Arc<Mutex<Option<crate::wss_transport::SplitStream>>>,
}

#[async_trait]
impl MessageReader for WSSMessageReader {
    async fn read_message(&self) -> Result<Option<Vec<u8>>, AppMeshError> {
        loop {
            {
                let mut guard = self.reader.lock().await;
                if let Some(stream) = guard.as_mut() {
                    return crate::wss_transport::read_one(stream).await;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

/// WSS-based requester implementation.
///
/// Token storage uses a blocking lock because `handle_token_update` is a
/// synchronous trait method and cannot await an async primitive.
pub struct WSSRequester {
    transport: Arc<Mutex<WSSTransport>>,
    reader_handle: Arc<Mutex<Option<crate::wss_transport::SplitStream>>>,
    token: Arc<std::sync::RwLock<Option<String>>>,
    forward_to: std::sync::Mutex<Option<String>>,
    demuxer: std::sync::Mutex<Option<Arc<MessageDemuxer>>>,
    /// Direct reads started before the demuxer upgrade; `enable_demuxer` waits
    /// for these to drain so its reader cannot consume an in-flight response.
    in_flight_direct_reads: AtomicUsize,
    /// Shared with [`AppMeshClientWSS`] so one setter covers both the framed
    /// control messages and the HTTPS file side channel.
    signer: Arc<std::sync::RwLock<Option<RequestSigner>>>,
}

impl WSSRequester {
    pub fn new(
        address: Option<(String, u16)>,
        verify: crate::tls_config::SslVerify,
        ssl_client_cert: Option<(String, String)>,
        plain: bool,
    ) -> Result<Self, AppMeshError> {
        let address = address.unwrap_or_else(|| (DEFAULT_TCP_HOST.to_string(), DEFAULT_WSS_PORT));
        let client_cert = ssl_client_cert.map(|(cert, key)| ClientCert::Pair(cert, key));

        let transport = WSSTransport::new(address, verify, client_cert, plain);
        let reader_handle = transport.reader_handle();

        Ok(Self {
            transport: Arc::new(Mutex::new(transport)),
            reader_handle,
            token: Arc::new(std::sync::RwLock::new(None)),
            forward_to: std::sync::Mutex::new(None),
            demuxer: std::sync::Mutex::new(None),
            in_flight_direct_reads: AtomicUsize::new(0),
            signer: Arc::new(std::sync::RwLock::new(None)),
        })
    }
}

#[async_trait]
impl Requester for WSSRequester {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
    ) -> Result<http::Response<Bytes>, AppMeshError> {
        let req_uuid = Uuid::new_v4().to_string();

        // Register the pending request BEFORE sending so the demuxer read loop
        // cannot drop the response before a receiver exists.
        let active_demuxer = {
            let guard = self.demuxer.lock().unwrap_or_else(|e| e.into_inner());
            let active = guard.as_ref().filter(|d| d.is_running()).cloned();
            if active.is_none() {
                // Count the roundtrip while the upgrade decision is still open:
                // enable_demuxer drains this before spawning its reader.
                self.in_flight_direct_reads.fetch_add(1, Ordering::SeqCst);
            }
            active
        };
        // The legacy path crosses await points: the slot must be released even
        // if the caller cancels the request mid-roundtrip.
        let _direct_read = if active_demuxer.is_none() { Some(DirectReadGuard(self)) } else { None };
        let rx = match &active_demuxer {
            Some(demuxer) => Some(demuxer.register_request(&req_uuid).await),
            None => None,
        };

        let send_result: Result<(), AppMeshError> = async {
            let mut transport = self.transport.lock().await;

            transport.set_bearer_token(self.token.read().unwrap_or_else(|e| e.into_inner()).clone());

            if !transport.connected() {
                transport.connect().await?;
            }

            let mut req = RequestMessage::new();
            req.uuid = req_uuid.clone();
            req.http_method = method.to_string();
            req.request_uri = path.to_string();
            req.client_addr = "wss-client".to_string();
            req.headers.insert(HTTP_HEADER_KEY_USER_AGENT.into(), HTTP_USER_AGENT_WSS.into());

            if let Some(fwd) = self.forward_to.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                req.headers.insert(HTTP_HEADER_KEY_FORWARDING_HOST.into(), fwd);
                // The forwarded target receives a fresh request and validates the bearer itself;
                // the gateway also checks it matches the principal pinned on this session.
                if let Some(token) = self.token.read().unwrap_or_else(|e| e.into_inner()).clone() {
                    req.headers
                        .insert(HTTP_HEADER_JWT_AUTHORIZATION.into(), format!("{}{}", HTTP_HEADER_AUTH_BEARER, token));
                }
            }

            if let Some(h) = headers {
                req.headers.extend(h);
            }
            if let Some(q) = query {
                req.query.extend(q);
            }
            if let Some(b) = body {
                req.body = b.to_vec();
            }

            // HMAC request signature (opt-in): the framed message uuid serves
            // as the nonce, matching the daemon's replay-protection fallback.
            if let Some(signer) = self.signer.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
                sign_wire_message(signer, &mut req);
            }

            let data = req.serialize().map_err(|e| AppMeshError::SerializationError(e.to_string()))?;
            if let Err(e) = transport.send_message(&data).await {
                // A failed write leaves the websocket unusable; drop it so the
                // next request re-dials instead of failing on the dead writer.
                transport.close().await;
                return Err(e);
            }

            Ok(())
        }
        .await;

        match send_result {
            Ok(()) => {}
            Err(e) => {
                if let Some(ref demuxer) = active_demuxer {
                    demuxer.unregister_request(&req_uuid).await;
                }
                return Err(e);
            }
        }

        let resp = if let Some(rx) = rx {
            match rx.await {
                Ok(resp) => resp,
                Err(_) => {
                    // Demuxer stopped (read error/EOF): drop the transport so the
                    // next request reconnects instead of failing on the dead socket
                    // forever (connected() is writer-presence only).
                    let mut transport = self.transport.lock().await;
                    transport.close().await;
                    return Err(AppMeshError::ConnectionError("Connection closed while waiting for response".into()));
                }
            }
        } else {
            self.read_response_direct().await?
        };

        let status = StatusCode::from_u16(resp.http_status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

        if fail_on_error && status != StatusCode::PRECONDITION_REQUIRED && !status.is_success() {
            return Err(AppMeshError::RequestFailed { status, message: String::from_utf8_lossy(&resp.body).to_string() });
        }

        resp.into_http_response()
    }

    fn set_forward_to(&self, url: Option<String>) {
        *self.forward_to.lock().unwrap_or_else(|e| e.into_inner()) = url;
    }

    fn get_forward_to(&self) -> Option<String> {
        self.forward_to.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn handle_token_update(&self, token: Option<String>) {
        *self.token.write().unwrap_or_else(|e| e.into_inner()) = token;
    }

    fn set_request_signer(&self, signer: Option<RequestSigner>) {
        *self.signer.write().unwrap_or_else(|e| e.into_inner()) = signer;
    }

    fn request_signer(&self) -> Option<RequestSigner> {
        self.signer.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn get_access_token(&self) -> Option<String> {
        self.token.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn close(&self) {
        if let Some(ref d) = *self.demuxer.lock().unwrap_or_else(|e| e.into_inner()) {
            d.stop();
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let transport = self.transport.clone();
            handle.spawn(async move {
                let mut t = transport.lock().await;
                t.close().await;
            });
        }
    }

    async fn enable_demuxer(&self) -> Result<(), AppMeshError> {
        {
            let mut transport = self.transport.lock().await;
            transport.set_bearer_token(self.token.read().unwrap_or_else(|e| e.into_inner()).clone());
            if !transport.connected() {
                transport.connect().await?;
            }
        }
        loop {
            {
                let mut guard = self.demuxer.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().map(|d| d.is_running()).unwrap_or(false) {
                    return Ok(());
                }
                // Direct reads register under this guard, so once the counter is
                // empty here no new one can start and be stolen by the reader.
                if self.in_flight_direct_reads.load(Ordering::SeqCst) == 0 {
                    let demuxer = Arc::new(MessageDemuxer::new());
                    // Use the split reader handle — reads are independent from sends (no lock contention)
                    let reader = Arc::new(WSSMessageReader { reader: Arc::clone(&self.reader_handle) });
                    demuxer.start(reader);
                    *guard = Some(demuxer);
                    return Ok(());
                }
            }
            // The guard is out of scope here: a std MutexGuard must not be held
            // across an await (async_trait futures must stay Send).
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    fn get_demuxer(&self) -> Option<Arc<MessageDemuxer>> {
        self.demuxer.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn supports_demuxer(&self) -> bool {
        true
    }
}

/// Releases the drain slot when the direct read ends, including cancellation.
struct DirectReadGuard<'a>(&'a WSSRequester);

impl Drop for DirectReadGuard<'_> {
    fn drop(&mut self) {
        self.0.in_flight_direct_reads.fetch_sub(1, Ordering::SeqCst);
    }
}

impl WSSRequester {
    async fn read_response_direct(&self) -> Result<ResponseMessage, AppMeshError> {
        let mut transport = self.transport.lock().await;

        let resp_data = match transport.receive_message().await {
            Ok(Some(data)) if !data.is_empty() => data,
            Ok(_) => {
                transport.close().await;
                return Err(AppMeshError::ConnectionError("WebSocket connection broken".into()));
            }
            // connected() is writer-presence only: drop the dead writer so the
            // next request reconnects instead of failing on it forever.
            Err(e) => {
                transport.close().await;
                return Err(e);
            }
        };

        ResponseMessage::deserialize(&resp_data).map_err(|e| AppMeshError::SerializationError(e.to_string()))
    }
}

/// WSS-based AppMesh client.
///
/// Control messages go over WebSocket; file transfers use an HTTPS side-channel.
pub struct AppMeshClientWSS {
    client: Arc<AppMeshClient>,
    http_client: reqwest::Client,
    base_url: String,
    /// Direct HTTPS to the daemon's REST listener (`rest_port`, default 6063) for SSE
    /// streams: framed transports cannot carry a chunked stream; no total request timeout.
    rest_client: reqwest::Client,
    rest_base_url: String,
    /// Agent REST listener on the same host: a forwarded SSE stream dials it with
    /// `X-Target-Host` (the engine listener answers that with 400 on stream routes).
    agent_base_url: String,
    /// Shared handle to the WSS transport so `close_async` can await the close handshake.
    transport: Arc<Mutex<WSSTransport>>,
    /// Shared with the WSS requester: covers framed control messages and the
    /// HTTPS file side channel with one setter.
    signer: Arc<std::sync::RwLock<Option<RequestSigner>>>,
}

impl AppMeshClientWSS {
    /// Create a WSS transport client. Defaults to `127.0.0.1:6063`.
    /// An empty or whitespace-only `ssl_verify` path counts as unset (auto
    /// discovery); use [`crate::ClientBuilderWSS`]'s explicit
    /// `danger_accept_invalid_certs(true)` to disable verification.
    pub fn new(
        address: Option<(String, u16)>,
        ssl_verify: Option<String>,
        ssl_client_cert: Option<(String, String)>,
    ) -> Result<Arc<Self>, AppMeshError> {
        let verify = crate::tls_config::resolve_ssl_verify(ssl_verify)?;
        Self::new_with_verify(address, verify, ssl_client_cert, false, None, None)
    }

    /// Create a WSS transport client with an explicit `SslVerify` mode (used by the
    /// builder so insecure mode is an explicit flag, never an empty-string sentinel).
    /// `plain` selects the TLS-at-gateway shape: ws:// and a plaintext HTTPS side
    /// channel. `rest_port` overrides the SSE side channel's REST port (default
    /// 6063) for shifted-port daemons; `agent_port` overrides the agent REST port
    /// (default 6060) a forwarded stream dials.
    pub(crate) fn new_with_verify(
        address: Option<(String, u16)>,
        verify: crate::tls_config::SslVerify,
        ssl_client_cert: Option<(String, String)>,
        plain: bool,
        rest_port: Option<u16>,
        agent_port: Option<u16>,
    ) -> Result<Arc<Self>, AppMeshError> {
        let address_val = address.clone().unwrap_or_else(|| (DEFAULT_TCP_HOST.to_string(), DEFAULT_WSS_PORT));

        let wss_requester = WSSRequester::new(address, verify.clone(), ssl_client_cert.clone(), plain)?;
        let transport = Arc::clone(&wss_requester.transport);
        let signer = Arc::clone(&wss_requester.signer);

        // The file side channel follows the transport: http:// when plain.
        let scheme = if plain { "http" } else { "https" };
        let base_url = format!("{}://{}:{}", scheme, address_val.0, address_val.1);
        let client = AppMeshClient::with_requester(Box::new(wss_requester), base_url.clone());

        // A pinned CA or no-verify mode must be preconfigured (see
        // configure_reqwest_tls); SslVerify::True keeps the platform roots.
        let side_cert = ssl_client_cert.clone().map(|(cert, key)| ClientCert::Pair(cert, key));
        let client_builder = if plain {
            reqwest::Client::builder().timeout(std::time::Duration::from_secs(120))
        } else {
            crate::tls_config::configure_reqwest_tls(
                reqwest::Client::builder().timeout(std::time::Duration::from_secs(120)),
                &verify,
                side_cert.as_ref(),
            )
            .map_err(AppMeshError::ConfigurationError)?
        };

        let http_client = client_builder
            .build()
            .map_err(|e| AppMeshError::ConnectionError(format!("Failed to build HTTP client: {}", e)))?;

        let (rest_client, rest_base_url, agent_base_url) =
            build_sse_side_channel(&address_val.0, rest_port, agent_port, &verify, ssl_client_cert, plain)?;

        Ok(Arc::new(Self { client, http_client, base_url, rest_client, rest_base_url, agent_base_url, transport, signer }))
    }

    /// Get the underlying generic client for shared auth/app/task APIs.
    pub fn client(&self) -> &Arc<AppMeshClient> {
        &self.client
    }

    /// Install or remove the HMAC-SHA256 request signer (opt-in).
    ///
    /// When set, every framed control message and every authenticated HTTPS
    /// side-channel request carries `X-Request-Key`, `X-Timestamp`,
    /// `X-Nonce`, and `X-Signature` per `docs/source/Security.md`. The framed
    /// message uuid serves as the nonce. The secret stays in memory and is
    /// never logged. Pass `None` to stop signing.
    pub fn set_request_signer(&self, signer: Option<RequestSigner>) {
        *self.signer.write().unwrap_or_else(|e| e.into_inner()) = signer;
    }

    /// Attach the four signature headers to an HTTPS side-channel request.
    /// File side channels sign the empty-string body hash (documented
    /// exemption; `query` is `None` on these routes).
    fn sign_https_side_channel(
        &self,
        request: reqwest::RequestBuilder,
        method: &str,
        path: &str,
    ) -> reqwest::RequestBuilder {
        let guard = self.signer.read().unwrap_or_else(|e| e.into_inner());
        let Some(signer) = guard.as_ref() else {
            return request.header(HTTP_HEADER_KEY_X_NONCE, crate::request_signature::new_nonce());
        };
        let mut request = request;
        for (key, value) in signer.sign_request(method, path, None, None) {
            request = request.header(key, value);
        }
        request
    }

    /// Fetch the public `/appmesh/auth/config` over the HTTPS side channel.
    ///
    /// The WSS transport presents its bearer only during the WebSocket upgrade and
    /// a transport connected without a token stays anonymous for its whole
    /// lifetime, so pre-login discovery must never open the WebSocket. This GET
    /// reuses the file-transfer HTTPS client (same TLS settings) and is answered
    /// anonymously by the daemon. `forward_to` mirrors the WSS `X-Target-Host`
    /// forwarding so discovery targets the same Engine as later calls.
    pub async fn get_auth_config_https(
        &self,
        forward_to: Option<&str>,
    ) -> std::result::Result<serde_json::Value, AppMeshError> {
        let url = format!("{}/appmesh/auth/config", self.base_url);
        let mut request = self.http_client.get(&url);
        if let Some(target) = forward_to {
            request = request.header(HTTP_HEADER_KEY_FORWARDING_HOST, target);
        }
        let response = request
            .send()
            .await
            .map_err(|e| AppMeshError::ConnectionError(format!("Auth config discovery failed: {}", e)))?;
        let status = response.status();
        if !status.is_success() {
            let message = response.text().await.unwrap_or_default();
            return Err(AppMeshError::RequestFailed {
                status,
                message: if message.is_empty() { "Auth config discovery failed".into() } else { message },
            });
        }
        response.json().await.map_err(|e| AppMeshError::SerializationError(format!("Invalid auth config response: {}", e)))
    }

    /// Gracefully close the client, awaiting the WebSocket close handshake.
    /// The synchronous `close()` (also invoked by `Drop`) can only fire-and-forget the
    /// transport close; use this to be sure the close frame is sent. Safe to call repeatedly.
    pub async fn close_async(&self) {
        // Cancels token refresh and stops the demuxer; transport close is idempotent.
        self.client.close();
        self.transport.lock().await.close().await;
    }

    /// Download a file using WSS control messages plus an HTTPS data side channel.
    ///
    /// When `preserve_permissions` is true, returned POSIX metadata is applied locally best-effort.
    ///
    /// An empty `local_file` defaults to the basename of `remote_file`.
    pub async fn download_file(
        &self,
        remote_file: &str,
        local_file: &str,
        preserve_permissions: bool,
    ) -> Result<(), AppMeshError> {
        let local_file = if local_file.is_empty() {
            Path::new(remote_file).file_name().and_then(|n| n.to_str()).unwrap_or(remote_file)
        } else {
            local_file
        };
        // No control-GET preflight: the /ws side channel runs the identical daemon
        // handler, so a preflight would only re-read the file into a discarded message.
        let auth_token = self.client.get_access_token().ok_or_else(|| AppMeshError::RequestFailed {
            status: StatusCode::UNAUTHORIZED,
            message: "File transfer requires a bearer token".into(),
        })?;
        let auth_token = format!("Bearer {}", auth_token);

        let url = format!("{}/appmesh/files/ws", self.base_url);
        let request = self
            .http_client
            .get(&url)
            .header(HTTP_HEADER_KEY_X_FILE_PATH, encode_file_path(remote_file))
            .header(HTTP_HEADER_JWT_AUTHORIZATION, &auth_token);
        let mut request = self.sign_https_side_channel(request, "GET", "/appmesh/files/ws");
        // The data channel is a separate HTTPS hop: without the forwarding header
        // of the WSS control request the bytes land on the gateway.
        if let Some(target) = self.client.get_forward_to() {
            request = request.header(HTTP_HEADER_KEY_FORWARDING_HOST, target);
        }
        let mut response = request.send().await.map_err(|e| AppMeshError::RequestFailed {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: e.to_string(),
        })?;

        // Failures answer plain text, file content answers octet-stream. Older daemons send
        // that text with a "200 OK" status line, so the content type has to decide success —
        // otherwise the error body lands in the destination file and we report success.
        let is_file_content = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/octet-stream"));
        if !response.status().is_success() || !is_file_content {
            let status = if response.status().is_success() { StatusCode::BAD_GATEWAY } else { response.status() };
            let message = response.text().await.unwrap_or_default();
            return Err(AppMeshError::RequestFailed {
                status,
                message: if message.is_empty() { "Download request failed".into() } else { message },
            });
        }

        let local_path = Path::new(local_file);
        let file_name = local_path.file_name().and_then(|n| n.to_str()).unwrap_or("download");
        let temp_path = local_path.with_file_name(format!(".{}.appm-part", file_name));

        let write_result = async {
            let mut file = File::create(&temp_path)?;
            while let Some(chunk) = response.chunk().await.map_err(|e| AppMeshError::ConnectionError(e.to_string()))? {
                file.write_all(&chunk)?;
            }
            file.flush()?;
            Ok::<(), AppMeshError>(())
        }
        .await;

        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&temp_path);
            return Err(e);
        }

        if preserve_permissions {
            let _ = AppMeshClient::apply_file_attributes(&temp_path, response.headers());
        }
        if let Err(e) = std::fs::rename(&temp_path, local_path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(e.into());
        }
        Ok(())
    }

    /// Delete a remote file over the WSS control channel. The same path
    /// validation as upload/download applies on the daemon; a missing file
    /// fails with 404.
    pub async fn delete_file(&self, remote_file: &str) -> Result<(), AppMeshError> {
        let mut headers = HashMap::new();
        headers.insert(HTTP_HEADER_KEY_X_FILE_PATH.into(), encode_file_path(remote_file));
        self.client.raw_request(Method::DELETE, "/appmesh/files", None, Some(headers), None, true).await?;
        Ok(())
    }

    /// Upload a file using WSS control messages plus an HTTPS data side channel.
    ///
    /// When `preserve_permissions` is true, local POSIX metadata is sent so the server can
    /// recreate permissions/ownership when supported.
    ///
    /// An empty `remote_file` defaults to the local file's basename.
    pub async fn upload_file(
        &self,
        local_file: &str,
        remote_file: &str,
        preserve_permissions: bool,
    ) -> Result<(), AppMeshError> {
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
    ) -> Result<(), AppMeshError> {
        let remote_file = if remote_file.is_empty() {
            Path::new(local_file).file_name().and_then(|n| n.to_str()).unwrap_or(local_file)
        } else {
            remote_file
        };
        let local_path = Path::new(local_file);
        if !local_path.exists() {
            return Err(AppMeshError::FileNotFound(local_file.to_string()));
        }

        let mut headers = HashMap::new();
        headers.insert(HTTP_HEADER_KEY_X_FILE_PATH.into(), encode_file_path(remote_file));
        if overwrite {
            headers.insert(HTTP_HEADER_KEY_X_FILE_OVERWRITE.into(), "true".into());
        }

        self.client.raw_request(Method::POST, "/appmesh/files", None, Some(headers), None, true).await?;

        let auth_token = self.client.get_access_token().ok_or_else(|| AppMeshError::RequestFailed {
            status: StatusCode::UNAUTHORIZED,
            message: "File transfer requires a bearer token".into(),
        })?;
        let auth_token = format!("Bearer {}", auth_token);

        let mut upload_headers = reqwest::header::HeaderMap::new();
        upload_headers.insert(
            reqwest::header::HeaderName::from_static("authorization"),
            reqwest::header::HeaderValue::from_str(&auth_token)
                .map_err(|e| AppMeshError::ConfigurationError(format!("Invalid authorization header value: {}", e)))?,
        );
        upload_headers.insert(
            reqwest::header::HeaderName::from_bytes(HTTP_HEADER_KEY_X_FILE_PATH.as_bytes()).unwrap(),
            reqwest::header::HeaderValue::from_str(&encode_file_path(remote_file))
                .map_err(|e| AppMeshError::ConfigurationError(format!("Invalid remote file path header value: {}", e)))?,
        );
        if overwrite {
            upload_headers.insert(
                reqwest::header::HeaderName::from_bytes(HTTP_HEADER_KEY_X_FILE_OVERWRITE.as_bytes()).unwrap(),
                reqwest::header::HeaderValue::from_static("true"),
            );
        }
        // The data channel is a separate HTTPS hop: without the forwarding header
        // of the WSS control request the bytes land on the gateway.
        if let Some(target) = self.client.get_forward_to() {
            upload_headers.insert(
                reqwest::header::HeaderName::from_bytes(HTTP_HEADER_KEY_FORWARDING_HOST.as_bytes()).unwrap(),
                reqwest::header::HeaderValue::from_str(&target)
                    .map_err(|e| AppMeshError::ConfigurationError(format!("Invalid forward host header value: {}", e)))?,
            );
        }

        if preserve_permissions {
            let mut attr_headers = HashMap::new();
            AppMeshClient::get_file_attributes(local_path, &mut attr_headers);
            for (k, v) in attr_headers {
                if let Ok(hname) = reqwest::header::HeaderName::from_bytes(k.as_bytes()) {
                    if let Ok(hval) = reqwest::header::HeaderValue::from_str(&v) {
                        upload_headers.insert(hname, hval);
                    }
                }
            }
        }

        let file_content = std::fs::read(local_path)?;
        let url = format!("{}/appmesh/files/ws", self.base_url);

        let request = self.http_client.post(&url).headers(upload_headers).body(file_content);
        let request = self.sign_https_side_channel(request, "POST", "/appmesh/files/ws");
        let response = request.send().await.map_err(|e| AppMeshError::RequestFailed {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: e.to_string(),
        })?;

        if !response.status().is_success() {
            let status = response.status();
            let message = response.text().await.unwrap_or_default();
            return Err(AppMeshError::RequestFailed {
                status,
                message: if message.is_empty() { "Upload request failed".into() } else { message },
            });
        }
        Ok(())
    }

    /// Run an application asynchronously and return the standard [`AppRun`] handle.
    pub async fn run_app_nowait(
        self: &Arc<Self>,
        app: &Application,
        max_time: i32,
        lifecycle: i32,
    ) -> Result<AppRun, AppMeshError> {
        self.client.run_app_nowait(app, max_time, lifecycle).await
    }

    /// Run an application and wait for completion using subscribe.
    /// The app runs first, then subscribe + a one-shot output backfill covers
    /// anything emitted before the subscription took effect (see wait_subscribe.rs).
    ///
    /// Returns:
    ///   `Ok((run, Some(code)))` -- process exited (code may be negative for signal kills)
    ///   `Ok((run, None))`       -- caller-side timeout
    ///   `Err(AppMeshError::AppRemoved)`            -- app removed before EXIT observed
    ///   `Err(AppMeshError::TransportDisconnected)` -- transport failure
    pub async fn run_and_wait(
        &self,
        app: &Application,
        max_time: i32,
        lifecycle: i32,
        stdout_handler: OutputHandler,
        timeout: i32,
    ) -> Result<(AppRun, Option<i32>), AppMeshError> {
        crate::wait_subscribe::run_and_wait_subscribe(&self.client, app, max_time, lifecycle, stdout_handler, timeout).await
    }

    /// Subscribe-based wait for an async run (WSS override).
    ///
    /// Returns:
    ///   `Ok(Some(code))` -- process exited (code may be negative for signal kills)
    ///   `Ok(None)`       -- caller-side timeout
    ///   `Err(AppMeshError::AppRemoved)`            -- app removed before EXIT observed
    ///   `Err(AppMeshError::TransportDisconnected)` -- demuxer disconnected (transport failure)
    pub async fn wait_for_run(
        &self,
        run: &AppRun,
        stdout_handler: OutputHandler,
        timeout: i32,
    ) -> Result<Option<i32>, AppMeshError> {
        self.client.wait_for_run(run, stdout_handler, timeout).await
    }

    /// Push a fresh provider-managed bearer, then read the token the SSE side
    /// channel needs (the daemon rejects tokenless streams with 401).
    async fn sse_token(&self) -> Result<String, AppMeshError> {
        self.client.prepare_bearer().await?;
        self.client.get_access_token().ok_or_else(|| AppMeshError::RequestFailed {
            status: StatusCode::UNAUTHORIZED,
            message: "Streaming requires a bearer token".into(),
        })
    }

    /// Stream an application's stdout over the REST side channel (SSE cannot
    /// ride the WebSocket control channel); see [`AppMeshClient::follow_output`].
    /// With a forward target set the stream is served by that node: the side
    /// channel dials the agent REST listener with `X-Target-Host`.
    pub async fn follow_output(
        &self,
        app_name: &str,
        stdout_position: i64,
        process_uuid: &str,
        follow: bool,
        timeout: i32,
    ) -> Result<SseStream, AppMeshError> {
        let path = format!("/appmesh/apps/{}/output/stream", encode_path_segment(app_name));
        let query = AppMeshClient::output_stream_query(stdout_position, process_uuid, follow, timeout);
        let resp = self.open_stream(Method::GET, &path, Some(&query), None).await?;
        Ok(SseStream::new(SseKind::Output, resp))
    }

    /// Open an SSE request on the side channel, forwarded to the client's target when one is set.
    async fn open_stream(
        &self,
        method: Method,
        path: &str,
        query: Option<&HashMap<String, String>>,
        body: Option<&[u8]>,
    ) -> Result<reqwest::Response, AppMeshError> {
        let signer = self.signer.read().unwrap_or_else(|e| e.into_inner()).clone();
        let namespace = self.client.get_namespace();
        open_sse_side_channel(
            &self.rest_client,
            &self.rest_base_url,
            Some(self.agent_base_url.as_str()),
            self.client.get_forward_to().as_deref(),
            &self.sse_token().await?,
            signer.as_ref(),
            HTTP_USER_AGENT_WSS,
            namespace.as_deref(),
            method,
            path,
            query,
            body,
        )
        .await
    }

    /// Streaming task RPC over the REST side channel; see [`AppMeshClient::run_task_stream`].
    /// With a forward target set the task runs on that node.
    pub async fn run_task_stream(
        &self,
        app_name: &str,
        payload: serde_json::Value,
        timeout: i32,
    ) -> Result<SseStream, AppMeshError> {
        let timeout = if timeout <= 0 { 300 } else { timeout };
        let path = format!("/appmesh/apps/{}/task/stream", encode_path_segment(app_name));
        let query = AppMeshClient::task_stream_query(timeout);
        let body = task_body_bytes(payload)?;
        let resp = self.open_stream(Method::POST, &path, Some(&query), Some(&body)).await?;
        Ok(SseStream::new(SseKind::Task, resp))
    }

    /// One-shot run + stdout stream over the REST side channel; see [`AppMeshClient::run_app_stream`].
    /// The temporary app is always deleted when the stream terminates or is dropped.
    pub async fn run_app_stream(
        self: &Arc<Self>,
        app: &Application,
        max_time: i32,
        lifecycle: i32,
    ) -> Result<RunStream, AppMeshError> {
        let run = self.run_app_nowait(app, max_time, lifecycle).await?;
        let stream = self.follow_output(&run.app_name, 0, &run.proc_uid, true, max_time.max(lifecycle)).await?;
        Ok(RunStream::new(stream, Arc::clone(&self.client), run.app_name))
    }
}

/// NOTE: Deref gives ergonomic access to the shared [`AppMeshClient`] API.
/// Inherent methods here (e.g. `wait_for_run`) shadow same-named deref-target
/// methods, but both resolve to the same subscribe-based wait semantics.
impl std::ops::Deref for AppMeshClientWSS {
    type Target = AppMeshClient;
    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl Drop for AppMeshClientWSS {
    fn drop(&mut self) {
        self.close();
    }
}

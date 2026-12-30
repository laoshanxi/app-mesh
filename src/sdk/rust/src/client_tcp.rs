
use async_trait::async_trait;
use bytes::Bytes;
use reqwest::{Method, StatusCode};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use uuid::Uuid;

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
use crate::tcp_transport::{ReceivePoll, TCPTransport};
use crate::tls_config::ClientCert;
use crate::wire_messages::{RequestMessage, ResponseMessage};

pub type Result<T> = std::result::Result<T, AppMeshError>;

/// Adapts the synchronous `TCPTransport` to the async `MessageReader` trait.
///
/// Each `read_message` call acquires the lock, reads one framed message, and
/// releases the lock so other operations (send) can proceed.
struct TCPMessageReader {
    transport: Arc<Mutex<TCPTransport>>,
}

#[async_trait]
impl MessageReader for TCPMessageReader {
    async fn read_message(&self) -> Result<Option<Vec<u8>>> {
        loop {
            // Bound each blocking TLS read so the transport mutex is released regularly and
            // the writer can interleave sends; TCPTransport retains any partial frame.
            let transport = Arc::clone(&self.transport);
            let polled = tokio::task::spawn_blocking(move || {
                let mut t = transport.lock().unwrap_or_else(|e| e.into_inner());
                t.poll_message(std::time::Duration::from_millis(50)).map_err(AppMeshError::from)
            })
            .await
            .map_err(|e| AppMeshError::ConnectionError(format!("reader task panicked: {}", e)))??;

            match polled {
                ReceivePoll::Message(data) => return Ok(Some(data)),
                ReceivePoll::Closed => return Ok(None),
                ReceivePoll::Pending => tokio::task::yield_now().await,
            }
        }
    }
}

/// TCP-based requester implementation
pub struct TCPRequester {
    tcp_transport: Arc<Mutex<TCPTransport>>,
    token: Arc<Mutex<Option<String>>>,
    forward_to: Arc<Mutex<Option<String>>>,
    demuxer: Mutex<Option<Arc<MessageDemuxer>>>,
    /// Direct reads started before the demuxer upgrade; `enable_demuxer` waits
    /// for these to drain so its reader cannot consume an in-flight response.
    in_flight_direct_reads: Mutex<usize>,
    direct_reads_drained: Condvar,
    signer: std::sync::RwLock<Option<RequestSigner>>,
}

impl TCPRequester {
    /// Create TCPRequester with shared transport (used internally by AppMeshClientTCP)
    pub fn with_shared_transport(tcp_transport: Arc<Mutex<TCPTransport>>) -> Self {
        Self {
            tcp_transport,
            token: Arc::new(Mutex::new(None)),
            forward_to: Arc::new(Mutex::new(None)),
            demuxer: Mutex::new(None),
            in_flight_direct_reads: Mutex::new(0),
            direct_reads_drained: Condvar::new(),
            signer: std::sync::RwLock::new(None),
        }
    }

    pub fn set_token(&self, token: Option<String>) {
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = token;
    }

    pub fn get_access_token(&self) -> Option<String> {
        self.token.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn read_response_direct(&self) -> Result<ResponseMessage> {
        let mut transport = self.tcp_transport.lock().unwrap_or_else(|e| e.into_inner());

        let resp_data = match transport.receive_message() {
            Ok(Some(data)) if !data.is_empty() => data,
            Ok(_) => {
                transport.close();
                return Err(AppMeshError::ConnectionError("Socket connection broken".into()));
            }
            // A receive error (framing/IO) leaves the stream desynchronized; close
            // so the next request reconnects instead of writing into a garbage stream.
            Err(e) => {
                transport.close();
                return Err(e.into());
            }
        };

        ResponseMessage::deserialize(&resp_data).map_err(|e| AppMeshError::SerializationError(e.to_string()))
    }

    /// Record a direct read finishing and wake a demuxer upgrade waiting on it.
    fn direct_read_finished(&self) {
        let mut in_flight = self.in_flight_direct_reads.lock().unwrap_or_else(|e| e.into_inner());
        *in_flight -= 1;
        self.direct_reads_drained.notify_one();
    }
}

#[async_trait]
impl Requester for TCPRequester {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: Option<HashMap<String, String>>,
        query: Option<HashMap<String, String>>,
        fail_on_error: bool,
    ) -> Result<http::Response<Bytes>> {
        let req_uuid = Uuid::new_v4().to_string();

        // Register the pending request BEFORE sending so the demuxer read loop
        // cannot drop the response before a receiver exists.
        let active_demuxer = {
            let guard = self.demuxer.lock().unwrap_or_else(|e| e.into_inner());
            let active = guard.as_ref().filter(|d| d.is_running()).cloned();
            if active.is_none() {
                // Count the roundtrip while the upgrade decision is still open:
                // enable_demuxer drains this before spawning its reader.
                *self.in_flight_direct_reads.lock().unwrap_or_else(|e| e.into_inner()) += 1;
            }
            active
        };
        let rx = match &active_demuxer {
            Some(demuxer) => Some(demuxer.register_request(&req_uuid).await),
            None => None,
        };

        // Build the request message and send it while holding the transport lock.
        let send_result: Result<()> = (|| {
            let mut transport = self.tcp_transport.lock().unwrap_or_else(|e| e.into_inner());

            if !transport.connected() {
                transport.connect()?;
            }

            let mut req = RequestMessage::new();
            req.uuid = req_uuid.clone();
            req.http_method = method.to_string();
            req.request_uri = path.to_string();
            req.client_addr = hostname::get().ok().and_then(|h| h.into_string().ok()).unwrap_or_else(|| "unknown".into());
            req.headers.insert(HTTP_HEADER_KEY_USER_AGENT.into(), HTTP_USER_AGENT_TCP.into());

            if let Some(token) = self.get_access_token() {
                req.headers.insert(HTTP_HEADER_JWT_AUTHORIZATION.into(), format!("{}{}", HTTP_HEADER_AUTH_BEARER, token));
            }
            if let Some(target) = self.forward_to.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                req.headers.insert(HTTP_HEADER_KEY_FORWARDING_HOST.into(), target);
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
            if let Err(e) = transport.send_message(&data) {
                // A failed write leaves the stream unusable; drop it so the
                // next request reconnects instead of writing into a dead socket.
                transport.close();
                return Err(e.into());
            }

            Ok(())
        })();

        match send_result {
            Ok(()) => {}
            Err(e) => {
                if let Some(ref demuxer) = active_demuxer {
                    demuxer.unregister_request(&req_uuid).await;
                } else {
                    self.direct_read_finished();
                }
                return Err(e);
            }
        }

        let resp = if let Some(rx) = rx {
            match rx.await {
                Ok(resp) => resp,
                Err(_) => {
                    self.tcp_transport.lock().unwrap_or_else(|e| e.into_inner()).close();
                    return Err(AppMeshError::ConnectionError("Connection closed while waiting for response".into()));
                }
            }
        } else {
            let resp = self.read_response_direct();
            self.direct_read_finished();
            resp?
        };

        let status = StatusCode::from_u16(resp.http_status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

        if fail_on_error && status != StatusCode::PRECONDITION_REQUIRED && !status.is_success() {
            return Err(AppMeshError::RequestFailed { status, message: String::from_utf8_lossy(&resp.body).to_string() });
        }

        resp.into_http_response()
    }

    fn handle_token_update(&self, token: Option<String>) {
        self.set_token(token);
    }

    fn set_request_signer(&self, signer: Option<RequestSigner>) {
        *self.signer.write().unwrap_or_else(|e| e.into_inner()) = signer;
    }

    fn request_signer(&self) -> Option<RequestSigner> {
        self.signer.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_forward_to(&self, url: Option<String>) {
        *self.forward_to.lock().unwrap_or_else(|e| e.into_inner()) = url;
    }

    fn get_forward_to(&self) -> Option<String> {
        self.forward_to.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn get_access_token(&self) -> Option<String> {
        self.token.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn close(&self) {
        if let Some(ref d) = *self.demuxer.lock().unwrap_or_else(|e| e.into_inner()) {
            d.stop();
        }
        self.tcp_transport.lock().unwrap_or_else(|e| e.into_inner()).close();
    }

    async fn enable_demuxer(&self) -> Result<()> {
        {
            let mut transport = self.tcp_transport.lock().unwrap_or_else(|e| e.into_inner());
            if !transport.connected() {
                transport.connect()?;
            }
        }
        let mut guard = self.demuxer.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().map(|d| d.is_running()).unwrap_or(false) {
            return Ok(());
        }
        // Hold the demuxer guard while draining: direct reads register under it,
        // so none can start (and be stolen) after this wait succeeds.
        let mut in_flight = self.in_flight_direct_reads.lock().unwrap_or_else(|e| e.into_inner());
        while *in_flight > 0 {
            in_flight = self.direct_reads_drained.wait(in_flight).unwrap_or_else(|e| e.into_inner());
        }
        let demuxer = Arc::new(MessageDemuxer::new());
        let reader = Arc::new(TCPMessageReader { transport: Arc::clone(&self.tcp_transport) });
        demuxer.start(reader);
        *guard = Some(demuxer);
        Ok(())
    }

    fn get_demuxer(&self) -> Option<Arc<MessageDemuxer>> {
        self.demuxer.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn supports_demuxer(&self) -> bool {
        true
    }
}

struct EphemeralTransfer {
    client: Arc<AppMeshClient>,
    transport: Arc<Mutex<TCPTransport>>,
}

impl Drop for EphemeralTransfer {
    fn drop(&mut self) {
        self.transport.lock().unwrap_or_else(|e| e.into_inner()).close();
    }
}

/// TCP-based AppMesh client.
///
/// This transport reuses the standard [`AppMeshClient`] API for control requests and switches to
/// raw TCP streaming only for large file transfer payloads.
pub struct AppMeshClientTCP {
    client: Arc<AppMeshClient>,
    tcp_transport: Arc<Mutex<TCPTransport>>,
    /// Direct HTTPS connection to the daemon's REST listener for SSE streams
    /// (a framed transport cannot carry a chunked event stream).
    rest_client: reqwest::Client,
    rest_base_url: String,
    /// Agent REST listener on the same host: a forwarded SSE stream dials it with
    /// `X-Target-Host` (the engine listener answers that with 400 on stream routes).
    agent_base_url: String,
}

impl AppMeshClientTCP {
    /// Create a TCP transport client. Defaults to `127.0.0.1:6062` with the
    /// SSE side channel on the standard REST port 6063 (the agent REST port 6060 for a
    /// forwarded stream).
    /// An empty or whitespace-only `ssl_verify` path counts as unset (auto
    /// discovery); use [`crate::ClientBuilderTCP`]'s explicit
    /// `danger_accept_invalid_certs(true)` to disable verification.
    pub fn new(
        tcp_address: Option<(String, u16)>,
        ssl_verify: Option<String>,
        ssl_client_cert: Option<(String, String)>,
    ) -> Result<Arc<Self>> {
        let verify = crate::tls_config::resolve_ssl_verify(ssl_verify)?;
        Self::new_with_verify(tcp_address, verify, ssl_client_cert, false, None, None)
    }

    /// Create a TCP transport client with an explicit `SslVerify` mode (used by the
    /// builder so insecure mode is an explicit flag, never an empty-string sentinel).
    /// `plain` selects the TLS-at-gateway shape: a plaintext TCP connection.
    /// `rest_port` overrides the SSE side channel's REST port (default 6063) for shifted-port daemons;
    /// `agent_port` overrides the agent REST port (default 6060) a forwarded stream dials.
    pub(crate) fn new_with_verify(
        tcp_address: Option<(String, u16)>,
        verify: crate::tls_config::SslVerify,
        ssl_client_cert: Option<(String, String)>,
        plain: bool,
        rest_port: Option<u16>,
        agent_port: Option<u16>,
    ) -> Result<Arc<Self>> {
        let tcp_address = tcp_address.unwrap_or_else(|| (DEFAULT_TCP_HOST.to_string(), DEFAULT_TCP_PORT));
        let client_cert = ssl_client_cert.clone().map(|(cert, key)| ClientCert::Pair(cert, key));

        let tcp_transport = Arc::new(Mutex::new(TCPTransport::new(tcp_address.clone(), verify.clone(), client_cert, plain)));
        let tcp_requester = TCPRequester::with_shared_transport(Arc::clone(&tcp_transport));
        let url = format!("tcp://{}:{}", tcp_address.0, tcp_address.1);
        let client = AppMeshClient::with_requester(Box::new(tcp_requester), url);

        let (rest_client, rest_base_url, agent_base_url) =
            build_sse_side_channel(&tcp_address.0, rest_port, agent_port, &verify, ssl_client_cert, plain)?;

        Ok(Arc::new(Self { client, tcp_transport, rest_client, rest_base_url, agent_base_url }))
    }

    /// Get the underlying generic client for shared auth/app/task APIs.
    pub fn client(&self) -> &Arc<AppMeshClient> {
        &self.client
    }

    fn open_ephemeral_transfer(&self) -> EphemeralTransfer {
        let cloned = self.tcp_transport.lock().unwrap_or_else(|e| e.into_inner()).clone_disconnected();
        let transport = Arc::new(Mutex::new(cloned));
        let requester = TCPRequester::with_shared_transport(Arc::clone(&transport));
        requester.set_token(self.client.get_access_token());
        requester.set_forward_to(self.client.get_forward_to());
        requester.set_request_signer(self.client.req.request_signer());
        let client = AppMeshClient::with_requester(Box::new(requester), String::new());
        client.set_token_provider(self.client.get_token_provider());
        EphemeralTransfer { client, transport }
    }

    /// Download a file using the TCP file-socket side channel.
    ///
    /// When `preserve_permissions` is true, returned POSIX metadata is applied locally best-effort.
    ///
    /// An empty `local_file` defaults to the basename of `remote_file`.
    pub async fn download_file(&self, remote_file: &str, local_file: &str, preserve_permissions: bool) -> Result<()> {
        let local_file = if local_file.is_empty() {
            Path::new(remote_file).file_name().and_then(|n| n.to_str()).unwrap_or(remote_file)
        } else {
            local_file
        };
        let mut headers = HashMap::new();
        // Encode: the daemon percent-decodes X-File-Path once, so a raw %2F/%2E would resolve elsewhere.
        headers.insert(HTTP_HEADER_KEY_X_FILE_PATH.into(), encode_file_path(remote_file));
        headers.insert(HTTP_HEADER_KEY_X_RECV_FILE_SOCKET.into(), "true".into());

        let ephemeral = if self.client.demuxer_running() { Some(self.open_ephemeral_transfer()) } else { None };
        let req_client = ephemeral.as_ref().map(|e| &e.client).unwrap_or(&self.client);
        let data_transport = ephemeral.as_ref().map(|e| &e.transport).unwrap_or(&self.tcp_transport);

        let resp = req_client.raw_request(Method::GET, "/appmesh/files", None, Some(headers), None, true).await?;
        if let Some(ep) = ephemeral.as_ref() {
            if let Some(tok) = ep.client.get_access_token() {
                self.client.req.handle_token_update(Some(tok));
            }
        }

        if !resp.headers().contains_key(HTTP_HEADER_KEY_X_RECV_FILE_SOCKET) {
            return Err(AppMeshError::RequestFailed {
                status: resp.status(),
                message: format!(
                    "Server did not respond with socket transfer option: {}",
                    HTTP_HEADER_KEY_X_RECV_FILE_SOCKET
                ),
            });
        }

        let local_path = Path::new(local_file);
        let mut file = File::create(local_path)?;

        let mut transport = data_transport.lock().unwrap_or_else(|e| e.into_inner());

        loop {
            match transport.receive_message()? {
                Some(data) if data.is_empty() => break,
                Some(data) => file.write_all(&data)?,
                None => break,
            }
        }
        file.flush()?;

        if preserve_permissions {
            let _ = AppMeshClient::apply_file_attributes(local_path, resp.headers());
        }
        Ok(())
    }

    /// Delete a remote file. The same path validation as upload/download applies
    /// on the daemon; a missing file fails with 404.
    pub async fn delete_file(&self, remote_file: &str) -> Result<()> {
        let mut headers = HashMap::new();
        headers.insert(HTTP_HEADER_KEY_X_FILE_PATH.into(), encode_file_path(remote_file));
        self.client.raw_request(Method::DELETE, "/appmesh/files", None, Some(headers), None, true).await?;
        Ok(())
    }

    /// Upload a file using the TCP file-socket side channel.
    ///
    /// When `preserve_permissions` is true, local POSIX metadata is sent so the server can
    /// recreate permissions/ownership when supported.
    ///
    /// An empty `remote_file` defaults to the local file's basename.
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
            return Err(AppMeshError::FileNotFound(local_file.to_string()));
        }

        let mut headers = HashMap::new();
        headers.insert(HTTP_HEADER_KEY_X_FILE_PATH.into(), encode_file_path(remote_file));
        headers.insert(HTTP_HEADER_CONTENT_TYPE.into(), "application/octet-stream".into());
        headers.insert(HTTP_HEADER_KEY_X_SEND_FILE_SOCKET.into(), "true".into());
        headers.insert("X-File-Upload-Ack".into(), "true".into());
        if overwrite {
            headers.insert(HTTP_HEADER_KEY_X_FILE_OVERWRITE.into(), "true".into());
        }
        if preserve_permissions {
            AppMeshClient::get_file_attributes(local_path, &mut headers);
        }

        let ephemeral = if self.client.demuxer_running() { Some(self.open_ephemeral_transfer()) } else { None };
        let req_client = ephemeral.as_ref().map(|e| &e.client).unwrap_or(&self.client);
        let data_transport = ephemeral.as_ref().map(|e| &e.transport).unwrap_or(&self.tcp_transport);

        let resp = req_client.raw_request(Method::POST, "/appmesh/files", None, Some(headers), None, true).await?;
        if let Some(ep) = ephemeral.as_ref() {
            if let Some(tok) = ep.client.get_access_token() {
                self.client.req.handle_token_update(Some(tok));
            }
        }

        if !resp.headers().contains_key(HTTP_HEADER_KEY_X_SEND_FILE_SOCKET) {
            return Err(AppMeshError::RequestFailed {
                status: resp.status(),
                message: format!(
                    "Server did not respond with socket transfer option: {}",
                    HTTP_HEADER_KEY_X_SEND_FILE_SOCKET
                ),
            });
        }

        let mut file = File::open(local_path)?;
        let mut buffer = vec![0u8; TCP_BLOCK_SIZE];

        let mut transport = data_transport.lock().unwrap_or_else(|e| e.into_inner());

        loop {
            match file.read(&mut buffer)? {
                0 => {
                    transport.send_message(&[])?;
                    break;
                }
                n => {
                    transport.send_message(&buffer[..n])?;
                }
            }
        }

        if resp
            .headers()
            .get("X-File-Upload-Ack")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        {
            let ack_bytes = transport.receive_message()?.ok_or_else(|| AppMeshError::RequestFailed {
                status: StatusCode::BAD_GATEWAY,
                message: "Upload commit acknowledgment failed: connection closed".into(),
            })?;
            let ack = ResponseMessage::deserialize(&ack_bytes).map_err(|e| AppMeshError::RequestFailed {
                status: StatusCode::BAD_GATEWAY,
                message: format!("Failed to decode upload acknowledgment: {}", e),
            })?;
            if ack.http_status != 200 {
                let status = StatusCode::from_u16(ack.http_status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                let message = String::from_utf8_lossy(&ack.body).into_owned();
                return Err(AppMeshError::RequestFailed { status, message });
            }
        }
        Ok(())
    }

    /// Run an application asynchronously and return the standard [`AppRun`] handle.
    pub async fn run_app_nowait(self: &Arc<Self>, app: &Application, max_time: i32, lifecycle: i32) -> Result<AppRun> {
        self.client.run_app_nowait(app, max_time, lifecycle).await
    }

    /// Subscribe-based wait for an async run (TCP override).
    ///
    /// Returns:
    ///   `Ok(Some(code))` -- process exited (code may be negative for signal kills)
    ///   `Ok(None)`       -- caller-side timeout
    ///   `Err(AppMeshError::AppRemoved)`            -- REMOVED before EXIT observed
    ///   `Err(AppMeshError::TransportDisconnected)` -- demuxer disconnected (transport failure)
    pub async fn wait_for_run(&self, run: &AppRun, stdout_handler: OutputHandler, timeout: i32) -> Result<Option<i32>> {
        self.client.wait_for_run(run, stdout_handler, timeout).await
    }

    /// Push a fresh provider-managed bearer, then read the token the SSE side
    /// channel needs (the daemon rejects tokenless streams with 401).
    async fn sse_token(&self) -> Result<String> {
        self.client.prepare_bearer().await?;
        self.client.get_access_token().ok_or_else(|| AppMeshError::RequestFailed {
            status: StatusCode::UNAUTHORIZED,
            message: "Streaming requires a bearer token".into(),
        })
    }

    /// Stream an application's stdout over the REST side channel (SSE cannot
    /// ride the framed TCP transport); see [`AppMeshClient::follow_output`].
    /// With a forward target set the stream is served by that node: the side
    /// channel dials the agent REST listener with `X-Target-Host`.
    pub async fn follow_output(
        &self,
        app_name: &str,
        stdout_position: i64,
        process_uuid: &str,
        follow: bool,
        timeout: i32,
    ) -> Result<SseStream> {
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
    ) -> Result<reqwest::Response> {
        let namespace = self.client.get_namespace();
        open_sse_side_channel(
            &self.rest_client,
            &self.rest_base_url,
            Some(self.agent_base_url.as_str()),
            self.client.get_forward_to().as_deref(),
            &self.sse_token().await?,
            self.client.req.request_signer().as_ref(),
            HTTP_USER_AGENT_TCP,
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
    pub async fn run_task_stream(&self, app_name: &str, payload: Value, timeout: i32) -> Result<SseStream> {
        let timeout = if timeout <= 0 { 300 } else { timeout };
        let path = format!("/appmesh/apps/{}/task/stream", encode_path_segment(app_name));
        let query = AppMeshClient::task_stream_query(timeout);
        let body = task_body_bytes(payload)?;
        self.open_stream(Method::POST, &path, Some(&query), Some(&body))
            .await
            .map(|resp| SseStream::new(SseKind::Task, resp))
    }

    /// One-shot run + stdout stream over the REST side channel; see [`AppMeshClient::run_app_stream`].
    /// The temporary app is always deleted when the stream terminates or is dropped.
    pub async fn run_app_stream(self: &Arc<Self>, app: &Application, max_time: i32, lifecycle: i32) -> Result<RunStream> {
        let run = self.run_app_nowait(app, max_time, lifecycle).await?;
        let stream = self.follow_output(&run.app_name, 0, &run.proc_uid, true, max_time.max(lifecycle)).await?;
        Ok(RunStream::new(stream, Arc::clone(&self.client), run.app_name))
    }
}

/// NOTE: Deref gives ergonomic access to the shared [`AppMeshClient`] API.
/// Inherent methods here (e.g. `wait_for_run`) shadow same-named deref-target
/// methods, but both resolve to the same subscribe-based wait semantics.
impl std::ops::Deref for AppMeshClientTCP {
    type Target = AppMeshClient;
    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl Drop for AppMeshClientTCP {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClientBuilderTCP;
    use crate::tls_config::SslVerify;
    use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MAGIC: u32 = 0x07C707F8;

    fn read_frame(stream: &mut std::net::TcpStream) -> std::io::Result<Option<Vec<u8>>> {
        let magic = match stream.read_u32::<BigEndian>() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        };
        assert_eq!(magic, MAGIC);
        let len = stream.read_u32::<BigEndian>()? as usize;
        let mut buf = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut buf)?;
        }
        Ok(Some(buf))
    }

    fn write_frame(stream: &mut std::net::TcpStream, data: &[u8]) -> std::io::Result<()> {
        stream.write_u32::<BigEndian>(MAGIC)?;
        stream.write_u32::<BigEndian>(data.len() as u32)?;
        if !data.is_empty() {
            stream.write_all(data)?;
        }
        stream.flush()
    }

    #[tokio::test]
    async fn file_transfer_and_delete_succeed_while_demuxer_active() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns = Arc::new(AtomicUsize::new(0));
        let uploaded = Arc::new(Mutex::new(Vec::<u8>::new()));
        let seen_headers = Arc::new(Mutex::new(Vec::<HashMap<String, String>>::new()));
        let (upload_tx, upload_rx) = tokio::sync::oneshot::channel::<()>();
        let upload_tx = Arc::new(Mutex::new(Some(upload_tx)));
        let download_payload = b"rust-ephemeral-download".to_vec();
        let upload_payload = b"rust-ephemeral-upload".to_vec();

        let conns_s = Arc::clone(&conns);
        let uploaded_s = Arc::clone(&uploaded);
        let seen_s = Arc::clone(&seen_headers);
        let dl_s = download_payload.clone();
        let tx_s = Arc::clone(&upload_tx);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                conns_s.fetch_add(1, Ordering::SeqCst);
                let uploaded_c = Arc::clone(&uploaded_s);
                let seen_c = Arc::clone(&seen_s);
                let dl_c = dl_s.clone();
                let tx_c = Arc::clone(&tx_s);
                std::thread::spawn(move || {
                    let mut stream = stream;
                    while let Ok(Some(frame)) = read_frame(&mut stream) {
                        if frame.is_empty() {
                            break;
                        }
                        let req: RequestMessage = rmp_serde::from_slice(&frame).unwrap();
                        let mut resp = ResponseMessage {
                            uuid: req.uuid.clone(),
                            request_uri: req.request_uri.clone(),
                            http_status: 200,
                            body_msg_type: "application/json".into(),
                            body: Vec::new(),
                            headers: HashMap::new(),
                        };
                        match (req.http_method.as_str(), req.request_uri.as_str()) {
                            ("POST", "/appmesh/apps/subscribe") => {
                                resp.body = br#"{"subscription_id":"sub-1","app_name":"*","events":["START"]}"#.to_vec();
                                let buf = rmp_serde::to_vec_named(&resp).unwrap();
                                let _ = write_frame(&mut stream, &buf);
                            }
                            ("DELETE", "/appmesh/files") => {
                                let buf = rmp_serde::to_vec_named(&resp).unwrap();
                                let _ = write_frame(&mut stream, &buf);
                            }
                            ("GET", "/appmesh/files") => {
                                seen_c.lock().unwrap().push(req.headers);
                                resp.headers.insert(HTTP_HEADER_KEY_X_RECV_FILE_SOCKET.into(), "true".into());
                                let buf = rmp_serde::to_vec_named(&resp).unwrap();
                                let _ = write_frame(&mut stream, &buf);
                                let _ = write_frame(&mut stream, &dl_c);
                                let _ = write_frame(&mut stream, &[]);
                                return;
                            }
                            ("POST", "/appmesh/files") => {
                                seen_c.lock().unwrap().push(req.headers);
                                resp.headers.insert(HTTP_HEADER_KEY_X_SEND_FILE_SOCKET.into(), "true".into());
                                let buf = rmp_serde::to_vec_named(&resp).unwrap();
                                let _ = write_frame(&mut stream, &buf);
                                let mut rec = Vec::new();
                                while let Ok(Some(chunk)) = read_frame(&mut stream) {
                                    if chunk.is_empty() {
                                        break;
                                    }
                                    rec.extend_from_slice(&chunk);
                                }
                                *uploaded_c.lock().unwrap() = rec;
                                if let Some(tx) = tx_c.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                return;
                            }
                            _ => return,
                        }
                    }
                });
            }
        });

        let client = ClientBuilderTCP::new().address("127.0.0.1", port).plain_transport(true).build().unwrap();
        client.client().set_token("ephemeral-rust-tok");
        client.set_forward_to(Some("10.0.0.2:6062".into()));

        client.subscribe("*", Some(&["START"]), None).await.unwrap();
        assert!(client.demuxer_running());

        client.delete_file("/remote/old").await.unwrap();

        let dir = std::env::temp_dir().join(format!("appmesh_rust_r4_15_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dl_path = dir.join("dl.bin");
        let ul_path = dir.join("ul.bin");
        std::fs::write(&ul_path, &upload_payload).unwrap();

        client.download_file("/remote/file", dl_path.to_str().unwrap(), false).await.unwrap();
        assert_eq!(std::fs::read(&dl_path).unwrap(), download_payload);

        client.upload_file(ul_path.to_str().unwrap(), "/remote/up", false).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), upload_rx).await.unwrap().unwrap();
        assert_eq!(*uploaded.lock().unwrap(), upload_payload);

        let headers = seen_headers.lock().unwrap();
        assert_eq!(headers.len(), 2);
        for h in headers.iter() {
            assert_eq!(h.get(HTTP_HEADER_JWT_AUTHORIZATION).map(String::as_str), Some("Bearer ephemeral-rust-tok"));
            assert_eq!(h.get(HTTP_HEADER_KEY_FORWARDING_HOST).map(String::as_str), Some("10.0.0.2:6062"));
        }
        assert!(client.demuxer_running());
        assert_eq!(conns.load(Ordering::SeqCst), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Multi-thread runtime: the upgrade interleaves with a legacy roundtrip the
    // way it does in production tasks, which a current-thread test cannot do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enable_demuxer_waits_for_in_flight_direct_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // Hold the connection open; no responses are needed.
            let _conn = listener.accept();
        });

        let mut transport = TCPTransport::new(("127.0.0.1".to_string(), port), SslVerify::True, None, true);
        transport.connect().unwrap();
        let requester = Arc::new(TCPRequester::with_shared_transport(Arc::new(Mutex::new(transport))));

        // Simulate a legacy roundtrip mid-flight: the upgrade must park until
        // the slot drains instead of spawning a reader that steals the response.
        *requester.in_flight_direct_reads.lock().unwrap() = 1;
        let enable = tokio::spawn({
            let requester = Arc::clone(&requester);
            async move { requester.enable_demuxer().await }
        });

        // Parked enable holds the demuxer guard while waiting on the condvar.
        let mut parked = false;
        for _ in 0..1000 {
            if requester.demuxer.try_lock().is_err() {
                parked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // Release the drain slot before asserting: a failing assert must not
        // leave the runtime shutdown blocked on the parked enable task.
        *requester.in_flight_direct_reads.lock().unwrap() = 0;
        requester.direct_reads_drained.notify_one();

        assert!(parked, "enable_demuxer did not reach the drain wait");
        tokio::time::timeout(std::time::Duration::from_secs(2), enable).await.unwrap().unwrap().unwrap();
        assert!(requester.get_demuxer().map(|d| d.is_running()).unwrap_or(false));
    }
}

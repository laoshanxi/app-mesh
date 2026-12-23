// src/common/lwsservice/WebSocketService.cpp
#include <algorithm>
#include <cctype>
#include <cstring>
#include <deque>
#include <memory>
#include <sstream>

#include <grp.h>
#include <pwd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <libwebsockets.h>

#include "../../daemon/Configuration.h"
#include "../../daemon/rest/Data.h"
#include "../../daemon/rest/EventDispatcher.h"
#include "../../daemon/rest/FileTransferHandler.h"
#include "../../daemon/rest/HttpRequest.h"
#include "../../daemon/rest/SseSink.h"
#include "../../daemon/rest/Worker.h"
#include "../../daemon/security/Security.h"
#include "../../daemon/security/UploadTicket.h"
#include "../Utility.h"
#include "SseStream.h"
#include "WebSocketService.h"

constexpr int LWS_RX_BUFFER_SIZE = 8192;

// Cap on SSE frames buffered before the peer drains them: a client that never
// reads must not pin worker memory. Overflow kills the connection.
constexpr size_t MAX_SSE_PENDING_BYTES = 1024 * 1024;

// Read-write quantum of the fd-backed file download response.
constexpr size_t DOWNLOAD_CHUNK_SIZE = 32 * 1024;

// Per-HTTP-connection state; lives in opaque_user_data (standard RAII).
struct HttpSessionData
{
    std::unique_ptr<FileUploadInfo> upload_info;
    std::unique_ptr<FdFileStream> download_stream;
    uint64_t download_remaining = 0;
    // Front-end identity cached at bind: at close the socket is already torn
    // down, so the peer address cannot be recovered from the wsi anymore.
    std::string connection_id;
    std::unique_ptr<Request> http_request;
    std::string http_response_data; // consumed in HTTP_WRITEABLE phase 1
    uint64_t req_id = 0;
    bool http_pending = false;
    bool headers_sent = false;
    std::vector<uint8_t> response_body;
    // SSE stream mode (a /task/stream or /output/stream request): frames queue
    // here and drain as chunked HTTP writes, one per WRITEABLE callback.
    bool sse_request = false;
    bool sse_close_requested = false;
    size_t sse_pending_bytes = 0;
    std::shared_ptr<SseSink> sse_sink;
    std::deque<std::string> sse_pending;

    HttpSessionData() = default;
    ~HttpSessionData() { cleanup(); }

    HttpSessionData(const HttpSessionData &) = delete;
    HttpSessionData &operator=(const HttpSessionData &) = delete;

    void cleanup()
    {
        // An upload that never committed drops its temp file in the FileUploadInfo dtor.
        upload_info.reset();
        download_stream.reset();
        download_remaining = 0;
        http_request.reset();
        http_pending = false;
        headers_sent = false;
        response_body.clear();
        http_response_data.clear();
        sse_request = false;
        sse_close_requested = false;
        sse_pending_bytes = 0;
        sse_pending.clear();
        // sse_sink: the close callbacks close it for the owner; release here too.
        sse_sink.reset();
    }
};

// HTTP PSS attached to this wsi; nullptr after close.
static inline HttpSessionData *http_pss(struct lws *wsi)
{
    return static_cast<HttpSessionData *>(lws_get_opaque_user_data(wsi));
}

static bool is_loopback_peer(struct lws *wsi)
{
    char address[64] = {};
    lws_get_peer_simple(wsi, address, sizeof(address));
    const std::string peer(address);
    return peer == "::1" || peer == "0:0:0:0:0:0:0:1" ||
           peer.rfind("127.", 0) == 0 || peer.rfind("::ffff:127.", 0) == 0;
}

// The two SSE stream routes the REST layer serves natively over plain HTTP.
static bool is_sse_stream_path(const std::string &path)
{
    return (path.size() >= 12 && path.compare(path.size() - 12, 12, "/task/stream") == 0) ||
           (path.size() >= 14 && path.compare(path.size() - 14, 14, "/output/stream") == 0);
}

// Starts the SSE stream for an accepted stream request: creates the sink bound
// to this wsi, registers it under the marker header the worker-side handler
// resolves across the msgpack boundary, and parks it in the PSS. Must run
// before the request is serialized (the marker rides the request headers) and
// after req_id is assigned (the ABA pair frames carry).
static void attach_sse_stream(struct lws *wsi, HttpSessionData *pss)
{
    auto sink = std::make_shared<SseStream>(wsi, pss->req_id, pss->req_id, Utility::shortID(),
                                            SSE_HEARTBEAT_MILLISECONDS);
    SseStreamRegistry::instance()->emplace(sink, sink->id());
    pss->http_request->headers[HTTP_HEADER_KEY_X_AppMesh_Sse_Stream] = sink->id();
    pss->sse_request = true;
    pss->sse_sink = sink;
    sink->startTimers();
}

// JSON drop-in for lws_return_http_status: the daemon answers errors as
// {"message": ...} application/json, so clients parse one shape everywhere.
static int returnHttpJsonMessage(struct lws *wsi, int status, const nlohmann::json &body)
{
    const auto bodyDump = body.dump();
    // lws_add_http_header_status also appends the enforced best-practice vhost headers
    // (CSP alone is ~200 bytes): 256 could not hold them, and any overflow aborts here.
    unsigned char headers[LWS_PRE + 2048];
    unsigned char *p = headers + LWS_PRE;
    unsigned char *end = headers + sizeof(headers) - 1;

    const std::string contentLength = std::to_string(bodyDump.size());
    static const char contentType[] = "application/json";
    if (lws_add_http_header_status(wsi, status, &p, end) ||
        lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE, (const unsigned char *)contentType,
                                     (int)sizeof(contentType) - 1, &p, end) ||
        lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_LENGTH, (const unsigned char *)contentLength.c_str(),
                                     (int)contentLength.length(), &p, end) ||
        lws_finalize_http_header(wsi, &p, end))
        return -1;

    const int headerLen = lws_ptr_diff(p, headers + LWS_PRE);
    if (lws_write(wsi, headers + LWS_PRE, headerLen, LWS_WRITE_HTTP_HEADERS) != headerLen)
        return -1;

    std::vector<unsigned char> bodyBuf(LWS_PRE + bodyDump.size());
    if (!bodyDump.empty())
        std::memcpy(bodyBuf.data() + LWS_PRE, bodyDump.data(), bodyDump.size());
    if (lws_write(wsi, bodyBuf.data() + LWS_PRE, (int)bodyDump.size(), LWS_WRITE_HTTP_FINAL) < 0)
        return -1;
    return lws_http_transaction_completed(wsi);
}

static int returnHttpJsonError(struct lws *wsi, int status, const std::string &message)
{
    return returnHttpJsonMessage(wsi, status, Utility::text2json(message));
}

// Sanitize filename for the Content-Disposition header (main download face's rule).
static std::string sanitizeFilename(const std::string &filename)
{
    std::string out;
    out.reserve(filename.size());
    for (unsigned char c : filename)
    {
        if ((std::isalnum(c) || c == '.' || c == '-' || c == '_' || c == ' '))
            out.push_back(static_cast<char>(c));
        else
            out.push_back('_');
    }
    return out;
}

// -------------------------------
// Constructor / Destructor
// -------------------------------
WebSocketService::WebSocketService() : m_context(nullptr), m_is_running(false), m_next_request_id(1)
{
}

WebSocketService::~WebSocketService()
{
    stop();
}

WebSocketService *WebSocketService::instance()
{
    static WebSocketService instance;
    return &instance;
}

// -------------------------------
// Session management
// -------------------------------

std::shared_ptr<WSSessionInfo> WebSocketService::getSessionInfo(struct lws *wsi)
{
    if (!wsi)
    {
        return nullptr;
    }

    auto ssnInfo = std::make_shared<WSSessionInfo>();

    // ---- Standard Header Grabber ----
    auto grabToken = [&](lws_token_indexes token) -> std::string
    {
        int len = lws_hdr_total_length(wsi, token);
        if (len <= 0)
        {
            return {};
        }

        // Allocate buffer (len + 1 for null terminator)
        std::vector<char> buf(len + 1);
        int result_len = lws_hdr_copy(wsi, buf.data(), buf.size(), token);

        if (result_len <= 0)
        {
            return {};
        }
        return std::string(buf.data(), result_len);
    };

    // ---- Get Authorization Scheme (e.g., "Bearer" or "Basic") ----
    auto getAuthScheme = [&](size_t maxLen = 64) -> std::string
    {
        // Use fragment index 0 to get the scheme (prefix)
        std::vector<char> buf(maxLen);
        int scheme_len = lws_hdr_copy_fragment(wsi, buf.data(), buf.size(), WSI_TOKEN_HTTP_AUTHORIZATION, 0); // Index 0: Scheme/Prefix
        if (scheme_len <= 0)
        {
            return {};
        }
        // Trim any trailing space that LWS might include after the scheme
        std::string scheme(buf.data(), scheme_len);
        if (!scheme.empty() && scheme.back() == ' ')
        {
            scheme.pop_back();
        }
        return scheme;
    };

    // ---- Custom Header Grabber (MUST be lowercase, Used for non-tokenized headers) ----
    // Reject headers exceeding maxLen instead of silent truncation
    auto grabCustom = [&](std::string name, size_t maxLen = 1024) -> std::string
    {
        // lws requires lowercase header name + colon
        std::transform(name.begin(), name.end(), name.begin(), ::tolower);
        name.push_back(':'); // Add colon to header name

        int header_len = lws_hdr_custom_length(wsi, name.c_str(), name.length());
        if (header_len > 0 && static_cast<size_t>(header_len) > maxLen)
            return {};
        if (header_len > 0)
        {
            std::vector<char> buf(header_len + 1);
            int len = lws_hdr_custom_copy(wsi, buf.data(), buf.size(), name.c_str(), name.length());
            if (len > 0)
            {
                return std::string(buf.data(), len);
            }
        }
        return {};
    };

    // ---- Method + Path (HTTP/1.1 only — h2 ALPN is disabled) ----

    // Check HTTP/1.1 GET
    if (lws_hdr_total_length(wsi, WSI_TOKEN_GET_URI))
    {
        ssnInfo->method = "GET";
        ssnInfo->path = grabToken(WSI_TOKEN_GET_URI);
    }
    // Check HTTP/1.1 POST
    else if (lws_hdr_total_length(wsi, WSI_TOKEN_POST_URI))
    {
        ssnInfo->method = "POST";
        ssnInfo->path = grabToken(WSI_TOKEN_POST_URI);
    }
    // Check HTTP/1.1 PUT
    else if (lws_hdr_total_length(wsi, WSI_TOKEN_PUT_URI))
    {
        ssnInfo->method = "PUT";
        ssnInfo->path = grabToken(WSI_TOKEN_PUT_URI);
    }
    // Check HTTP/1.1 DELETE
    else if (lws_hdr_total_length(wsi, WSI_TOKEN_DELETE_URI))
    {
        ssnInfo->method = "DELETE";
        ssnInfo->path = grabToken(WSI_TOKEN_DELETE_URI);
    }
    // Check HTTP/1.1 OPTIONS
    else if (lws_hdr_total_length(wsi, WSI_TOKEN_OPTIONS_URI))
    {
        ssnInfo->method = "OPTIONS";
        ssnInfo->path = grabToken(WSI_TOKEN_OPTIONS_URI);
    }
    // Check HTTP/1.1 HEAD
    else if (lws_hdr_total_length(wsi, WSI_TOKEN_HEAD_URI))
    {
        ssnInfo->method = "HEAD";
        ssnInfo->path = grabToken(WSI_TOKEN_HEAD_URI);
    }
    // Check HTTP/1.1 PATCH
    else if (lws_hdr_total_length(wsi, WSI_TOKEN_PATCH_URI))
    {
        ssnInfo->method = "PATCH";
        ssnInfo->path = grabToken(WSI_TOKEN_PATCH_URI);
    }

    // ---- Standard headers ----
    ssnInfo->query = grabToken(WSI_TOKEN_HTTP_URI_ARGS);
    ssnInfo->authorization = grabToken(WSI_TOKEN_HTTP_AUTHORIZATION);

    if (!ssnInfo->authorization.empty())
    {
        // Get the scheme (e.g., "Bearer" or "Basic")
        ssnInfo->auth_scheme = getAuthScheme();
        // Some libwebsockets versions expose the authorization value and scheme as
        // separate fragments; normalize to the actual HTTP field value for the shared bearer parser.
        if (!ssnInfo->auth_scheme.empty() && ssnInfo->authorization.find(' ') == std::string::npos)
            ssnInfo->authorization = ssnInfo->auth_scheme + " " + ssnInfo->authorization;
    }

    // ---- Custom headers ----
    ssnInfo->ext_x_file_path = Utility::decodeHeaderFilePath(grabCustom("X-File-Path"));
    // POSIX attribute headers must be captured now: lws headers are not
    // available in the later HTTP_BODY_COMPLETION callback.
    ssnInfo->ext_x_file_mode = grabCustom("X-File-Mode");
    ssnInfo->ext_x_file_user = grabCustom("X-File-User");
    ssnInfo->ext_x_file_group = grabCustom("X-File-Group");
    ssnInfo->ext_x_file_overwrite = grabCustom("X-File-Overwrite");
    // Single-use upload ticket of the signed-upload flow (redeem in lieu of the bearer).
    ssnInfo->ext_x_file_upload_ticket = grabCustom(UPLOAD_TICKET_HTTP_HEADER);
    // Forwarding target of the shared worker pipeline; a /ws transfer with a
    // target host belongs to that node, not this one.
    ssnInfo->ext_target_host = grabCustom("X-Target-Host");

    return ssnInfo;
}

std::string WebSocketService::httpConnectionId(struct lws *wsi) const
{
    char peer[64] = {};
    lws_get_peer_simple(wsi, peer, sizeof(peer));
    std::ostringstream id;
    id << m_addr.get_host_addr() << ":" << m_addr.get_port_number() << "->" << peer;
    // The peer IP alone is shared by every connection from that host; pin the
    // ephemeral port so a closed connection aborts only its own held sync runs
    // and output views, never a concurrent neighbour's.
    struct sockaddr_storage addr = {};
    socklen_t addrLen = sizeof(addr);
    const lws_sockfd_type fd = lws_get_socket_fd(wsi);
    if (fd >= 0 && getpeername(fd, reinterpret_cast<struct sockaddr *>(&addr), &addrLen) == 0)
    {
        if (addr.ss_family == AF_INET)
            id << ":" << ntohs(reinterpret_cast<struct sockaddr_in *>(&addr)->sin_port);
        else if (addr.ss_family == AF_INET6)
            id << "]:" << ntohs(reinterpret_cast<struct sockaddr_in6 *>(&addr)->sin6_port);
    }
    return id.str();
}

std::unique_ptr<Request> WebSocketService::buildHttpRequest(struct lws *wsi)
{
    auto req = std::make_unique<Request>();
    auto ssnInfo = getSessionInfo(wsi);

    req->uuid = Utility::uuid();
    req->request_uri = ssnInfo->path;
    req->http_method = ssnInfo->method;

    // Client address
    char ip[64] = {};
    lws_get_peer_simple(wsi, ip, sizeof(ip));
    req->client_addr = ip;

    // Lets the close callback answer the long polls / sync runs pinned to this connection; empty on the
    // multiplexed transports. The identity is cached on the PSS at bind time, so build and close always carry the same one.
    auto *sessionData = http_pss(wsi);
    req->connection_id = sessionData ? sessionData->connection_id : httpConnectionId(wsi);

    // Extract all HTTP headers
    for (int tok = 0; tok < WSI_TOKEN_COUNT; ++tok)
    {
        int len = lws_hdr_total_length(wsi, (lws_token_indexes)tok);
        if (len <= 0)
            continue;

        std::vector<char> buf(len + 1);
        int n = lws_hdr_copy(wsi, buf.data(), buf.size(), (lws_token_indexes)tok);
        if (n <= 0)
            continue;

        const char *raw = (const char *)lws_token_to_string((lws_token_indexes)tok);
        if (!raw)
            continue;

        std::string name(raw);
        // Normalize header name: remove trailing colon, lowercase (optional but recommended)
        if (!name.empty() && name.back() == ':')
            name.pop_back();

        // Skip non-header tokens (URI tokens and request-line metadata)
        if (name.empty() || (name.find("_URI") != std::string::npos) || (name.find("HTTP/") != std::string::npos))
        {
            continue;
        }

        std::transform(name.begin(), name.end(), name.begin(), ::tolower);
        req->headers[name] = std::string(buf.data(), n);
    }

    // Extract all custom headers (not in lws standard token table)
    struct CustomHeaderCtx
    {
        struct lws *wsi;
        std::unique_ptr<Request> *req;
    } ctx{wsi, &req};

    lws_hdr_custom_name_foreach(wsi, [](const char *name, int nlen, void *opaque) {
        auto *c = static_cast<CustomHeaderCtx *>(opaque);
        std::string hdr_name(name, nlen);
        if (hdr_name.empty() || hdr_name.back() != ':')
            return;
        // lws_hdr_custom_copy needs "name:" form
        int hdr_len = lws_hdr_custom_length(c->wsi, hdr_name.c_str(), static_cast<int>(hdr_name.length()));
        if (hdr_len <= 0)
            return;
        std::vector<char> buf(hdr_len + 1);
        int n = lws_hdr_custom_copy(c->wsi, buf.data(), static_cast<int>(buf.size()), hdr_name.c_str(), static_cast<int>(hdr_name.length()));
        if (n > 0)
        {
            hdr_name.pop_back(); // remove trailing ':'
            (*c->req)->headers[hdr_name] = std::string(buf.data(), n);
        }
    }, &ctx);

    // Parse query string (?a=b&c=d)
    if (!ssnInfo->query.empty())
    {
        std::istringstream iss(ssnInfo->query);
        std::string pair;
        while (std::getline(iss, pair, '&'))
        {
            auto pos = pair.find('=');
            if (pos != std::string::npos)
            {
                req->query[pair.substr(0, pos)] = pair.substr(pos + 1);
            }
        }
    }

    // IMPORTANT: Distinguish HTTP vs WebSocket
    req->headers[HTTP_HEADER_KEY_X_LWS_Protocol] = HTTP_HEADER_VALUE_X_LWS_Protocol_HTTP;
	if (!ssnInfo->authorization.empty())
		req->headers[HTTP_HEADER_JWT_Authorization] = ssnInfo->authorization;

    return req;
}

std::shared_ptr<WebSocketSession> WebSocketService::findSession(struct lws *wsi)
{
    std::lock_guard<std::mutex> lock(m_sessions_mutex);
    auto it = m_sessions.find(wsi);
    if (it != m_sessions.end())
        return it->second;
    return nullptr;
}

std::shared_ptr<WebSocketSession> WebSocketService::createSession(struct lws *wsi, std::string principalId, bool managedWorkerTransport)
{
    const static char fname[] = "WebSocketService::createSession() ";

    uint64_t session_id = m_next_session_id.fetch_add(1);
    auto ssn = std::make_shared<WebSocketSession>(wsi, session_id, std::move(principalId), managedWorkerTransport);
    {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        // Enforce concurrent session limit
        if (m_sessions.size() >= MAX_WS_SESSIONS)
        {
            LOG_WAR << fname << "Session limit reached (" << MAX_WS_SESSIONS << "), rejecting connection";
            return nullptr;
        }
        m_sessions.emplace(wsi, ssn);
        // Read size inside lock to avoid data race
        LOG_INF << fname << "Connection established: " << wsi << " (id=" << session_id << ", total=" << m_sessions.size() << ")";
    }
    return ssn;
}

void WebSocketService::destroySession(struct lws *wsi)
{
    const static char fname[] = "WebSocketService::destroySession() ";

    uint64_t sessionId = 0;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        auto it = m_sessions.find(wsi);
        if (it != m_sessions.end())
        {
            sessionId = it->second->getId();
            time_t duration = time(nullptr) - it->second->getConnectionAt();
            m_sessions.erase(it);
            found = true;
            LOG_INF << fname << "Session destroyed: " << wsi << " (duration=" << duration << "s, sessions=" << m_sessions.size() << ")";
        }
    }
    // Release m_sessions_mutex before acquiring EventDispatcher lock to avoid lock inversion.
    if (found)
    {
        EventDispatcher::instance()->removeByConnection(ConnectionKey::wss(sessionId));
    }
}

// -------------------------------
// Initialization
// -------------------------------
bool WebSocketService::initialize(ACE_INET_Addr addr)
{
    m_addr = addr;
    return createContext(nullptr, nullptr, nullptr);
}

bool WebSocketService::initialize(ACE_INET_Addr addr, const std::string &cert_path, const std::string &key_path, const std::string &ca_path)
{
    m_addr = addr;
    return createContext(cert_path.c_str(), key_path.c_str(), ca_path.c_str());
}

bool WebSocketService::initializePlain(ACE_INET_Addr addr)
{
    m_addr = addr;
    return createContextPlain();
}

// -------------------------------
// Start / Shutdown
// -------------------------------
bool WebSocketService::start(int worker_count)
{
    const static char fname[] = "WebSocketService::start() ";

    if (!m_context)
    {
        throw std::runtime_error("lws_context not initialized");
    }

    m_is_running.store(true);
    m_use_worker_pool.store(worker_count > 0);

    // Start event loop thread
    m_event_loop_thread = std::thread([this]
                                      { runIOEventLoop(); });

    // Start worker threads
    for (int i = 0; i < worker_count; ++i)
    {
        m_worker_threads.emplace_back([this, i]
                                      { runWorkerLoop(i); });
    }

    LOG_INF << fname << "Started (workers=" << worker_count << ")";
    return true;
}

void WebSocketService::stop()
{
    const static char fname[] = "WebSocketService::stop() ";

    if (!m_is_running.exchange(false))
        return;

    LOG_INF << fname << "Shutting down...";

    // 1. Send sentinel values to wake up workers
    for (size_t i = 0; i < m_worker_threads.size(); ++i)
    {
        WSRequest sentinel;
        sentinel.m_type = WSRequest::Type::Closing;
        m_incoming_queue.enqueue(std::move(sentinel));
    }

    // 2. Wake up lws event loop safely
    struct lws_context *ctx = m_context.load();
    if (ctx)
        lws_cancel_service(ctx);

    // 3. Join worker threads first
    for (auto &worker : m_worker_threads)
    {
        if (worker.joinable())
            worker.join();
    }

    // 4. Join IO event loop thread
    if (m_event_loop_thread.joinable())
    {
        m_event_loop_thread.join();
    }

    // Safe to clear now that all threads are joined
    m_worker_threads.clear();
    m_use_worker_pool.store(false);

    // Drop our reference to the lws_context but DO NOT call lws_context_destroy(ctx).
    // Historical note: lws_context_destroy() crashes inside __lws_vhost_destroy2 / lws_realloc
    m_context.store(nullptr);

    // 5. Sessions: HTTP PSS freed by lws_context_destroy's DROP_PROTOCOL dispatch.
    {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        for (auto &kv : m_sessions)
        {
            time_t duration = time(nullptr) - kv.second->getConnectionAt();
            LOG_INF << fname << "Session destroyed: " << kv.first << " (duration=" << duration << "s)";
        }
        LOG_INF << fname << "Cleaning up " << m_sessions.size() << " sessions";
        m_sessions.clear();
    }

    m_http_live.clear(); // IO thread joined; drop stale wsi pointers before any restart

    LOG_INF << fname << "Shutdown complete";
}

// -------------------------------
// SSE stream write — IO thread only (HTTP_WRITEABLE callback).
// -------------------------------
int WebSocketService::writeSseHttp(struct lws *wsi, HttpSessionData *pss)
{
    const static char fname[] = "WebSocketService::writeSseHttp() ";

    // Phase 1: SSE response headers. No content-length; the transfer is
    // delimited by HTTP/1.1 chunked framing, which we emit per frame below.
    if (!pss->headers_sent)
    {
        unsigned char headers[LWS_PRE + 2048];
        unsigned char *p = headers + LWS_PRE;
        unsigned char *end = headers + sizeof(headers) - 1;

        if (lws_add_http_header_status(wsi, HTTP_STATUS_OK, &p, end))
            return 1;

        static const char contentType[] = "text/event-stream";
        if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE, (const unsigned char *)contentType,
                                         (int)sizeof(contentType) - 1, &p, end))
            return 1;
        static const char transferEncoding[] = "chunked";
        if (lws_add_http_header_by_name(wsi, (const unsigned char *)"transfer-encoding:",
                                        (const unsigned char *)transferEncoding,
                                        (int)sizeof(transferEncoding) - 1, &p, end))
            return 1;
        static const char cacheControl[] = "no-cache";
        if (lws_add_http_header_by_name(wsi, (const unsigned char *)"cache-control:",
                                        (const unsigned char *)cacheControl, (int)sizeof(cacheControl) - 1, &p, end))
            return 1;
        static const char accelBuffering[] = "no";
        if (lws_add_http_header_by_name(wsi, (const unsigned char *)"x-accel-buffering:",
                                        (const unsigned char *)accelBuffering,
                                        (int)sizeof(accelBuffering) - 1, &p, end))
            return 1;

        // The Origin-allowlist CORS echo is the shared helper's policy.
        {
            Response cors;
            std::string origin;
            if (pss->http_request)
                origin = pss->http_request->headers.get(web::http::header_names::origin);
            cors.applyCorsHeaders(origin);
            for (const auto &h : cors.headers)
            {
                if (lws_add_http_header_by_name(wsi, (const unsigned char *)h.first.c_str(),
                                                (const unsigned char *)h.second.c_str(), (int)h.second.length(), &p, end))
                    return 1;
            }
        }

        if (lws_finalize_http_header(wsi, &p, end))
            return 1;

        const int header_len = lws_ptr_diff(p, headers + LWS_PRE);
        const int n = lws_write(wsi, headers + LWS_PRE, header_len, LWS_WRITE_HTTP_HEADERS);
        if (n < 0 || n < header_len)
            return 1;

        pss->headers_sent = true;
        // One write per WRITEABLE callback: request the next one for the frames.
        lws_callback_on_writable(wsi);
        return 0;
    }

    // Phase 2: one buffered frame per callback, wrapped in its own chunk.
    if (!pss->sse_pending.empty())
    {
        std::string frame;
        frame.swap(pss->sse_pending.front());
        pss->sse_pending.pop_front();
        pss->sse_pending_bytes -= frame.size();

        char chunkHeader[24];
        const int chunkHeaderLen =
            lws_snprintf(chunkHeader, sizeof(chunkHeader), "%zX\x0d\x0a", frame.size());
        std::vector<unsigned char> buf(LWS_PRE + chunkHeaderLen + frame.size() + 2);
        std::memcpy(buf.data() + LWS_PRE, chunkHeader, chunkHeaderLen);
        if (!frame.empty())
            std::memcpy(buf.data() + LWS_PRE + chunkHeaderLen, frame.data(), frame.size());
        buf[LWS_PRE + chunkHeaderLen + frame.size()] = '\x0d';
        buf[LWS_PRE + chunkHeaderLen + frame.size() + 1] = '\x0a';
        const int payloadLen = chunkHeaderLen + static_cast<int>(frame.size()) + 2;

        const int n = lws_write(wsi, buf.data() + LWS_PRE, payloadLen, LWS_WRITE_HTTP);
        if (n < 0)
        {
            LOG_WAR << fname << "SSE frame write failed, closing stream";
            return 1;
        }
        if (!pss->sse_pending.empty() || pss->sse_close_requested)
            lws_callback_on_writable(wsi);
        return 0;
    }

    // Phase 3: the sink asked to close and every frame is out — terminal chunk.
    if (pss->sse_close_requested)
    {
        unsigned char terminal[LWS_PRE + 5] = {0};
        std::memcpy(terminal + LWS_PRE, "0\x0d\x0a\x0d\x0a", 5);
        lws_write(wsi, terminal + LWS_PRE, 5, LWS_WRITE_HTTP_FINAL);
        pss->sse_close_requested = false;
        pss->sse_request = false;
        pss->headers_sent = false;
        // The transaction is over: a late normal reply for this request must
        // not write into the next keep-alive exchange.
        pss->http_pending = false;
        pss->sse_sink.reset(); // closed; the endpoint owner may still hold a reference
        if (lws_http_transaction_completed(wsi))
            return -1;
        return 0;
    }

    // Idle open stream: heartbeats keep frames flowing.
    return 0;
}

// File download write — IO thread only (HTTP_WRITEABLE callback). Streams the pinned fd in chunks; headers
// (with content-length) went out at arm time.
int WebSocketService::writeDownloadHttp(struct lws *wsi, HttpSessionData *pss)
{
    const static char fname[] = "WebSocketService::writeDownloadHttp() ";

    if (pss->download_remaining == 0)
    {
        // Empty file (or every byte already out): a zero-length final write ends it.
        unsigned char fin[LWS_PRE + 1] = {0};
        lws_write(wsi, fin + LWS_PRE, 0, LWS_WRITE_HTTP_FINAL);
        pss->cleanup();
        if (lws_http_transaction_completed(wsi))
            return -1;
        return 0;
    }

    unsigned char buf[LWS_PRE + DOWNLOAD_CHUNK_SIZE];
    const auto want = pss->download_remaining < DOWNLOAD_CHUNK_SIZE ? static_cast<size_t>(pss->download_remaining)
                                                                    : DOWNLOAD_CHUNK_SIZE;
    const auto got = pss->download_stream->read(reinterpret_cast<char *>(buf) + LWS_PRE, want);
    if (got <= 0)
    {
        // Headers are already out, so the connection itself is the only error channel.
        LOG_ERR << fname << "Download read failed mid-transfer; aborting the response";
        pss->cleanup();
        return -1;
    }

    const int payloadLen = static_cast<int>(got);
    const bool finalChunk = static_cast<uint64_t>(got) == pss->download_remaining;
    const int n = lws_write(wsi, buf + LWS_PRE, payloadLen, finalChunk ? LWS_WRITE_HTTP_FINAL : LWS_WRITE_HTTP);
    if (n < 0 || n < payloadLen)
    {
        LOG_WAR << fname << "Download write failed: requested=" << payloadLen << " written=" << n << " — closing";
        pss->cleanup();
        return -1;
    }
    pss->download_remaining -= got;

    if (pss->download_remaining > 0)
    {
        lws_callback_on_writable(wsi);
        return 0;
    }
    pss->cleanup();
    if (lws_http_transaction_completed(wsi))
        return -1;
    return 0;
}

// -------------------------------
// HTTP callback — IO thread only. PSS lives in opaque_user_data; `user` is unused.
// -------------------------------
int WebSocketService::handleHttpCallback(struct lws *wsi, enum lws_callback_reasons reason, void *user, void *in, size_t len)
{
    const static char fname[] = "WebSocketService::handleHttpCallback() ";

    ACE_UNUSED_ARG(user);
    auto *pss = http_pss(wsi);

    switch (reason)
    {
    case LWS_CALLBACK_HTTP_BIND_PROTOCOL:
        if (!pss)
        {
            pss = new HttpSessionData();
            pss->connection_id = httpConnectionId(wsi);
            lws_set_opaque_user_data(wsi, pss);
            m_http_live.insert(wsi); // mark live for deliverResponse() (see header)
        }
        return 0;

    case LWS_CALLBACK_HTTP:
    {
        auto ssnInfo = getSessionInfo(wsi);
        if (!ssnInfo)
            return lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, nullptr);

        // SSE streams are plain-HTTP-only and never traverse node forwarding:
        // the target node answers, so this node must not proxy the stream.
        if (is_sse_stream_path(ssnInfo->path) && !ssnInfo->ext_target_host.empty())
            return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST, "Streaming is not supported through node forwarding");

        // 1. File download
        if (ssnInfo->method == "GET" && ssnInfo->path == "/appmesh/files/ws" && !ssnInfo->ext_x_file_path.empty())
        {
            // A forwarded transfer belongs to the target node: hand it to the
            // shared worker pipeline under the canonical path (the target REST
            // layer knows no /ws route), so this node never serves the file itself.
            if (!ssnInfo->ext_target_host.empty() && pss)
            {
                pss->http_request = buildHttpRequest(wsi);
                pss->http_request->request_uri = REST_PATH_FILES;
                auto serialized = pss->http_request->serialize();
                WSRequest ws_req;
                ws_req.m_type = WSRequest::Type::HttpMessage;
                ws_req.m_session_ref = wsi;
                ws_req.m_payload.assign(serialized.begin(), serialized.end());
                ws_req.m_req_id = m_next_request_id.fetch_add(1);
                ws_req.m_session_id = ws_req.m_req_id;
                pss->req_id = ws_req.m_req_id;
                enqueueIncomingRequest(std::move(ws_req));
                pss->http_pending = true;
                return 0;
            }
            try
            {
                const auto principal = Security::authenticateBearerAuthorization(ssnInfo->authorization);
                Security::requirePermission(principal.id(), PERMISSION_KEY_file_download);
            }
            catch (const AuthorizationException &)
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_FORBIDDEN, "Permission denied");
            }
            catch (...)
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_UNAUTHORIZED, "Authentication failed");
            }
            const auto &allowedBaseDir = Configuration::instance()->getFileAllowedBaseDir();
            // Same prologue as the upload face minus the symlink gate: a jail-internal
            // symlink leaf is servable here (the pinned fd keeps the escape closed).
            if (!FileUploadInfo::isPathLengthValid(ssnInfo->ext_x_file_path))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST, "File path or filename is too long");
            }
            if (!Utility::validateFilePath(ssnInfo->ext_x_file_path, allowedBaseDir))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_FORBIDDEN, Configuration::instance()->filePathNotAllowedMessage());
            }
            // Same non-regular gate as the REST face; directories are excluded so they keep
            // reaching the 404 "file not found" in the open-failure branch below.
            boost::system::error_code statEc;
            if (!fs::is_regular_file(ssnInfo->ext_x_file_path, statEc) &&
                !fs::is_directory(ssnInfo->ext_x_file_path, statEc))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST, "Path is not a regular file");
            }
            // Open-then-verify: the fd serves exactly the file whose resolved location
            // passed the jail check, so a post-validation symlink swap cannot exfiltrate.
            std::string resolvedPath;
            bool jailRejected = false;
            const int fd = Utility::openFileWithinJail(ssnInfo->ext_x_file_path, false, allowedBaseDir, resolvedPath,
                                                       &jailRejected);
            if (fd < 0)
            {
                if (jailRejected)
                {
                    return returnHttpJsonError(wsi, HTTP_STATUS_FORBIDDEN,
                                               Configuration::instance()->filePathNotAllowedMessage());
                }
                if (!Utility::isFileExist(ssnInfo->ext_x_file_path))
                {
                    return returnHttpJsonError(wsi, HTTP_STATUS_NOT_FOUND, "file not found");
                }
                return returnHttpJsonError(wsi, HTTP_STATUS_INTERNAL_SERVER_ERROR, "Cannot open file for reading");
            }
            // The pinned fd knows the exact length, so clients detect a truncated body.
            struct stat st
            {
            };
            if (::fstat(fd, &st) != 0)
            {
                ::close(fd);
                return returnHttpJsonError(wsi, HTTP_STATUS_INTERNAL_SERVER_ERROR, "Cannot open file for reading");
            }
            // POSIX attribute headers, valued from the pinned inode with os::fileStat's
            // contract: 0777 mode bits, passwd/group names with numeric-id fallback.
            const auto fileMode = std::to_string(st.st_mode & 0777);
            auto fileUser = std::to_string(st.st_uid);
            if (const auto *pw = ::getpwuid(st.st_uid))
            {
                fileUser = pw->pw_name;
            }
            auto fileGroup = std::to_string(st.st_gid);
            if (const auto *gr = ::getgrgid(st.st_gid))
            {
                fileGroup = gr->gr_name;
            }
            // RFC5987: the sanitized ASCII filename= stays as fallback; filename* carries
            // the real name whenever sanitization changed it.
            const auto rawFileName = fs::path(ssnInfo->ext_x_file_path).filename().string();
            const auto fileName = sanitizeFilename(rawFileName);
            std::string disposition = "attachment; filename=\"" + fileName + "\"";
            if (fileName != rawFileName)
            {
                std::string extValue;
                for (char c : Utility::encodeURIComponent(rawFileName))
                {
                    if (c == '\'' || c == '(' || c == ')' || c == '*')
                        extValue += Utility::stringFormat("%%%02X", static_cast<unsigned char>(c));
                    else
                        extValue += c;
                }
                disposition += "; filename*=UTF-8''" + extValue;
            }
            // Content-Disposition can carry a percent-encoded 255-byte filename; keep the
            // same enforced-security-header headroom as returnHttpJsonMessage.
            unsigned char headers[LWS_PRE + 2048];
            unsigned char *p = headers + LWS_PRE;
            unsigned char *end = headers + sizeof(headers) - 1;
            const std::string contentLength = std::to_string(st.st_size);
            static const char contentType[] = "application/octet-stream";
            if (lws_add_http_header_status(wsi, HTTP_STATUS_OK, &p, end) ||
                lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE, (const unsigned char *)contentType,
                                             (int)sizeof(contentType) - 1, &p, end) ||
                lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_LENGTH,
                                             (const unsigned char *)contentLength.c_str(),
                                             (int)contentLength.length(), &p, end) ||
                lws_add_http_header_by_name(wsi, (const unsigned char *)HTTP_HEADER_KEY_file_mode ":",
                                            (const unsigned char *)fileMode.c_str(), (int)fileMode.length(), &p, end) ||
                lws_add_http_header_by_name(wsi, (const unsigned char *)HTTP_HEADER_KEY_file_user ":",
                                            (const unsigned char *)fileUser.c_str(), (int)fileUser.length(), &p, end) ||
                lws_add_http_header_by_name(wsi, (const unsigned char *)HTTP_HEADER_KEY_file_group ":",
                                            (const unsigned char *)fileGroup.c_str(), (int)fileGroup.length(), &p, end) ||
                lws_add_http_header_by_name(wsi, (const unsigned char *)"Content-Disposition:",
                                            (const unsigned char *)disposition.c_str(), (int)disposition.length(), &p,
                                            end) ||
                lws_finalize_http_header(wsi, &p, end))
            {
                ::close(fd);
                return -1;
            }
            const int headerLen = lws_ptr_diff(p, headers + LWS_PRE);
            if (lws_write(wsi, headers + LWS_PRE, headerLen, LWS_WRITE_HTTP_HEADERS) != headerLen)
            {
                ::close(fd);
                return -1;
            }
            pss->download_stream = std::make_unique<FdFileStream>(fd);
            pss->download_remaining = static_cast<uint64_t>(st.st_size);
            lws_callback_on_writable(wsi);
            return 0;
        }

        // 2. File upload setup (the ticket redeem route shares the streaming
        // surface; the ticket authenticates in lieu of the bearer below)
        const bool ticketRedeem = ssnInfo->path == "/appmesh/files/redeem";
        if (ssnInfo->method == "POST" && (ssnInfo->path == "/appmesh/files/ws" || ticketRedeem) && !ssnInfo->ext_x_file_path.empty())
        {
            // A forwarded transfer belongs to the target node: hand it to the
            // shared worker pipeline under the canonical path; the body arrives
            // through the generic HTTP_BODY path and is enqueued on completion
            // (a bodyless POST enqueues immediately, like the generic path).
            if (!ssnInfo->ext_target_host.empty() && pss)
            {
                pss->http_request = buildHttpRequest(wsi);
                pss->http_request->request_uri = ticketRedeem ? "/appmesh/files/redeem" : REST_PATH_FILES;
                if (!pss->http_request->contain_body())
                {
                    auto serialized = pss->http_request->serialize();
                    WSRequest ws_req;
                    ws_req.m_type = WSRequest::Type::HttpMessage;
                    ws_req.m_session_ref = wsi;
                    ws_req.m_payload.assign(serialized.begin(), serialized.end());
                    ws_req.m_req_id = m_next_request_id.fetch_add(1);
                    ws_req.m_session_id = ws_req.m_req_id;
                    pss->req_id = ws_req.m_req_id;
                    enqueueIncomingRequest(std::move(ws_req));
                }
                pss->http_pending = true;
                return 0;
            }
            if (ticketRedeem)
            {
                // Verifies signature, lifetime, the (path, overwrite) binding and
                // consumes the jti atomically; a rejection is an authentication failure.
                try
                {
                    UploadTicket::instance().redeem(ssnInfo->ext_x_file_upload_ticket, ssnInfo->ext_x_file_path,
                                                    ssnInfo->ext_x_file_overwrite == "true");
                }
                catch (const std::domain_error &e)
                {
                    return returnHttpJsonError(wsi, HTTP_STATUS_UNAUTHORIZED, e.what());
                }
            }
            else
            {
                try
                {
                    const auto principal = Security::authenticateBearerAuthorization(ssnInfo->authorization);
                    Security::requirePermission(principal.id(), PERMISSION_KEY_file_upload);
                }
                catch (const AuthorizationException &)
                {
                    return returnHttpJsonError(wsi, HTTP_STATUS_FORBIDDEN, "Permission denied");
                }
                catch (...)
                {
                    return returnHttpJsonError(wsi, HTTP_STATUS_UNAUTHORIZED, "Authentication failed");
                }
            }
            const auto &allowedBaseDir = Configuration::instance()->getFileAllowedBaseDir();
            // Same prologue as the REST faces, all before any byte lands: length,
            // jail, mode, leaf kind, then the 409 precheck.
            if (!FileUploadInfo::isPathLengthValid(ssnInfo->ext_x_file_path))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST, "File path or filename is too long");
            }
            if (!Utility::validateFilePath(ssnInfo->ext_x_file_path, allowedBaseDir))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_FORBIDDEN, Configuration::instance()->filePathNotAllowedMessage());
            }
            // Reject before any byte lands: an invalid mode must not yield a committed
            // upload whose permissions were silently skipped.
            if (!ssnInfo->ext_x_file_mode.empty() && !Utility::parseFilePermission(ssnInfo->ext_x_file_mode))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST,
                                           "Invalid X-File-Mode: use decimal permission bits 0-511 (493 for 0755); "
                                           "octal text such as 755 is rejected");
            }
            // Same destination gates as the canonical REST surface: symlinks and
            // directories never qualify, and an existing file needs the
            // overwrite flag.
            boost::system::error_code pathEc;
            if (fs::is_symlink(ssnInfo->ext_x_file_path, pathEc))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST, "Symlinks not allowed");
            }
            if (fs::is_directory(ssnInfo->ext_x_file_path, pathEc))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST, "destination is a directory");
            }
            const auto overwrite = ssnInfo->ext_x_file_overwrite == "true";
            if (!overwrite && Utility::isFileExist(ssnInfo->ext_x_file_path))
            {
                return returnHttpJsonError(wsi, HTTP_STATUS_CONFLICT, "file already exist");
            }
            if (pss)
            {
                const auto tempPath = FileUploadInfo::makeTempPath(ssnInfo->ext_x_file_path);
                if (!FileUploadInfo::isPathLengthValid(tempPath))
                {
                    return returnHttpJsonError(wsi, HTTP_STATUS_BAD_REQUEST, "File path or filename is too long");
                }
                HttpHeaderMap attrHeaders;
                if (!ssnInfo->ext_x_file_mode.empty())
                    attrHeaders.emplace(HTTP_HEADER_KEY_file_mode, ssnInfo->ext_x_file_mode);
                if (!ssnInfo->ext_x_file_user.empty())
                    attrHeaders.emplace(HTTP_HEADER_KEY_file_user, ssnInfo->ext_x_file_user);
                if (!ssnInfo->ext_x_file_group.empty())
                    attrHeaders.emplace(HTTP_HEADER_KEY_file_group, ssnInfo->ext_x_file_group);
                auto uploadInfo = std::make_unique<FileUploadInfo>(ssnInfo->ext_x_file_path, tempPath, attrHeaders,
                                                                   overwrite, allowedBaseDir);
                if (uploadInfo->m_rejected)
                {
                    // The fd check saw the resolved temp location leave the jail: a
                    // component was swapped between validation and open.
                    return returnHttpJsonError(wsi, HTTP_STATUS_FORBIDDEN,
                                               Configuration::instance()->filePathNotAllowedMessage());
                }
                if (!uploadInfo->m_file.is_open())
                {
                    return returnHttpJsonError(wsi, HTTP_STATUS_INTERNAL_SERVER_ERROR, "failed to create the upload file");
                }
                pss->upload_info = std::move(uploadInfo);
                return 0; // Proceed to LWS_CALLBACK_HTTP_BODY to receive body
            }
        }

        // 3. Enqueue HTTP request for async processing
        if (pss)
        {
            pss->http_request = buildHttpRequest(wsi);
            if (pss->http_request->contain_body())
            {
                // Body will arrive via HTTP_BODY callbacks; a stream request
                // attaches its sink when the body completes.
                pss->sse_request = is_sse_stream_path(pss->http_request->request_uri);
                pss->http_pending = true;
                return 0;
            }

            WSRequest ws_req;
            ws_req.m_type = WSRequest::Type::HttpMessage;
            ws_req.m_session_ref = wsi;
            ws_req.m_req_id = m_next_request_id.fetch_add(1);
            ws_req.m_session_id = ws_req.m_req_id;
            pss->req_id = ws_req.m_req_id;
            // The marker header must ride the serialized request, so attach
            // before serializing.
            if (is_sse_stream_path(pss->http_request->request_uri))
                attach_sse_stream(wsi, pss);

            auto serialized = pss->http_request->serialize();
            ws_req.m_payload.assign(serialized.begin(), serialized.end());

            enqueueIncomingRequest(std::move(ws_req));
            pss->http_pending = true;
            return 0;
        }
        return lws_return_http_status(wsi, HTTP_STATUS_NOT_FOUND, nullptr);
    }

    case LWS_CALLBACK_HTTP_BODY:
    {
        if (pss && pss->upload_info)
        {
            // Write chunk to the pinned temp fd (BLOCKING I/O - Careful)
            auto &uploadFile = pss->upload_info->m_file;
            uploadFile.write(reinterpret_cast<const char *>(in), len);
            pss->upload_info->m_bytesWritten += len;
            if (!uploadFile.good())
            {
                pss->cleanup(); // drops the temp file; the destination stays untouched
                return -1;      // Abort
            }
        }
        else if (pss && pss->http_pending && pss->http_request)
        {
            auto &body = pss->http_request->body;
            // Enforce body size limit
            if (body.size() + len > MAX_HTTP_BODY_SIZE)
            {
                pss->cleanup();
                return lws_return_http_status(wsi, HTTP_STATUS_REQ_ENTITY_TOO_LARGE, "Body too large");
            }
            body.insert(body.end(), static_cast<const uint8_t *>(in), static_cast<const uint8_t *>(in) + len);
        }
        return 0;
    }

    case LWS_CALLBACK_HTTP_BODY_COMPLETION:
    {
        if (pss && pss->upload_info)
        {
            // Publish in one step (fsync, then rename/link): the destination never shows a partial file. The fd stays open
            // across commit on POSIX, so caller-supplied POSIX attributes ride the committed inode, not the swappable name.
            const auto commitResult = pss->upload_info->commit();
            if (commitResult == FileUploadInfo::CommitResult::Committed)
                Utility::applyFilePermission(pss->upload_info->m_filePath, pss->upload_info->m_requestHeaders,
                                             pss->upload_info->fd());

            int status = HTTP_STATUS_OK;
            nlohmann::json body;
            if (commitResult == FileUploadInfo::CommitResult::AlreadyExists)
            {
                // A concurrent upload won the non-overwrite race after the precheck.
                status = HTTP_STATUS_CONFLICT;
                body = Utility::text2json("file already exist");
            }
            else if (commitResult == FileUploadInfo::CommitResult::Failed)
            {
                status = HTTP_STATUS_INTERNAL_SERVER_ERROR;
                body = Utility::text2json("failed to write the upload file");
            }
            else
            {
                body["status"] = "success";
                body["file"] = fs::path(pss->upload_info->m_filePath).filename().string();
                body["size"] = pss->upload_info->m_bytesWritten;
            }
            const int rc = returnHttpJsonMessage(wsi, status, body);
            pss->cleanup();
            return rc;
        }

        // Ensure request is still valid after potential error in HTTP_BODY
        if (pss && pss->http_pending && pss->http_request)
        {
            WSRequest ws_req;
            ws_req.m_type = WSRequest::Type::HttpMessage;
            ws_req.m_session_ref = wsi;
            ws_req.m_req_id = m_next_request_id.fetch_add(1);
            ws_req.m_session_id = ws_req.m_req_id;
            pss->req_id = ws_req.m_req_id;
            // Attach before serializing so the marker header rides the request.
            if (pss->sse_request)
                attach_sse_stream(wsi, pss);

            auto serialized = pss->http_request->serialize();
            ws_req.m_payload.assign(serialized.begin(), serialized.end());

            enqueueIncomingRequest(std::move(ws_req));
        }
        else if (pss && !pss->http_request)
        {
            // Request was cleaned up during error — close the connection
            return -1;
        }
        return 0;
    }

    case LWS_CALLBACK_HTTP_WRITEABLE:
    {
        if (!pss)
            return 0;
        if (pss->sse_request)
            return writeSseHttp(wsi, pss);
        if (pss->download_stream)
            return writeDownloadHttp(wsi, pss);

        if (!pss->http_pending)
            return 0;

        // Two-phase HTTP write — only one lws_write per WRITEABLE callback
        if (!pss->headers_sent)
        {
            // Phase 1: Write HTTP headers
            if (pss->http_response_data.empty())
                return 0;

            Response http_resp;
            if (!http_resp.deserialize(reinterpret_cast<const std::uint8_t *>(pss->http_response_data.data()), pss->http_response_data.size()))
            {
                pss->http_response_data.clear();
                pss->http_pending = false;
                return lws_return_http_status(wsi, HTTP_STATUS_INTERNAL_SERVER_ERROR, nullptr);
            }

            int status_code = http_resp.http_status > 0 ? http_resp.http_status : HTTP_STATUS_OK;

            std::string corsOrigin;
            if (pss && pss->http_request)
            {
                const auto originIt = pss->http_request->headers.find("Origin");
                if (originIt != pss->http_request->headers.end())
                    corsOrigin = originIt->second;
            }
            http_resp.applyCorsHeaders(corsOrigin);
            http_resp.applySecurityHeaders();

            // HTTP headers
            unsigned char headers[LWS_PRE + 8192];
            unsigned char *p = headers + LWS_PRE;
            unsigned char *end = headers + sizeof(headers) - 1;

            if (lws_add_http_header_status(wsi, status_code, &p, end))
                return 1;

            // Standard headers
            std::string content_type = http_resp.body_msg_type.empty() ? "application/json" : http_resp.body_msg_type;
            if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE, (const unsigned char *)content_type.c_str(), (int)content_type.length(), &p, end))
                return 1;
            std::string content_length = std::to_string(http_resp.body.size());
            if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_LENGTH, (const unsigned char *)content_length.c_str(), (int)content_length.length(), &p, end))
                return 1;

            // Custom headers (skip CT / CL)
            for (const auto &h : http_resp.headers)
            {
                std::string lower = h.first;
                std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
                if (lower == "content-type" || lower == "content-length")
                    continue;
                if (lws_add_http_header_by_name(wsi, (const unsigned char *)h.first.c_str(), (const unsigned char *)h.second.c_str(), (int)h.second.length(), &p, end))
                    return 1;
            }

            if (lws_finalize_http_header(wsi, &p, end))
                return 1;

            // WRITE HEADERS (single lws_write for this callback invocation)
            int header_len = lws_ptr_diff(p, headers + LWS_PRE);
            int n = lws_write(wsi, headers + LWS_PRE, header_len, LWS_WRITE_HTTP_HEADERS);
            if (n < 0 || n < header_len)
                return 1;

            // Prepend LWS_PRE in-place so phase 2 writes directly without a new buffer.
            pss->response_body = std::move(http_resp.body);
            if (!pss->response_body.empty())
            {
                pss->response_body.insert(pss->response_body.begin(), LWS_PRE, 0);
            }
            pss->http_response_data.clear();
            pss->headers_sent = true;

            // Request another WRITEABLE callback for body
            lws_callback_on_writable(wsi);
            return 0;
        }
        else
        {
            // Phase 2: body is already LWS_PRE-prefixed from phase 1.
            if (pss->response_body.size() > LWS_PRE)
            {
                const int body_len = static_cast<int>(pss->response_body.size() - LWS_PRE);
                int n = lws_write(wsi, pss->response_body.data() + LWS_PRE, body_len, LWS_WRITE_HTTP_FINAL);
                if (n < 0 || n < body_len) // partial HTTP_FINAL is fatal
                {
                    LOG_WAR << fname << "HTTP body partial write: requested=" << body_len << " written=" << n;
                    return 1;
                }
            }
            else
            {
                // Empty body: send zero-length final write to signal end of response
                unsigned char dummy[LWS_PRE + 1] = {};
                lws_write(wsi, dummy + LWS_PRE, 0, LWS_WRITE_HTTP_FINAL);
            }

            // Cleanup after successful write
            pss->response_body.clear();
            pss->http_pending = false;
            pss->headers_sent = false;

            // Close transaction (keep-alive handled by LWS automatically based on headers)
            if (lws_http_transaction_completed(wsi))
                return -1;

            return 0;
        }
    }

    case LWS_CALLBACK_HTTP_DROP_PROTOCOL:
    case LWS_CALLBACK_CLOSED_HTTP:
    {
        m_http_live.erase(wsi); // unmark before the wsi is freed; queued responses now dropped
        // Nulling opaque_user_data makes the second callback a no-op.
        if (pss)
        {
            // The peer is gone: answer the output-view long polls and sync runs parked on this connection instead of
            // letting them wait out their timers. Fires with the id cached at bind (see HttpSessionData).
            HttpRequestOutputView::onConnectionClosed(pss->connection_id);
            HttpRequestAutoCleanup::onConnectionClosed(pss->connection_id);
            if (pss->sse_sink)
            {
                // The peer is gone: close() fires the owner's onClosed hook, so an output follow unsubscribes
                // and a parked stream task stops treating the caller as present.
                try
                {
                    pss->sse_sink->close();
                }
                catch (...)
                {
                }
            }
            lws_set_opaque_user_data(wsi, nullptr);
            delete pss;
        }
        return 0;
    }

    default:
        break;
    }

    return lws_callback_http_dummy(wsi, reason, user, in, len);
}

// -------------------------------
// WebSocket callback (called from C)
// -------------------------------
int WebSocketService::handleWebSocketCallback(struct lws *wsi, enum lws_callback_reasons reason, void *in, size_t len)
{
    const static char fname[] = "WebSocketService::handleWebSocketCallback() ";
    switch (reason)
    {
    case LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION:
    {
        const auto info = getSessionInfo(wsi);
        if (!info)
            return 1;
        if (info->authorization.empty())
            return is_loopback_peer(wsi) ? 0 : 1;
        try
        {
            Security::authenticateBearerAuthorization(info->authorization);
            return 0;
        }
        catch (...)
        {
            // Never let an authentication exception cross the C callback boundary.
            return 1;
        }
    }

    case LWS_CALLBACK_ESTABLISHED:
    {
        const auto info = getSessionInfo(wsi);
        std::string principalId;
        bool managedWorkerTransport = false;
        if (info && !info->authorization.empty())
        {
            try
            {
                principalId = Security::authenticateBearerAuthorization(info->authorization).id();
            }
            catch (...)
            {
                // The filter already authenticated this upgrade, but repeat safely in
                // case the bearer expired before establishment.
                return -1;
            }
        }
        else if (is_loopback_peer(wsi))
            managedWorkerTransport = true;
        else
            return -1;

        auto ssn = createSession(wsi, std::move(principalId), managedWorkerTransport);
        // Session limit reached
        if (!ssn)
            return -1;
        break;
    }

    case LWS_CALLBACK_RECEIVE:
    {
        const bool is_first = lws_is_first_fragment(wsi);
        const bool is_final = lws_is_final_fragment(wsi);

        auto session = findSession(wsi);
        if (session)
        {
            auto full_data = session->onReceive(in, len, is_first, is_final);
            if (!full_data.empty())
            {
                WSRequest req;
                req.m_type = WSRequest::Type::WebSocketMessage;
                req.m_session_ref = wsi;
                req.m_session_id = session->getId();
                req.m_payload = std::move(full_data);
                req.m_req_id = m_next_request_id.fetch_add(1, std::memory_order_relaxed);
                enqueueIncomingRequest(std::move(req));
            }
        }
        break;
    }

    case LWS_CALLBACK_SERVER_WRITEABLE:
    {
        auto session = findSession(wsi);
        if (!session || !session->hasOutgoingMessages())
            break;

        // Pop one message per writeable callback; lws handles TCP-level partial writes internally
        auto msg = session->popOutgoingMessage();
        if (msg.size() <= LWS_PRE)
            break;

        const int payload_len = static_cast<int>(msg.size() - LWS_PRE);
        int n = lws_write(wsi, msg.data() + LWS_PRE, payload_len, LWS_WRITE_BINARY);
        if (n < 0 || n < payload_len) // WS frame is atomic; partial write must close
        {
            LOG_WAR << fname << "WS partial write: requested=" << payload_len << " written=" << n << " — closing";
            return -1;
        }

        if (session->hasOutgoingMessages())
            lws_callback_on_writable(wsi);

        break;
    }

    case LWS_CALLBACK_CLOSED:
        destroySession(wsi);
        break;

    default:
        break;
    }

    return 0;
}

// -------------------------------
// Queue operations
// -------------------------------
void WebSocketService::enqueueOutgoingResponse(std::unique_ptr<WSResponse> &&resp)
{
    static const char fname[] = "WebSocketService::enqueueOutgoingResponse() ";

    if (!m_is_running.load())
    {
        LOG_WAR << fname << "lws is not running, dropping response";
        return;
    }

    // WS session validation with ABA protection
    if (!resp->m_is_http)
    {
        auto session = findSession((lws *)resp->m_session_ref);
        if (!session || session->getId() != resp->m_session_id)
        {
            LOG_WAR << fname << "WebSocket Session invalid, closed, or recycled, dropping response";
            return;
        }
    }

    struct lws_context *ctx = m_context.load();
    if (!ctx)
    {
        LOG_WAR << fname << "lws_context is not available, dropping response";
        return;
    }

    m_outgoing_queue.enqueue(std::move(resp));

    // CAS coalesces bursty enqueues into a single cancel_service syscall.
    bool expected = false;
    if (m_wake_pending.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
    {
        lws_cancel_service(ctx);
    }
}

void WebSocketService::enqueueIncomingRequest(WSRequest &&req)
{
    static const char fname[] = "WebSocketService::enqueueIncomingRequest() ";

    LOG_DBG << fname << "Received (" << req.m_payload.size() << " bytes)";
    // Use atomic flag to avoid data race on m_worker_threads
    if (m_use_worker_pool.load())
    {
        m_incoming_queue.enqueue(std::move(req));
    }
    else
    {
        LwsSessionRef ref{req.m_session_ref, req.m_req_id, req.m_session_id};
        ref.httpFrame = req.m_type == WSRequest::Type::HttpMessage;
        // A WebSocket frame can self-declare Request.client_addr. Carry the accepted
        // socket's identity so the worker overrides it, matching the uWS transport
        // and WebSocketSession::handleRequest().
        if (req.m_type == WSRequest::Type::WebSocketMessage)
        {
            if (auto session = findSession((lws *)req.m_session_ref))
            {
                ref.peerAddress = session->getPeerAddress();
                ref.principalId = session->getPrincipalId();
                ref.managedWorker = session->isManagedWorkerTransport();
            }
        }
        WORKER::instance()->queueLwsRequest(std::move(req.m_payload), std::move(ref));
    }
}

// IO-thread only delivery below; enqueueSseFrame is the cross-thread frame entry.
void WebSocketService::enqueueSseFrame(void *wsi, uint64_t reqId, uint64_t sessionId, const std::string &frame, bool terminal)
{
    auto resp = std::make_unique<WSResponse>();
    resp->m_session_ref = wsi;
    resp->m_req_id = reqId;
    resp->m_session_id = sessionId;
    resp->m_payload = frame; // empty payload marks the terminal close
    resp->m_is_http = true;
    resp->m_is_sse = true;
    enqueueOutgoingResponse(std::move(resp));
}

// IO-thread only. HTTP liveness = opaque_user_data != null; WS via m_sessions.
void WebSocketService::deliverResponse(std::unique_ptr<WSResponse> resp)
{
    const static char fname[] = "WebSocketService::deliverResponse() ";

    struct lws *wsi = (struct lws *)resp->m_session_ref;

    if (resp->m_is_http)
    {
        // Liveness gate by pointer compare BEFORE any deref: the wsi may have been closed+freed
        // since the worker captured it, making http_pss(wsi) a use-after-free.
        if (m_http_live.find(wsi) == m_http_live.end())
        {
            LOG_WAR << fname << "HTTP connection closed before response, dropping response";
            return;
        }

        auto *pss = http_pss(wsi);
        if (!pss || !pss->http_pending)
        {
            LOG_WAR << fname << "HTTP Session invalid or closed, dropping response";
            return;
        }

        // ABA protection — verify request ID matches
        if (pss->req_id != resp->m_req_id)
        {
            LOG_WAR << fname << "HTTP request ID mismatch (ABA detected), dropping response";
            return;
        }

        if (resp->m_is_sse)
        {
            if (!pss->sse_sink)
            {
                LOG_WAR << fname << "SSE stream already torn down, dropping frame";
                return;
            }
            if (resp->m_payload.empty())
            {
                // Terminal close: flushed after the queued frames on WRITEABLE.
                pss->sse_close_requested = true;
            }
            else if (pss->sse_pending_bytes + resp->m_payload.size() > MAX_SSE_PENDING_BYTES)
            {
                // A client that never drains must not pin worker memory: kill
                // the connection; the close callback closes the sink for its owner.
                LOG_WAR << fname << "SSE pending buffer overflow (" << MAX_SSE_PENDING_BYTES
                        << " bytes), closing stream";
                lws_set_timeout(wsi, PENDING_TIMEOUT_CLOSE_ACK, LWS_TO_KILL_ASYNC);
                return;
            }
            else
            {
                pss->sse_pending_bytes += resp->m_payload.size();
                pss->sse_pending.push_back(std::move(resp->m_payload));
            }
            lws_callback_on_writable(wsi);
            return;
        }

        if (pss->sse_sink)
        {
            // A normal reply races a started SSE stream. Before any byte went
            // out the error keeps its normal status line (the stream never
            // started); afterwards it would corrupt the chunked stream and is
            // dropped — the sink owner sends its own terminal end frame.
            if (pss->headers_sent)
            {
                LOG_WAR << fname << "HTTP response arrived after the SSE stream started, dropping response";
                return;
            }
            try
            {
                pss->sse_sink->close();
            }
            catch (...)
            {
            }
            pss->sse_sink.reset();
            pss->sse_request = false;
            pss->sse_close_requested = false;
            pss->sse_pending_bytes = 0;
            pss->sse_pending.clear();
        }

        pss->http_response_data = std::move(resp->m_payload);
        lws_callback_on_writable(wsi);
    }
    else
    {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        auto it = m_sessions.find(wsi);
        // Verify session ID to prevent ABA pointer reuse
        if (it != m_sessions.end() && it->second->getId() == resp->m_session_id)
        {
            // Queue full → client not draining; close to fail fast instead of a silent drop (on the lws service thread, so lws_set_timeout() is safe)
            if (!it->second->enqueueOutgoingMessage(std::move(resp->m_payload)))
            {
                LOG_WAR << fname << "WS outgoing queue full for session " << resp->m_session_id << ", closing connection";
                lws_set_timeout(it->first, PENDING_TIMEOUT_CLOSE_ACK, LWS_TO_KILL_ASYNC);
            }
            else
            {
                lws_callback_on_writable(it->first);
            }
        }
    }
}

// -------------------------------
// Event loop & workers
// -------------------------------
void WebSocketService::runIOEventLoop()
{
    const static char fname[] = "WebSocketService::runIOEventLoop() ";
    Utility::setThreadName("appmesh-lws");
    LOG_INF << fname << "Thread started";

    while (m_is_running.load())
    {
        // Clear BEFORE drain: enqueues during drain trigger a fresh wake.
        m_wake_pending.store(false, std::memory_order_release);

        // Process ALL pending outgoing responses before servicing
        std::unique_ptr<WSResponse> resp;
        while (m_outgoing_queue.try_dequeue(resp) && m_is_running.load())
        {
            deliverResponse(std::move(resp));
        }

        // Load context atomically
        struct lws_context *ctx = m_context.load();
        if (!ctx)
            break;

        // Service the loop
        int result = lws_service(ctx, 0);
        if (result < 0)
        {
            lwsl_err("lws_service error: %d\n", result);
            break;
        }
    }

    // Context destruction is handled by stop() after joining this thread
    LOG_INF << fname << "Thread stopped";
}

void WebSocketService::runWorkerLoop(int worker_id)
{
    const static char fname[] = "WebSocketService::runWorkerLoop() ";
    Utility::setThreadName("appmesh-wswork");
    LOG_INF << fname << "Thread started: ID=" << worker_id;

    while (m_is_running)
    {
        WSRequest req;
        m_incoming_queue.wait_dequeue(req);

        if (req.m_type == WSRequest::Type::Closing)
        {
            // Closing
            break;
        }

        // Per-request try/catch keeps a thrown handler from tearing down the worker thread.
        try
        {
            if (req.m_type == WSRequest::Type::WebSocketMessage)
            {
                // WS messages require session
                if (auto session = findSession((lws *)req.m_session_ref))
                    session->handleRequest(req);
            }
            else if (req.m_type == WSRequest::Type::HttpMessage)
            {
                // HTTP messages do not require session
                LwsSessionRef ref{req.m_session_ref, req.m_req_id, req.m_session_id};
                ref.httpFrame = true;
                auto request = HttpRequest::deserialize(req.m_payload, -1, ref);
                if (request)
                    WORKER::instance()->process(request);
                else
                    Worker::replyErrorLws(ref, req.m_payload,
                                          web::http::status_codes::BadRequest, "Unable to decode the request");
            }
        }
        catch (const std::exception &e)
        {
            LOG_ERR << fname << "Worker " << worker_id << " exception: " << e.what() << " (req_id=" << req.m_req_id << ")";
        }
        catch (...)
        {
            LOG_ERR << fname << "Worker " << worker_id << " unknown exception (req_id=" << req.m_req_id << ")";
        }
    }
    LOG_INF << fname << "Thread stopped: ID=" << worker_id;
}

// -------------------------------
// lws init
// -------------------------------
bool WebSocketService::createContext(const char *cert_path, const char *key_path, const char *ca_path)
{
    const static char fname[] = "WebSocketService::createContext() ";

    LOG_DBG << fname << "Initializing lws_context";

    // per_session_data_size=0: HTTP state in opaque_user_data, WS state in m_sessions.
    static struct lws_protocols protocols[] = {
        {"http", &WebSocketService::staticHttpCallback, 0, 0, 0, nullptr, 0},
        {"appmesh-ws", &WebSocketService::staticWebSocketCallback, 0, LWS_RX_BUFFER_SIZE, 0, nullptr, 0},
        {nullptr, nullptr, 0, 0, 0, nullptr, 0}};

    struct lws_context_creation_info info;
    memset(&info, 0, sizeof(info));
    info.port = m_addr.get_port_number();
    info.iface = m_addr.get_host_addr();
    info.protocols = protocols;
    info.gid = -1;
    info.uid = -1;

    // ALLOW_HTTP_ON_HTTPS_LISTENER lets lws serve plain HTTP on the TLS port.
    // Do NOT advertise h2 via ALPN: lws custom header APIs (lws_hdr_custom_length,
    // lws_hdr_custom_copy, lws_hdr_custom_name_foreach) all return -1 for HTTP/2
    // streams (mux_substream guard), and the HPACK decoder silently discards
    // non-tokenized headers. File transfer depends on the custom X-File-Path header.
    info.options = LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT |
                   LWS_SERVER_OPTION_HTTP_HEADERS_SECURITY_BEST_PRACTICES_ENFORCE |
                   LWS_SERVER_OPTION_ALLOW_HTTP_ON_HTTPS_LISTENER;

    static const char *alpn_protos = "http/1.1";
    info.alpn = alpn_protos;

    // client cert verify enable/disable
    bool verify_client_cert = ca_path && strlen(ca_path) > 0;
    if (!verify_client_cert)
        info.options |= LWS_SERVER_OPTION_PEER_CERT_NOT_REQUIRED;
    info.ssl_ca_filepath = ca_path;
    // server certificate and key
    info.ssl_cert_filepath = cert_path;
    info.ssl_private_key_filepath = key_path;

    // TLS 1.2 cipher list
    info.ssl_cipher_list = "HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5";

    // TLS 1.3 cipher suites
    info.tls1_3_plus_cipher_list =
        "TLS_AES_256_GCM_SHA384:"
        "TLS_CHACHA20_POLY1305_SHA256:"
        "TLS_AES_128_GCM_SHA256";

    // Disable TLS 1.0 and 1.1
    info.ssl_options_set =
        SSL_OP_NO_TLSv1 |
        SSL_OP_NO_TLSv1_1 |
        SSL_OP_CIPHER_SERVER_PREFERENCE;

    info.ssl_options_clear = SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION;

    // TCP keepalive settings
    info.ka_time = 60;
    info.ka_probes = 3;
    info.ka_interval = 5;

    // Ping/pong and retry configuration
    static lws_retry_bo_t retry = {};
    retry.secs_since_valid_ping = 30;
    retry.secs_since_valid_hangup = 35;
    info.retry_and_idle_policy = &retry;

    struct lws_context *ctx = lws_create_context(&info);
    if (!ctx)
    {
        throw std::runtime_error("lws_create_context failed");
    }

    m_context.store(ctx);
    LOG_INF << fname << "lws_context created";
    return true;
}

bool WebSocketService::createContextPlain()
{
    const static char fname[] = "WebSocketService::createContext() ";

    LOG_DBG << fname << "Initializing lws_context";

    // per_session_data_size=0: HTTP state in opaque_user_data, WS state in m_sessions.
    static struct lws_protocols protocols[] = {
        {"http", &WebSocketService::staticHttpCallback, 0, 0, 0, nullptr, 0},
        {"appmesh-ws", &WebSocketService::staticWebSocketCallback, 0, LWS_RX_BUFFER_SIZE, 0, nullptr, 0},
        {nullptr, nullptr, 0, 0, 0, nullptr, 0}};

    struct lws_context_creation_info info;
    memset(&info, 0, sizeof(info));
    info.port = m_addr.get_port_number();
    info.iface = m_addr.get_host_addr();
    info.protocols = protocols;
    info.gid = -1;
    info.uid = -1;

    // Plaintext listeners: no SSL global init and no TLS material at all.
    // Do NOT advertise h2 via ALPN: lws custom header APIs (lws_hdr_custom_length,
    // lws_hdr_custom_copy, lws_hdr_custom_name_foreach) all return -1 for HTTP/2
    // streams (mux_substream guard), and the HPACK decoder silently discards
    // non-tokenized headers. File transfer depends on the custom X-File-Path header.
    info.options = LWS_SERVER_OPTION_HTTP_HEADERS_SECURITY_BEST_PRACTICES_ENFORCE;

    static const char *alpn_protos = "http/1.1";
    info.alpn = alpn_protos;

    // TCP keepalive settings
    info.ka_time = 60;
    info.ka_probes = 3;
    info.ka_interval = 5;

    // Ping/pong and retry configuration
    static lws_retry_bo_t retry = {};
    retry.secs_since_valid_ping = 30;
    retry.secs_since_valid_hangup = 35;
    info.retry_and_idle_policy = &retry;

    struct lws_context *ctx = lws_create_context(&info);
    if (!ctx)
    {
        throw std::runtime_error("lws_create_context failed");
    }

    m_context.store(ctx);
    LOG_INF << fname << "lws_context created";
    return true;
}

// -------------------------------
// Static C callbacks (forwarders)
// -------------------------------
int WebSocketService::staticHttpCallback(struct lws *wsi, enum lws_callback_reasons reason, void *user, void *in, size_t len)
{
    const static char fname[] = "WebSocketService::staticHttpCallback() ";
    try
    {
        return instance()->handleHttpCallback(wsi, reason, user, in, len);
    }
    catch (const std::exception &e)
    {
        if (auto *pss = http_pss(wsi))
            pss->cleanup(); // object itself deleted on close
        LOG_ERR << fname << "Exception in HTTP Callback: " << e.what();
        return -1; // Close connection on exception
    }
    catch (...)
    {
        if (auto *pss = http_pss(wsi))
            pss->cleanup();
        LOG_ERR << fname << "Exception in HTTP Callback";
        return -1;
    }
}

int WebSocketService::staticWebSocketCallback(struct lws *wsi, enum lws_callback_reasons reason, void *user, void *in, size_t len)
{
    const static char fname[] = "WebSocketService::staticWebSocketCallback() ";
    try
    {
        return instance()->handleWebSocketCallback(wsi, reason, in, len);
    }
    catch (const std::exception &e)
    {
        LOG_ERR << fname << "Exception in WS Callback: " << e.what();
        // Wrap destroySession in try-catch to prevent deadlock/terminate
        try { instance()->destroySession(wsi); } catch (...) {}
        return -1;
    }
    catch (...)
    {
        LOG_ERR << fname << "Exception in WS Callback";
        try { instance()->destroySession(wsi); } catch (...) {}
        return -1;
    }
}

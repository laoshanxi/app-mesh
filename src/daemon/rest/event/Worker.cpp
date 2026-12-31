#include "Worker.h"

#include <algorithm>
#include <cctype>
#include <memory>
#include <optional>
#include <set>
#include <utility>

#include "../../../common/QuitHandler.h"
#include "../../../common/UriParser.hpp"
#include "../../../common/Utility.h"
#include "../../../common/json.h"
#include "../../Configuration.h"
#include "../../security/HMACVerifier.h"
#include "../../security/RequestHardening.h"
#include "../../security/Security.h"
#include "../RestHandler.h"
#include "../handler/AppHandler.h"
#include "../http/HttpRequest.h"
#include "../http/ReplyContext.h"
#include "Data.h"
#include "ForwardingManager.h"

// Global backpressure cap on the shared inbound queue. Bounds a request-flood DoS:
// a client sending faster than workers drain is shed, not buffered.
static constexpr size_t MAX_PENDING_REQUESTS = 10000;

namespace
{
	bool isSubscriptionRequest(const std::shared_ptr<HttpRequest> &request)
	{
		const auto &path = request->m_relative_uri;
		return path == REST_PATH_APP_SUBSCRIBE_ALL ||
			   (path.size() > 10 && path.compare(path.size() - 10, 10, "/subscribe") == 0) ||
			   request->m_query.count("subscribe_events") != 0;
	}

	// Request hardening (replay protection + signature) shared by every transport
	// that funnels through the worker pool.
	bool enforceRequestHardening(const std::shared_ptr<HttpRequest> &request)
	{
		const static char fname[] = "enforceRequestHardening() ";
		RequestHardening::Input input;
		input.method = request->m_method;
		const auto queryAt = request->m_relative_uri.find('?');
		input.path = queryAt == std::string::npos ? request->m_relative_uri : request->m_relative_uri.substr(0, queryAt);
		input.query = request->m_query;
		if (request->m_body && !request->m_body->empty())
		{
			input.body = request->m_body->data();
			input.bodySize = request->m_body->size();
		}
		// File routes verify against the documented exemption: the "/ws" channel suffix is
		// stripped and the body hashes empty, so a signed request verifies direct and forwarded alike.
		input.path = RequestHardening::canonicalFileRoute(input.path, input.body, input.bodySize);
		input.bearer = request->m_headers.get(HTTP_HEADER_JWT_Authorization);
		input.transportPrincipal = request->transportPrincipalId();
		input.persistentTransport = request->isPersistentClientTransport();
		input.fallbackNonce = request->m_uuid;
		input.keyId = request->m_headers.get(HTTP_HEADER_KEY_X_Request_Key);
		// An oversized key id is hostile input, not a signing key.
		if (input.keyId.size() > 256)
			input.keyId.clear();
		input.timestamp = request->m_headers.get(HTTP_HEADER_KEY_X_Timestamp);
		input.nonce = request->m_headers.get(HTTP_HEADER_KEY_X_Nonce);
		input.signature = request->m_headers.get(HTTP_HEADER_KEY_X_Signature);
		input.agentPrecheck = request->m_headers.get(HTTP_HEADER_KEY_X_Appmesh_Agent_Precheck) == "1";

		const auto decision = RequestHardening::instance().evaluate(input);
		if (decision.audit)
		{
			LOG_WAR << fname << "tolerated request hardening violation from <" << request->m_remote_address
					<< ">: " << decision.reason;
		}
		if (decision.action == RequestHardening::Decision::Action::Reject)
		{
			LOG_WAR << fname << "rejected request from <" << request->m_remote_address << "> path <"
					<< request->m_relative_uri << ">: " << decision.reason;
			request->reply(static_cast<web::http::status_code>(decision.status), Utility::text2json(decision.reason));
			return false;
		}
		return true;
	}

	/// Bearer authentication for the frame and gateway paths: returns the principal id, or
	/// nullopt after the failure reply went out (503 unavailable backend, 401 bad bearer).
	std::optional<std::string> authenticateBearerOrReply(const std::shared_ptr<HttpRequest> &request)
	{
		const static char fname[] = "authenticateBearerOrReply() ";
		try
		{
			return Security::authenticateBearerAuthorization(request->m_headers.get(HTTP_HEADER_JWT_Authorization)).id();
		}
		catch (const AuthenticationUnavailableException &e)
		{
			LOG_WAR << fname << "authentication backend unavailable for request <" << request->m_uuid << ">: " << e.what();
			request->reply(web::http::status_codes::ServiceUnavailable, Utility::text2json(e.what()));
		}
		catch (const std::exception &e)
		{
			LOG_WAR << fname << "bearer rejected for request <" << request->m_uuid << "> path <" << request->m_relative_uri
					<< ">: " << e.what();
			request->reply(web::http::status_codes::Unauthorized, Utility::text2json(e.what()),
						   {{"WWW-Authenticate", HTTP_HEADER_VALUE_BEARER_CHALLENGE ", error=\"invalid_token\""}});
		}
		return std::nullopt;
	}

	// Answer an undecodable request so the client fails at once instead of waiting for its
	// own timeout. False when there is no uuid to reply with.
	bool replyUndecodableRequest(const std::shared_ptr<WSS::ReplyContext> &ctx, const std::string &data)
	{
		const auto uuid = Request::peekStringField(data, "uuid");
		if (uuid.empty())
			return false;

		Response response;
		response.uuid = uuid;
		response.http_status = web::http::status_codes::BadRequest;
		response.body_msg_type = web::http::mime_types::application_json;
		const auto text = JSON::dump(Utility::text2json("Unable to decode the request"));
		response.body.assign(text.begin(), text.end());
		ctx->replyWebSocket(response, true, true);
		return true;
	}

	/// Best-effort 503 for a request the queue rejected; framed replies need the request uuid.
	bool replyQueueSaturated(const std::shared_ptr<WSS::ReplyContext> &ctx, const std::string &data)
	{
		if (ctx->getProtocolType() == WSS::ReplyContext::ProtocolType::Http)
		{
			ctx->replyHTTP("503 Service Unavailable", "Service Unavailable", {}, "text/plain");
			return true;
		}
		const auto uuid = Request::peekStringField(data, "uuid");
		if (uuid.empty())
			return false;
		Response response;
		response.uuid = uuid;
		response.http_status = web::http::status_codes::ServiceUnavailable;
		response.body_msg_type = web::http::mime_types::application_json;
		const auto text = JSON::dump(Utility::text2json("Service Unavailable"));
		response.body.assign(text.begin(), text.end());
		ctx->replyWebSocket(response, true, true);
		return true;
	}

	// CSRF: reject cross-origin, cookie-authenticated, state-changing requests; only cookie
	// auth is CSRF-relevant (Bearer/SDK exempt). Allowed = same-origin (X-Forwarded-Host/Host).
	bool isCsrfViolation(const std::shared_ptr<HttpRequest> &request, const Configuration &config)
	{
		const auto &headers = request->m_headers;
		if (!headers.contains(web::http::header_names::cookie))
			return false;

		const auto &m = request->m_method;
		if (!(m == web::http::methods::POST || m == web::http::methods::PUT || m == web::http::methods::DEL))
			return false;

		const auto origin = Utility::stdStringTrim(headers.get(web::http::header_names::origin));
		if (origin.empty())
			return false; // same-origin / non-browser
		if (config.getCsrfAllowedOrigins().count(origin) > 0)
			return false; // explicitly allow-listed

		// Prefer X-Forwarded-Host: behind a proxy the daemon's Host is upstream.
		// x-forwarded-host is non-safelisted — never CORS-allow it as a request header, or cross-site requests forge same-origin.
		auto host = Utility::stdStringTrim(headers.get(HTTP_HEADER_KEY_X_Forwarded_Host));
		if (host.empty())
			host = Utility::stdStringTrim(headers.get(web::http::header_names::host));
		if (!host.empty())
		{
			auto originHostPort = origin;
			const auto schemeEnd = originHostPort.find("://");
			if (schemeEnd != std::string::npos)
				originHostPort = originHostPort.substr(schemeEnd + 3);
			originHostPort = originHostPort.substr(0, originHostPort.find('/'));
			if (originHostPort == host)
				return false;
		}
		return true;
	}
}

struct HttpRequestContext
{
	std::string m_data;
	std::shared_ptr<WSS::ReplyContext> m_wsReplyContext;
	// Explicit shutdown marker (an empty m_data must never mean shutdown: a zero-length
	// frame would then let any client kill a worker).
	bool m_isShutdownSentinel = false;
};

Worker::Worker(RestHandler &restHandler, std::shared_ptr<Configuration> configuration)
	: m_restHandler(restHandler), m_configuration(std::move(configuration))
{
}

void Worker::start(size_t threadCount)
{
	static const char fname[] = "Worker::start() ";

	m_threadCount = threadCount;
	m_threads.reserve(threadCount);
	for (size_t i = 0; i < threadCount; ++i)
		m_threads.emplace_back([this] { svc(); });
	LOG_INF << fname << "Worker pool started with " << threadCount << " threads";
}

bool Worker::process(const std::shared_ptr<HttpRequest> &request)
{
	static const char fname[] = "Worker::process() ";
	if (request->m_relative_uri.find("?process_key=") != std::string::npos ||
		request->m_relative_uri.find("&process_key=") != std::string::npos)
	{
		LOG_WAR << fname << "Rejected legacy process-key URI authentication";
		request->reply(web::http::status_codes::BadRequest,
					   Utility::text2json("process_key URI authentication is not supported"));
		return true;
	}

	LOG_DBG << fname << request->m_method << " from <" << request->m_remote_address << "> path <" << request->m_relative_uri
			<< "> id <" << request->m_uuid << ">";
	m_restHandler.observeHttpRequest(request);

	if (!request->transportPrincipalId().empty() && request->m_headers.contains(HTTP_HEADER_JWT_Authorization))
	{
		const auto framePrincipal = authenticateBearerOrReply(request);
		if (!framePrincipal)
			return true;
		if (*framePrincipal != request->transportPrincipalId())
		{
			request->reply(web::http::status_codes::Forbidden,
						   Utility::text2json("WebSocket frame cannot change the session principal"));
			return true;
		}
	}

	if (isCsrfViolation(request, *m_configuration))
	{
		LOG_WAR << fname << "CSRF: rejected cross-origin cookie request, path <" << request->m_relative_uri << "> origin <"
				<< request->m_headers.get(web::http::header_names::origin) << ">";
		request->reply(web::http::status_codes::Forbidden, Utility::text2json("CSRF validation failed: origin not allowed"));
		return true;
	}

	// Replay protection and request signature run after CSRF and before forwarding: the entry
	// node decides, and the signature headers stay on the forwarded request for re-verification.
	if (!enforceRequestHardening(request))
		return true;

	if (request->m_headers.contains(HTTP_HEADER_KEY_Forwarding_Host))
	{
		if (request->m_headers.contains(HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY) ||
			request->m_headers.contains(HMAC_HTTP_HEADER))
		{
			request->reply(web::http::status_codes::Forbidden,
						   Utility::text2json("managed process proof cannot be forwarded"));
			return true;
		}

		// Socket file transfer is per-connection: forwarding it would use this node.
		if (request->m_headers.contains(HTTP_HEADER_KEY_X_Send_File_Socket) ||
			request->m_headers.contains(HTTP_HEADER_KEY_X_Recv_File_Socket))
		{
			request->reply(web::http::status_codes::BadRequest,
						   Utility::text2json("File transfer is not supported through forwarding"));
			return true;
		}

		// Forwarding is a capability regardless of the target path: an unauthenticated caller
		// must never get an outbound connection (port-scan oracle).
		if (!request->m_headers.contains(HTTP_HEADER_JWT_Authorization))
		{
			request->reply(web::http::status_codes::Unauthorized,
						   Utility::text2json("Forwarded requests require bearer authentication"),
						   {{"WWW-Authenticate", HTTP_HEADER_VALUE_BEARER_CHALLENGE}});
			return true;
		}
		// A WebSocket frame with a bearer was already checked against the pinned session principal;
		// HTTP/TCP have none, so validate their bearer before the gateway dials — the target re-verifies.
		std::string gatewayPrincipalId = request->transportPrincipalId();
		if (gatewayPrincipalId.empty())
		{
			const auto gatewayPrincipal = authenticateBearerOrReply(request);
			if (!gatewayPrincipal)
				return true;
			gatewayPrincipalId = *gatewayPrincipal;
		}
		// The outbound connection itself is a capability: without this gate any authenticated
		// principal could probe the network through open/closed/timeout answers (blind port-scan oracle).
		if (!gatewayPrincipalId.empty())
		{
			try
			{
				Security::requirePermission(gatewayPrincipalId, PERMISSION_KEY_host_forward);
			}
			catch (const std::exception &e)
			{
				// AuthorizationException, or the principal vanished after the bearer check above; either way fail closed.
				LOG_WAR << fname << "Rejected forward, principal <" << gatewayPrincipalId << ">: " << e.what();
				request->reply(web::http::status_codes::Forbidden, Utility::text2json(e.what()));
				return true;
			}
		}

		if (isSubscriptionRequest(request) && !request->isPersistentClientTransport())
		{
			request->reply(web::http::status_codes::MethodNotAllowed,
						   Utility::text2json("Forwarded subscriptions require TCP or WebSocket"));
			return true;
		}
		std::string host = request->m_headers.get(HTTP_HEADER_KEY_Forwarding_Host);
		request->m_headers.erase(HTTP_HEADER_KEY_Forwarding_Host); // prevent loop forwarding
		request->m_headers.erase(HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE);
		// The target uses this marker only to deny operations that require a direct client; a
		// caller can forge the marker only to deny its own request.
		request->m_headers[HTTP_HEADER_KEY_APPMESH_FORWARDED] = "1";
		// Subscription events can race their create response; carry an internal correlation key
		// so the gateway can route those early events safely.
		request->m_headers[HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE] = request->m_uuid;
		return forward(std::move(host), request);
	}

	if (request->m_method == web::http::methods::GET)
	{
		m_restHandler.handle_get(request);
	}
	else if (request->m_method == web::http::methods::PUT)
	{
		m_restHandler.handle_put(request);
	}
	else if (request->m_method == web::http::methods::DEL)
	{
		m_restHandler.handle_delete(request);
	}
	else if (request->m_method == web::http::methods::POST)
	{
		m_restHandler.handle_post(request);
	}
	else if (request->m_method == web::http::methods::PATCH)
	{
		m_restHandler.handle_patch(request);
	}
	else if (request->m_method == web::http::methods::OPTIONS)
	{
		m_restHandler.handle_options(request);
	}
	else if (request->m_method == web::http::methods::HEAD)
	{
		m_restHandler.handle_head(request);
	}
	else
	{
		request->reply(web::http::status_codes::MethodNotAllowed);
	}

	return true;
}

void Worker::queueWsRequest(std::string &&data, std::shared_ptr<WSS::ReplyContext> wsContext)
{
	const static char fname[] = "Worker::queueWsRequest() ";

	auto ctx = std::make_shared<HttpRequestContext>();
	ctx->m_data = std::move(data);
	ctx->m_wsReplyContext = wsContext;
	if (!enqueueRequest(ctx))
	{
		// The request was dropped; answer so the client is not left waiting until the idle timeout.
		try
		{
			if (ctx->m_wsReplyContext && !replyQueueSaturated(ctx->m_wsReplyContext, ctx->m_data))
				ctx->m_wsReplyContext->markAborted();
		}
		catch (const std::exception &e)
		{
			LOG_WAR << fname << "Failed to reply 503 for a dropped request: " << e.what();
		}
		catch (...)
		{
			LOG_WAR << fname << "Failed to reply 503 for a dropped request";
		}
	}
}

void Worker::shutdown()
{
	const size_t threadNum = m_threadCount;
	for (size_t i = 0; i < threadNum; ++i)
	{
		auto sentinel = std::make_shared<HttpRequestContext>();
		sentinel->m_isShutdownSentinel = true;
		m_messages.enqueue(std::move(sentinel)); // bypass the cap: shutdown must always enqueue
	}
}

void Worker::wait()
{
	for (auto &thread : m_threads)
	{
		if (thread.joinable())
			thread.join();
	}
	m_threads.clear();
}

void Worker::svc()
{
	static const char fname[] = "Worker::svc() ";
	Utility::setThreadName("appmesh-worker");
	LOG_INF << fname << "Worker thread started";

	while (!QuitHandler::instance()->shouldExit())
	{
		std::shared_ptr<HttpRequestContext> requestContext;
		m_messages.wait_dequeue(requestContext);

		// Sentinel check — explicit flag only (never data-derived), see HttpRequestContext.
		if (!requestContext || requestContext->m_isShutdownSentinel)
		{
			LOG_INF << fname << "Received shutdown sentinel";
			break;
		}
		m_pendingCount.fetch_sub(1, std::memory_order_relaxed); // matched to enqueueRequest reservation

		auto request = HttpRequest::deserialize(requestContext->m_data, requestContext->m_wsReplyContext);

		bool processed = false;
		if (request)
		{
			try
			{
				processed = process(request);
			}
			catch (const std::exception &e)
			{
				// Backstop: a request must never escape into the worker loop unanswered (or terminate the thread).
				LOG_ERR << fname << "Unhandled exception processing request <" << request->m_uuid << ">: " << e.what();
				request->reply(web::http::status_codes::InternalError, Utility::text2json("Internal server error"));
				processed = true;
			}
			catch (...)
			{
				LOG_ERR << fname << "Unknown exception processing request <" << request->m_uuid << ">";
				request->reply(web::http::status_codes::InternalError, Utility::text2json("Internal server error"));
				processed = true;
			}
		}

		if (!request || !processed)
		{
			LOG_WAR << fname << "Failed to parse or process request";

			if (requestContext->m_wsReplyContext)
			{
				auto &wsCtx = requestContext->m_wsReplyContext;
				if (wsCtx->getProtocolType() == WSS::ReplyContext::ProtocolType::Http)
					wsCtx->replyHTTP("500 Internal Server Error", "Internal Server Error", {}, "text/plain");
				else if (!replyUndecodableRequest(wsCtx, requestContext->m_data))
					// Nothing to correlate a framed error with: drop the message (the
					// TCP transport closes the connection through its abort hook).
					wsCtx->markAborted();
			}
		}
	}

	LOG_INF << fname << "Worker thread exiting";
}

bool Worker::forward(std::string forwardTo, const std::shared_ptr<HttpRequest> &request)
{
	static const char fname[] = "Worker::forward() ";
	LOG_DBG << fname << "Forwarding Host: " << forwardTo;

	auto reject = [&request]()
	{
		request->reply(web::http::status_codes::BadRequest, Utility::text2json("Invalid X-Target-Host header"));
		return true;
	};

	forwardTo = Utility::stdStringTrim(forwardTo);
	if (forwardTo.empty())
		return reject();
	if (std::any_of(forwardTo.begin(), forwardTo.end(), [](unsigned char c) { return std::isspace(c) != 0; }))
		return reject();

	const auto schemePos = forwardTo.find("://");
	const auto authorityStart = (schemePos != std::string::npos) ? (schemePos + 3) : 0;
	if (forwardTo.find('/', authorityStart) != std::string::npos)
		return reject();

	Uri parser;
	const auto uri = parser.parse(forwardTo);
	if (uri.host.empty() || !uri.user.empty() || !uri.pass.empty() || !uri.query.empty() || !uri.fragment.empty())
		return reject();
	if (uri.port == 0 || uri.port > 65535)
		return reject();
	if (!uri.scheme.empty())
	{
		const auto scheme = Utility::strTolower(uri.scheme);
		const char *expectedScheme = m_configuration->getSslEnabled() ? "https" : "http";
		if (scheme != expectedScheme)
			return reject();
	}

	// Which API port a bare host means depends on the transport; see ForwardingManager.
	return ForwardingManager::instance().forward(uri.host, uri.port, request);
}

bool Worker::enqueueRequest(std::shared_ptr<HttpRequestContext> ctx)
{
	static const char fname[] = "Worker::enqueueRequest() ";
	if (m_pendingCount.fetch_add(1, std::memory_order_relaxed) + 1 > MAX_PENDING_REQUESTS)
	{
		m_pendingCount.fetch_sub(1, std::memory_order_relaxed);
		LOG_WAR << fname << "Inbound queue saturated (" << MAX_PENDING_REQUESTS << "), dropping request";
		return false;
	}
	// enqueue only fails/throws on allocation failure; roll back the reserved slot so
	// the counter can't ratchet up and permanently wedge the cap.
	bool enqueued = false;
	try
	{
		enqueued = m_messages.enqueue(std::move(ctx));
	}
	catch (...)
	{
		enqueued = false;
	}
	if (!enqueued)
	{
		m_pendingCount.fetch_sub(1, std::memory_order_relaxed);
		LOG_ERR << fname << "Failed to enqueue request (allocation failure)";
		return false;
	}
	return true;
}

// src/daemon/rest/HttpRequest.cpp
#include <algorithm>
#include <cstdio>
#include <map>
#include <string>

#include "../../common/Utility.h"
#include "../../common/json.h"
#include "../Configuration.h"
#include "../application/Application.h"
#include "../security/HMACVerifier.h"
#include "Data.h"
#include "RestHandler.h"
#include "SseSink.h"
#include "SocketServer.h"
#include "Worker.h"
#include "../../common/lwsservice/WebSocketService.h"

#include "HttpRequest.h"

namespace
{
	// Some transports render IPv6 without '::' compression and a dual-stack 127.0.0.1
	// peer as v4-mapped "0000:...:ffff:7fxx:xxxx", so parse the 8-group form explicitly.
	bool isUncompressedIpv6Loopback(const std::string &peer)
	{
		if (peer.empty() || peer.size() >= 64 || peer.find("::") != std::string::npos)
			return false;
		unsigned int g[8];
		if (sscanf(peer.c_str(), "%x:%x:%x:%x:%x:%x:%x:%x",
				&g[0], &g[1], &g[2], &g[3], &g[4], &g[5], &g[6], &g[7]) != 8)
			return false;
		const bool leadingZero = !g[0] && !g[1] && !g[2] && !g[3] && !g[4];
		return (leadingZero && !g[5] && !g[6] && g[7] == 1) ||			 // ::1
			   (leadingZero && g[5] == 0xffff && (g[6] >> 8) == 0x7f); // ::ffff:127.x.x.x
	}

	bool isLoopbackPeer(std::string peer)
	{
		peer = Utility::stdStringTrim(peer);
		if (peer.empty())
			return false;
		if (peer.front() == '[')
		{
			const auto end = peer.find(']');
			if (end == std::string::npos)
				return false;
			peer = peer.substr(1, end - 1);
		}
		else if (peer.rfind("127.", 0) == 0)
		{
			const auto colon = peer.find(':');
			if (colon != std::string::npos)
				peer.resize(colon);
		}
		return peer == "::1" || peer == "0:0:0:0:0:0:0:1" ||
			peer.rfind("127.", 0) == 0 || peer.rfind("::ffff:127.", 0) == 0 ||
			isUncompressedIpv6Loopback(peer);
	}
}

struct HttpReplyMetricState
{
	explicit HttpReplyMetricState(std::function<void(int)> fn) : callback(std::move(fn)) {}

	void notify(int status) noexcept
	{
		if (!notified.exchange(true) && callback)
		{
			try
			{
				callback(status);
			}
			catch (...)
			{
				// Metrics never affect request delivery.
			}
		}
	}
	~HttpReplyMetricState() { notify(0); }

	std::atomic<bool> notified{false};
	std::function<void(int)> callback;
};

HttpRequest::HttpRequest(Request &&request, int tcpClientId)
	: m_uuid(std::move(request.uuid)),
	  m_method(std::move(request.http_method)),
	  m_relative_uri(std::move(request.request_uri)),
	  m_remote_address(std::move(request.client_addr)),
	  m_connection_id(std::move(request.connection_id)),
	  m_body(std::make_shared<std::vector<std::uint8_t>>(std::move(request.body))), // When HttpRequest is copied, m_body only copies the shared_ptr
	  m_query(std::move(request.query)),
	  m_headers(std::move(request.headers)),
	  m_tcpClientId(tcpClientId), m_lwsRef{}
{
}

HttpRequest::~HttpRequest()
{
}

void HttpRequest::setReplyMetricCallback(std::function<void(int)> callback)
{
	m_replyMetric = std::make_shared<HttpReplyMetricState>(std::move(callback));
}

void HttpRequest::notifyReply(int status) const
{
	if (m_replyMetric)
		m_replyMetric->notify(status);
}

nlohmann::json HttpRequest::extractJson() const
{
	const static char fname[] = "HttpRequest::extractJson() ";
	// A malformed body is a client fault: rethrow as std::invalid_argument so
	// RestBase::handleRest maps it to 400. The parser's byte offsets are an
	// implementation detail and stay in the server log.
	try
	{
		return nlohmann::json::parse(*m_body);
	}
	catch (const nlohmann::json::parse_error &e)
	{
		LOG_DBG << fname << "Invalid request body: " << e.what();
		throw std::invalid_argument("request body is not valid JSON");
	}
}

nlohmann::json HttpRequest::extractJsonObject() const
{
	const static char fname[] = "HttpRequest::extractJsonObject() ";
	auto body = extractJson();
	// Handlers read members; answer non-object roots consistently instead of
	// leaking a type error from the member access.
	if (!body.is_object())
	{
		LOG_DBG << fname << "Request body type <" << body.type_name() << "> is not an object";
		throw std::invalid_argument("request body must be a JSON object");
	}
	return body;
}

bool HttpRequest::reply(web::http::status_code status) const
{
	return reply(m_relative_uri, m_uuid, {}, {}, status, "");
}

bool HttpRequest::reply(web::http::status_code status, const nlohmann::json &body_data) const
{
	return reply(status, body_data, {});
}

bool HttpRequest::reply(web::http::status_code status, const std::vector<std::uint8_t> &body_data) const
{
	return reply(m_relative_uri, m_uuid, body_data, {}, status, web::http::mime_types::application_octetstream);
}

bool HttpRequest::reply(web::http::status_code status, const nlohmann::json &body_data, const std::map<std::string, std::string> &headers) const
{
	// JSON::dump falls back to error_handler_t::replace: invalid UTF-8 (e.g. non-UTF-8
	// argv in pstree) must not turn a 200 reply into a thrown type_error.316 -> 500.
	const auto body = JSON::dump(body_data);
	const auto bodyBytes = std::vector<std::uint8_t>(body.begin(), body.end());
	return reply(m_relative_uri, m_uuid, bodyBytes, headers, status, web::http::mime_types::application_json);
}

bool HttpRequest::reply(web::http::status_code status, std::string &body_data, const std::string &content_type) const
{
	return reply(status, body_data, {}, content_type);
}

bool HttpRequest::reply(web::http::status_code status, const std::string &body_data, const std::map<std::string, std::string> &headers, const std::string &content_type) const
{
	const auto bodyBytes = std::vector<std::uint8_t>(body_data.begin(), body_data.end());
	return reply(m_relative_uri, m_uuid, bodyBytes, headers, status, content_type);
}

std::shared_ptr<HttpRequest> HttpRequest::deserialize(const ByteBuffer &input, int tcpClientId, LwsSessionRef lwsRef)
{
	const static char fname[] = "HttpRequest::deserialize() ";

	Request req;
	if (req.deserialize(input))
	{
		auto request = std::make_shared<HttpRequest>(std::move(req), tcpClientId);
		request->m_lwsRef = lwsRef;
		if (!lwsRef.peerAddress.empty())
		{
			// libwebsockets transport: replace the self-declared client_addr with
			// the accepted socket's peer before any loopback/permission check.
			request->m_remote_address = lwsRef.peerAddress;
			if (!lwsRef.principalId.empty())
				request->bindTransportPrincipal(lwsRef.principalId);
			else if (lwsRef.managedWorker)
				request->markManagedWorkerTransport();
		}
		return request;
	}
	else
	{
		LOG_ERR << fname << "Failed to decode TCP request data from client <" << tcpClientId << ">";
	}
	return nullptr;
}

void HttpRequest::bindTransportPrincipal(std::string principalId)
{
	m_transportPrincipalId = std::move(principalId);
	m_managedWorkerTransport = false;
}

bool HttpRequest::isPersistentClientTransport() const
{
	if (m_tcpClientId > 0)
		return true;
	return static_cast<bool>(m_lwsRef) &&
		m_headers.get(HTTP_HEADER_KEY_X_LWS_Protocol) != HTTP_HEADER_VALUE_X_LWS_Protocol_HTTP;
}

bool HttpRequest::isManagedPrivateTransport() const
{
	if (m_managedWorkerTransport)
		return true;
	if (m_tcpClientId > 0)
		return SocketServer::isLoopbackClient(m_tcpClientId);
	return isLoopbackPeer(m_remote_address);
}

std::string HttpRequest::serialize() const
{
	Request req;
	req.body = *m_body;
	req.client_addr = m_remote_address;
	req.http_method = m_method;
	req.request_uri = m_relative_uri;
	req.uuid = m_uuid;
	req.headers = m_headers;
	req.query = m_query;

	return req.serialize();
}

const nlohmann::json HttpRequest::emptyJsonMessage()
{
	nlohmann::json emptyBody;
	emptyBody[REST_TEXT_MESSAGE_JSON_KEY] = std::string("");
	return emptyBody;
}

void HttpRequest::dump() const
{
	const static char fname[] = "HttpRequest::dump() ";

	LOG_DBG << fname << "m_uuid:" << m_uuid;
	LOG_DBG << fname << "m_method:" << m_method;
	LOG_DBG << fname << "m_relative_uri:" << m_relative_uri;
	LOG_DBG << fname << "m_remote_address:" << m_remote_address;
	// LOG_DBG << fname << "m_body:" << *m_body;
	for (const auto &q : m_query)
		LOG_DBG << fname << "m_query:" << q.first << "="
			<< (q.first == "process_key" ? "<redacted>" : q.second);
	// for (const auto &h : m_headers)
	//	LOG_DBG << fname << "m_headers:" << h.first << "=" << h.second;
}

bool HttpRequest::reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
						const std::map<std::string, std::string> &headers, const web::http::status_code &status, const std::string &bodyType) const
{
	const static char fname[] = "HttpRequest::reply() ";
	LOG_DBG << fname << "Replying status <" << status << "> to request <" << uuid << "> for <" << requestUri << ">";

	auto response = std::make_unique<Response>();
	// Fill response data
	response->uuid = uuid;
	response->request_uri = requestUri;
	response->body = body;
	response->headers = headers;
	response->http_status = status;
	response->body_msg_type = bodyType;
	// The file route is method-addressed: only the POST (upload) arm carries the
	// upload request headers (mode/overwrite) into the reply path.
	if (requestUri == REST_PATH_FILES && m_method == web::http::methods::POST)
		response->file_upload_request_headers = m_headers;

	// Security headers ride every response; the Origin-allowlist CORS echo
	// replaces the old wildcard. A handler-set CSP (the OAuth relay page)
	// survives — applySecurityHeaders only fills the default when absent.
	response->applyCorsHeaders(m_headers.get(web::http::header_names::origin));
	response->applySecurityHeaders();

	if (m_tcpClientId > 0)
	{
		// TCP protocol; the request method picks the file-transfer arm downstream
		const bool success = SocketServer::replyTcp(m_tcpClientId, std::move(response), m_method);
		if (success)
			notifyReply(status);
		return success;
	}
	else if (m_lwsRef)
	{
		// WebSocket or HTTP-over-lws: move the serialized payload in, no body copy.
		auto resp = std::make_unique<WSResponse>();
		resp->m_session_ref = const_cast<void *>(m_lwsRef.wsi);
		resp->m_req_id = m_lwsRef.reqId;
		resp->m_session_id = m_lwsRef.sessionId;
		resp->m_payload = response->serialize();
		resp->m_is_http = m_headers.get(HTTP_HEADER_KEY_X_LWS_Protocol) == HTTP_HEADER_VALUE_X_LWS_Protocol_HTTP;
		WebSocketService::instance()->enqueueOutgoingResponse(std::move(resp));
		notifyReply(status);
		return true;
	}

	return false;
}

void HttpRequest::verifyHMAC() const
{
	const auto agent = Configuration::instance()->getApp(SEPARATE_AGENT_APP_NAME, false);
	const auto hmacHeader = this->m_headers.find(HMAC_HTTP_HEADER);
	if (!agent || hmacHeader == this->m_headers.end() ||
		!agent->verifyProcessProof(this->m_uuid, hmacHeader->second))
	{
		throw std::invalid_argument("Verify HMAC failed");
	}
}

////////////////////////////////////////////////////////////////////////////////
// HttpRequestAutoCleanup - automatically removes app from global map on cleanup
////////////////////////////////////////////////////////////////////////////////
// Registry of sync-run requests pinned to a plain HTTP connection, so a client
// disconnect can stop the on-demand run it waited on (mirrors HeldOutputViews).
class HeldRunRequests
{
public:
	static HeldRunRequests &instance()
	{
		static HeldRunRequests registry;
		return registry;
	}

	void add(const std::string &connectionId, const std::shared_ptr<HttpRequestAutoCleanup> &request)
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		m_requests[connectionId].emplace_back(request.get(), request);
	}

	void remove(const std::string &connectionId, const HttpRequestAutoCleanup *request)
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		const auto it = m_requests.find(connectionId);
		if (it == m_requests.end())
			return;
		auto &requests = it->second;
		requests.erase(std::remove_if(requests.begin(), requests.end(),
									  [request](const std::pair<const HttpRequestAutoCleanup *, std::weak_ptr<HttpRequestAutoCleanup>> &entry) { return entry.first == request; }),
					   requests.end());
		if (requests.empty())
			m_requests.erase(it);
	}

	std::vector<std::shared_ptr<HttpRequestAutoCleanup>> take(const std::string &connectionId)
	{
		std::vector<std::shared_ptr<HttpRequestAutoCleanup>> alive;
		std::lock_guard<std::mutex> lock(m_mutex);
		const auto it = m_requests.find(connectionId);
		if (it == m_requests.end())
			return alive;
		for (const auto &entry : it->second)
			if (auto request = entry.second.lock())
				alive.push_back(std::move(request));
		m_requests.erase(it);
		return alive;
	}

private:
	std::mutex m_mutex;
	std::map<std::string, std::vector<std::pair<const HttpRequestAutoCleanup *, std::weak_ptr<HttpRequestAutoCleanup>>>>
		m_requests;
};

HttpRequestAutoCleanup::HttpRequestAutoCleanup(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj)
	: HttpRequest(*message), m_app(appObj)
{
}

void HttpRequestAutoCleanup::holdForDisconnect(const std::shared_ptr<HttpRequestAutoCleanup> &request)
{
	if (request && !request->m_connection_id.empty())
		HeldRunRequests::instance().add(request->m_connection_id, request);
}

void HttpRequestAutoCleanup::setRunRetention(int seconds)
{
	m_runRetentionSeconds.store(seconds);
}

HttpRequestAutoCleanup::~HttpRequestAutoCleanup()
{
	if (!m_connection_id.empty())
		HeldRunRequests::instance().remove(m_connection_id, this);
	// Destructors must not throw: shutdown may already have torn down the timer service.
	try
	{
		// Trigger suicide timer to remove app (avoid using Application lock to access Configuration)
		if (auto app = m_app.lock())
		{
			app->scheduleRemoval(m_runRetentionSeconds.load());
		}
	}
	catch (...)
	{
	}
}

void HttpRequestAutoCleanup::onConnectionClosed(const std::string &connectionId)
{
	for (const auto &request : HeldRunRequests::instance().take(connectionId))
		request->abortDisconnectedRun();
}

void HttpRequestAutoCleanup::abortDisconnectedRun() const
{
	const auto app = m_app.lock();
	if (!app)
		return;
	LOG_WAR << "client disconnected; stopping the on-demand run <" << app->getName()
		   << "> instead of leaving it running for its full lifecycle";
	try
	{
		app->scheduleRemoval(0);
	}
	catch (...)
	{
	}
}

////////////////////////////////////////////////////////////////////////////////
// HttpRequestWithTimeout - HTTP request with timeout support
////////////////////////////////////////////////////////////////////////////////
HttpRequestWithTimeout::HttpRequestWithTimeout(const std::shared_ptr<HttpRequest> &message)
	: HttpRequest(*message), m_timerResponseId(INVALID_TIMER_ID), m_httpRequestReplyFlag(false)
{
}

HttpRequestWithTimeout::~HttpRequestWithTimeout()
{
	// Leak guard via the flag-gated virtual reply() override; no-op if already replied.
	HttpRequest::reply(web::http::status_codes::ServiceUnavailable);
}

bool HttpRequestWithTimeout::initTimer(int timeoutSeconds)
{
	const static char fname[] = "HttpRequestWithTimeout::initTimer() ";

	if (timeoutSeconds <= 0)
	{
		return false;
	}

	// Lambda dispatch so a subclass override of onTimerResponse (the task
	// stream's end{timeout} mapping) is what fires, not the base member.
	const auto onTimer = [this]() { return onTimerResponse(); };
	this->registerTimer(m_timerResponseId, 1000L * timeoutSeconds, 0, fname, onTimer);
	LOG_DBG << fname << "registered timer " << m_timerResponseId << " for request " << this->m_uuid << " with timeout " << timeoutSeconds << " seconds";
	return true;
}

bool HttpRequestWithTimeout::onTimerResponse()
{
	const static char fname[] = "HttpRequestWithTimeout::onTimerResponse() ";
	LOG_DBG << fname << "Request <" << this->m_uuid << "> timed out";

	// Flag-gated via the virtual reply() override; no-op if a worker already replied.
	HttpRequest::reply(web::http::status_codes::RequestTimeout);

	return false;
}

bool HttpRequestWithTimeout::replied() const
{
	return m_httpRequestReplyFlag.load();
}

bool HttpRequestWithTimeout::interrupt()
{
	return HttpRequest::reply(web::http::status_codes::ExpectationFailed);
}

bool HttpRequestWithTimeout::reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
								   const std::map<std::string, std::string> &headers, const web::http::status_code &status, const std::string &bodyType) const
{
	const static char fname[] = "HttpRequestWithTimeout::reply() ";
	LOG_DBG << fname << "Replying to request <" << uuid << ">";

	const_cast<HttpRequestWithTimeout *>(this)->cancelTimer(m_timerResponseId);
	if (!m_httpRequestReplyFlag.exchange(true))
	{
		return HttpRequest::reply(requestUri, uuid, body, headers, status, bodyType);
	}
	return false;
}

////////////////////////////////////////////////////////////////////////////////
// HttpRequestOutputView - handles viewing application output with async response
////////////////////////////////////////////////////////////////////////////////
namespace
{
	// Output long-polls held on a plain HTTP connection, so a client disconnect
	// answers them instead of letting each wait out its timer.
	class HeldOutputViews
	{
	public:
		static HeldOutputViews &instance()
		{
			static HeldOutputViews registry;
			return registry;
		}

		void add(const std::string &connectionId, const std::shared_ptr<HttpRequestOutputView> &view)
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			m_views[connectionId].emplace_back(view.get(), view);
		}

		void remove(const std::string &connectionId, const HttpRequestOutputView *view)
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			const auto it = m_views.find(connectionId);
			if (it == m_views.end())
				return;
			auto &views = it->second;
			views.erase(
				std::remove_if(views.begin(), views.end(),
							   [view](const std::pair<const HttpRequestOutputView *, std::weak_ptr<HttpRequestOutputView>> &entry) { return entry.first == view; }),
				views.end());
			if (views.empty())
				m_views.erase(it);
		}

		std::vector<std::shared_ptr<HttpRequestOutputView>> take(const std::string &connectionId)
		{
			std::vector<std::shared_ptr<HttpRequestOutputView>> alive;
			std::lock_guard<std::mutex> lock(m_mutex);
			const auto it = m_views.find(connectionId);
			if (it == m_views.end())
				return alive;
			for (const auto &entry : it->second)
				if (auto view = entry.second.lock())
					alive.push_back(std::move(view));
			m_views.erase(it);
			return alive;
		}

	private:
		std::mutex m_mutex;
		std::map<std::string, std::vector<std::pair<const HttpRequestOutputView *, std::weak_ptr<HttpRequestOutputView>>>>
			m_views;
	};
} // namespace

HttpRequestOutputView::HttpRequestOutputView(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj)
	: HttpRequest(*message), m_timerResponseId(INVALID_TIMER_ID), m_app(appObj)
{
}

HttpRequestOutputView::~HttpRequestOutputView()
{
	if (!m_connection_id.empty())
		HeldOutputViews::instance().remove(m_connection_id, this);
	unsubscribeRunCompletion();
}

void HttpRequestOutputView::onConnectionClosed(const std::string &connectionId)
{
	const static char fname[] = "HttpRequestOutputView::onConnectionClosed() ";
	const auto views = HeldOutputViews::instance().take(connectionId);
	if (views.empty())
		return;
	LOG_DBG << fname << "connection <" << connectionId << "> closed, answering " << views.size() << " held output views";
	for (const auto &view : views)
		view->response();
}

void HttpRequestOutputView::init()
{
	const static char fname[] = "HttpRequestOutputView::init() ";

	// `position` was never a supported query (stdout_position is); reject it
	// instead of silently ignoring it and returning the wrong page.
	if (m_query.count(HTTP_QUERY_KEY_position) != 0)
		throw std::invalid_argument("unsupported query parameter <position>; use stdout_position");

	// A non-numeric stdout_index would silently read as index 0 downstream; reject
	// it so a client typo cannot fetch the current output instead of the asked page.
	const auto stdoutIndexIt = m_query.find(HTTP_QUERY_KEY_stdout_index);
	if (stdoutIndexIt != m_query.end())
	{
		std::size_t parsed = 0;
		long long index = -1;
		try
		{
			index = std::stoll(stdoutIndexIt->second, &parsed);
		}
		catch (const std::exception &)
		{
			parsed = 0;
		}
		if (index < 0 || parsed != stdoutIndexIt->second.size())
			throw std::invalid_argument("stdout_index must be a non-negative integer");
	}

	auto app = m_app.lock();
	if (!app)
	{
		HttpRequest::reply(web::http::status_codes::ExpectationFailed);
		return;
	}

	// Clamp rather than reject: on multiplexed transports only this timer bounds a held view.
	const size_t timeout = std::min<size_t>(RestHandler::getHttpQueryValue(*this, HTTP_QUERY_KEY_stdout_timeout, 0, 0, 0),
											MAX_OUTPUT_VIEW_TIMEOUT_SECONDS);
	const auto requestedRun = RestHandler::getHttpQueryString(*this, HTTP_QUERY_KEY_process_uuid);
	if (timeout > 0)
	{
		auto weakSelf = std::weak_ptr<HttpRequestOutputView>(std::static_pointer_cast<HttpRequestOutputView>(shared_from_this()));
		const auto subscription = app->subscribeRunCompletion(requestedRun, [weakSelf]()
															  {
			if (auto self = weakSelf.lock())
				self->response(); });
		if (subscription == Application::INVALID_RUN_COMPLETION_SUBSCRIPTION)
		{
			response();
			return;
		}
		m_completionSubscription.store(subscription, std::memory_order_release);
		this->registerTimer(m_timerResponseId, 1000L * timeout, 0, fname, std::bind(&HttpRequestOutputView::onTimerResponse, this));
		if (!isValidTimerId(m_timerResponseId))
		{
			unsubscribeRunCompletion();
			response();
			return;
		}
		if (!m_connection_id.empty())
			HeldOutputViews::instance().add(m_connection_id,
											std::static_pointer_cast<HttpRequestOutputView>(shared_from_this()));
		if (m_responseStarted.load(std::memory_order_acquire))
			this->cancelTimer(m_timerResponseId);

		LOG_DBG << fname << "app <" << app->getName() << "> waiting for run <" << requestedRun
				<< "> completion on connection <" << m_connection_id << ">";
	}
	else
	{
		response();
	}
}

void HttpRequestOutputView::response()
{
	this->cancelTimer(m_timerResponseId);
	onTimerResponse();
}

bool HttpRequestOutputView::onTimerResponse()
{
	const static char fname[] = "HttpRequestOutputView::onTimerResponse() ";
	LOG_DBG << fname << "Responding to output request <" << m_uuid << ">";
	// Keep the request alive while timer cancellation and unsubscription release owners.
	auto self = std::static_pointer_cast<HttpRequestOutputView>(shared_from_this());
	unsubscribeRunCompletion();
	try
	{
		if (!m_responseStarted.exchange(true, std::memory_order_acq_rel))
		{
			auto app = m_app.lock();
			if (!app)
			{
				HttpRequest::reply(web::http::status_codes::ExpectationFailed);
				return false;
			}

			long pos = RestHandler::getHttpQueryPosition(*this, HTTP_QUERY_KEY_stdout_position, 0, 0, 0);
			int index = static_cast<int>(RestHandler::getHttpQueryPosition(*this, HTTP_QUERY_KEY_stdout_index, 0, 0, 0));
			long maxSize = RestHandler::getHttpQueryValue(*this, HTTP_QUERY_KEY_stdout_maxsize, APP_STD_OUT_VIEW_DEFAULT_SIZE, 1024, APP_STD_OUT_VIEW_DEFAULT_SIZE);
			size_t timeout = 0;
			std::string processUuid = RestHandler::getHttpQueryString(*this, HTTP_QUERY_KEY_process_uuid);
			bool outputHtml = RestHandler::getHttpQueryString(*this, HTTP_QUERY_KEY_html).length();
			bool outputJson = RestHandler::getHttpQueryString(*this, HTTP_QUERY_KEY_json).length();

			auto result = app->getOutput(pos, maxSize, processUuid, index, timeout);
			auto output = std::get<0>(result);
			const auto &finished = std::get<1>(result);
			const auto &exitCode = std::get<2>(result);
			if (output.length())
			{
				LOG_DBG << fname << "Retrieved application output with size <" << output.size() << ">";
			}
			std::map<std::string, std::string> headers;
			if (pos)
				headers[HTTP_HEADER_KEY_output_pos] = std::to_string(pos);
			if (finished)
				headers[HTTP_HEADER_KEY_exit_code] = std::to_string(exitCode);
			if (outputHtml)
			{
				// Format output as HTML for Grafana Infinity datasource
				// Reference: https://github.com/yesoreyeram/grafana-infinity-datasource/blob/main/testdata/users.html
				// https://sriramajeyam.com/grafana-infinity-datasource/wiki/html
				static const auto html = Utility::readFileCpp("script/grafana_infinity.html");
				auto lines = Utility::splitString(output, "\n");
				std::stringstream ss;
				for (const auto &line : lines)
				{
					ss << line << "</pre>\n<pre>";
				}
				output = Utility::stringFormat(html.c_str(), app->getName().c_str(), ss.str().c_str());
			}
			else if (outputJson)
			{
				// Convert output lines to JSON array format
				auto lines = Utility::splitString(output, "\n");
				auto jsonArray = nlohmann::json::array();
				for (std::size_t i = 0; i < lines.size(); ++i)
				{
					jsonArray[i] = nlohmann::json{{"index", i + 1}, {"stdout", lines[i]}};
				}
				output = JSON::dump(jsonArray);
			}
			HttpRequest::reply(web::http::status_codes::OK, output, headers);
		}
	}
	catch (const NotFoundException &e)
	{
		// A bad stdout_index or process_uuid is the client's fault, not a broken view.
		LOG_WAR << fname << "Output request <" << m_uuid << "> not found: " << e.what();
		HttpRequest::reply(web::http::status_codes::NotFound, Utility::text2json(e.what()));
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "Failed to respond to output request <" << m_uuid << ">: " << e.what();
		HttpRequest::reply(web::http::status_codes::ExpectationFailed, Utility::text2json(e.what()));
	}
	return false;
}

void HttpRequestOutputView::unsubscribeRunCompletion()
{
	const auto subscription = m_completionSubscription.exchange(
		Application::INVALID_RUN_COMPLETION_SUBSCRIPTION, std::memory_order_acq_rel);
	if (auto app = m_app.lock())
		app->unsubscribeRunCompletion(subscription);
}

////////////////////////////////////////////////////////////////////////////////
// HttpRequestTaskStream - task request parked on an SSE stream
////////////////////////////////////////////////////////////////////////////////
HttpRequestTaskStream::HttpRequestTaskStream(const std::shared_ptr<HttpRequest> &message,
											 const std::shared_ptr<SseSink> &sink, std::string sseStreamId)
	: HttpRequestWithTimeout(message), m_sink(sink), m_sseStreamId(std::move(sseStreamId))
{
}

bool HttpRequestTaskStream::sendPartial(const std::string &payload)
{
	if (!m_sink || !m_sink->isOpen())
		return false;
	nlohmann::json data;
	data["data"] = payload;
	return m_sink->sendEvent("partial", JSON::dump(data));
}

bool HttpRequestTaskStream::onTimerResponse()
{
	// The stream owns the connection: map the timeout onto the terminal
	// end{timeout} frame instead of a plain 408 response.
	const static char fname[] = "HttpRequestTaskStream::onTimerResponse() ";
	LOG_DBG << fname << "Task stream request <" << this->m_uuid << "> timed out";
	reply(m_relative_uri, m_uuid, {}, {}, web::http::status_codes::RequestTimeout, "");
	return false;
}

bool HttpRequestTaskStream::reply(const std::string &requestUri, const std::string &uuid,
								  const std::vector<std::uint8_t> &body, const std::map<std::string, std::string> &headers,
								  const web::http::status_code &status, const std::string &bodyType) const
{
	const static char fname[] = "HttpRequestTaskStream::reply() ";
	LOG_DBG << fname << "Replying to stream request <" << uuid << ">";

	const_cast<HttpRequestTaskStream *>(this)->cancelTimer(m_timerResponseId);
	if (!m_httpRequestReplyFlag.exchange(true))
	{
		const std::string payload(body.begin(), body.end());
		if (status == web::http::status_codes::OK)
		{
			nlohmann::json result;
			result["result"] = payload;
			m_sink->sendEvent("final", JSON::dump(result));
			nlohmann::json end;
			end["reason"] = "final";
			m_sink->sendEvent("end", JSON::dump(end));
		}
		else
		{
			nlohmann::json end;
			end["reason"] = status == web::http::status_codes::RequestTimeout ? "timeout" : "error";
			end["status"] = status;
			end["message"] = payload;
			m_sink->sendEvent("end", JSON::dump(end));
		}
		m_sink->close();
		return true;
	}
	return false;
}

////////////////////////////////////////////////////////////////////////////////
// TaskRequest - manages task request/response flow between clients and server.
// Multiple clients can queue tasks concurrently; the server process fetches
// and replies to them one at a time in FIFO order.
////////////////////////////////////////////////////////////////////////////////

TaskRequest::SupersededRequests TaskRequest::activate(const std::string &processKey)
{
	std::lock_guard<std::mutex> guard(m_mutex);
	if (!processKey.empty() && Utility::secureCompare(processKey, m_processKey))
		return {};
	m_processKey = processKey;
	return SupersededRequests{{std::move(m_fetchTask), std::move(m_replyTask)}};
}

void TaskRequest::terminate()
{
	std::queue<std::shared_ptr<HttpRequestWithTimeout>> pending;
	std::shared_ptr<HttpRequestWithTimeout> fetchTask;
	std::shared_ptr<HttpRequestWithTimeout> replyTask;
	std::shared_ptr<HttpRequestWithTimeout> activeTask;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		m_processKey.clear();
		fetchTask = std::move(m_fetchTask);
		replyTask = std::move(m_replyTask);
		activeTask = std::move(m_activeTask);
		pending.swap(m_taskQueue);
	}
	if (fetchTask)
		fetchTask->interrupt();
	if (replyTask)
		replyTask->interrupt();
	if (activeTask)
		activeTask->interrupt();
	while (!pending.empty())
	{
		pending.front()->interrupt();
		pending.pop();
	}
}

void TaskRequest::sendTask(std::shared_ptr<HttpRequestWithTimeout> &taskRequest)
{
	const static char fname[] = "TaskRequest::sendTask() ";
	std::shared_ptr<HttpRequestWithTimeout> fetchTask;
	std::shared_ptr<HttpRequestWithTimeout> previousReply;
	bool queueFull = false;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		if (m_processKey.empty())
			throw std::invalid_argument("No process running");
		++m_taskId;

		// If the server is already waiting for a task, claim it under the state lock.
		if (m_fetchTask)
		{
			m_activeTask = taskRequest;
			previousReply = std::move(m_replyTask);
			fetchTask = std::move(m_fetchTask);
		}
		else if (m_taskQueue.size() >= 512)
		{
			queueFull = true;
		}
		else
		{
			m_taskQueue.push(taskRequest);
			LOG_DBG << fname << "queued task (queue size: " << m_taskQueue.size() << ")";
		}
	}

	if (fetchTask)
	{
		LOG_DBG << fname << "deliver to waiting fetch: " << fetchTask->m_method << " " << fetchTask->m_relative_uri;
		fetchTask->reply(web::http::status_codes::OK, *taskRequest->m_body);
	}
	else if (queueFull)
	{
		LOG_WAR << fname << "task queue full (512), rejecting";
		taskRequest->reply(web::http::status_codes::ServiceUnavailable, Utility::text2json("task queue full, try again later"));
	}
}

bool TaskRequest::deleteTask()
{
	// Cancel only the in-flight (active) task — the one currently dispatched to
	// the server process. Queued tasks belong to other clients still blocking on
	// their own requests and each carry their own timeout, so they are left
	// intact: one client's cancel must not abort everyone else's pending work.
	// Full teardown of the queue happens in terminate() on app stop/remove.
	std::shared_ptr<HttpRequestWithTimeout> activeTask;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		activeTask = std::move(m_activeTask);
	}
	return activeTask && activeTask->interrupt();
}

bool TaskRequest::deleteTask(const std::string &sseStreamId)
{
	// A vanished stream client may cancel only its own in-flight request; when
	// it was merely queued, the active task belongs to someone else.
	std::shared_ptr<HttpRequestWithTimeout> activeTask;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		if (m_activeTask && m_activeTask->sseStreamId() == sseStreamId)
			activeTask = std::move(m_activeTask);
	}
	return activeTask && activeTask->interrupt();
}

void TaskRequest::verifyProcessKeyLocked(const std::string &processKey) const
{
	if (processKey.empty() || !Utility::secureCompare(processKey, m_processKey))
		throw std::runtime_error("Process key mismatch");
}

void TaskRequest::partialReply(const std::string &processKey, const std::string &payload, bool &delivered)
{
	const static char fname[] = "TaskRequest::partialReply() ";
	std::shared_ptr<HttpRequestWithTimeout> active;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		verifyProcessKeyLocked(processKey);
		active = m_activeTask;
	}
	const auto stream = std::dynamic_pointer_cast<HttpRequestTaskStream>(active);
	if (stream)
	{
		delivered = stream->sendPartial(payload);
		if (!delivered)
			LOG_DBG << fname << "stream caller gone; partial dropped";
	}
	else
	{
		delivered = false;
		LOG_DBG << fname << "caller is not streaming; partial ignored";
	}
}

void TaskRequest::fetchTask(const std::string &processKey, std::shared_ptr<void> &serverRequest)
{
	const static char fname[] = "TaskRequest::fetchTask() ";
	std::shared_ptr<HttpRequestWithTimeout> fetchTask;
	std::shared_ptr<HttpRequestWithTimeout> activeTask;
	std::shared_ptr<HttpRequestWithTimeout> previousFetch;
	std::shared_ptr<HttpRequestWithTimeout> previousReply;
	std::shared_ptr<HttpRequestWithTimeout> repliedActive;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		verifyProcessKeyLocked(processKey);
		previousFetch = std::move(m_fetchTask);
		m_fetchTask = std::static_pointer_cast<HttpRequestWithTimeout>(serverRequest);
		previousReply = std::move(m_replyTask);

		// A restarted worker must receive the existing in-flight task before the
		// queued tail; only advance FIFO after that task has replied.
		repliedActive = releaseRepliedRequestLocked(m_activeTask);
		if (!m_activeTask && !m_taskQueue.empty())
		{
			m_activeTask = m_taskQueue.front();
			m_taskQueue.pop();
		}
		if (m_activeTask)
		{
			activeTask = m_activeTask;
			fetchTask = std::move(m_fetchTask);
		}
	}

	if (fetchTask)
	{
		LOG_DBG << fname << "deliver task: " << fetchTask->m_method << " " << fetchTask->m_relative_uri;
		fetchTask->reply(web::http::status_codes::OK, *activeTask->m_body);
	}
	// Otherwise m_fetchTask stays set — will be satisfied by the next sendTask.
}

void TaskRequest::replyTask(const std::string &processKey, std::shared_ptr<void> &serverRequest)
{
	const static char fname[] = "TaskRequest::replyTask() ";
	std::shared_ptr<HttpRequestWithTimeout> replyTask;
	std::shared_ptr<HttpRequestWithTimeout> activeTask;
	std::shared_ptr<HttpRequestWithTimeout> previousReply;
	std::shared_ptr<HttpRequestWithTimeout> repliedActive;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		verifyProcessKeyLocked(processKey);
		previousReply = std::move(m_replyTask);
		m_replyTask = std::static_pointer_cast<HttpRequestWithTimeout>(serverRequest);
		repliedActive = releaseRepliedRequestLocked(m_activeTask);
		replyTask = std::move(m_replyTask);
		activeTask = std::move(m_activeTask);
	}

	if (!activeTask)
	{
		LOG_WAR << fname << "no client request waiting for response";
		replyTask->reply(web::http::status_codes::ExpectationFailed, Utility::text2json("no message request from client waiting for response"));
		return;
	}
	LOG_DBG << fname << "respond to client: " << activeTask->m_method << " " << activeTask->m_relative_uri;

	// Forward the server's reply to the original client request.
	activeTask->reply(web::http::status_codes::OK, *replyTask->m_body);

	// Acknowledge server's reply.
	replyTask->reply(web::http::status_codes::OK);
}

std::shared_ptr<HttpRequestWithTimeout> TaskRequest::releaseRepliedRequestLocked(
	std::shared_ptr<HttpRequestWithTimeout> &request)
{
	const static char fname[] = "TaskRequest::releaseRepliedRequestLocked() ";

	if (request && request->replied())
	{
		LOG_WAR << fname << "clean replied request: " << request->m_uuid << " " << request->m_method << " " << request->m_relative_uri;
		return std::move(request);
	}
	return {};
}

std::tuple<int, std::string> TaskRequest::taskStatus()
{
	std::shared_ptr<HttpRequestWithTimeout> repliedActive;
	std::tuple<int, std::string> result;
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		repliedActive = releaseRepliedRequestLocked(m_activeTask);

		if (m_fetchTask)
			result = std::make_tuple(m_taskId, "idle");
		else if (m_activeTask || !m_taskQueue.empty())
			result = std::make_tuple(m_taskId, "busy");
		else
			result = std::make_tuple(m_taskId, "");
	}
	return result;
}

// src/daemon/rest/http/HttpRequest.cpp
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h> // inet_pton
#endif

#include "../../../common/Utility.h"
#include "../../../common/json.h"
#include "../../Configuration.h"
#include "../../application/Application.h"
#include "../../security/HMACVerifier.h"
#include "../event/Data.h"
#include "ReplyContext.h"
#include "../RestParams.h"
#include "SseSink.h"
#include "../event/Worker.h"

#include "HttpRequest.h"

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

HttpRequest::HttpRequest(Request &&request)
	: m_uuid(std::move(request.uuid)), m_method(std::move(request.http_method)),
	  m_relative_uri(std::move(request.request_uri)), m_remote_address(std::move(request.client_addr)),
	  m_connection_id(std::move(request.connection_id)),
	  m_body(std::make_shared<std::vector<std::uint8_t>>(
		  std::move(request.body))), // When HttpRequest is copied, m_body only copies the shared_ptr
	  m_query(std::move(request.query)), m_headers(std::move(request.headers)), m_wsReplyContext(nullptr)
{
}

HttpRequest::~HttpRequest() {}

void HttpRequest::setReplyMetricCallback(std::function<void(int)> callback)
{
	m_replyMetric = std::make_shared<HttpReplyMetricState>(std::move(callback));
}

void HttpRequest::notifyReply(int status) const
{
	if (m_replyMetric)
		m_replyMetric->notify(status);
}

Json::Value HttpRequest::extractJson() const
{
	const static char fname[] = "HttpRequest::extractJson() ";
	// A malformed body is a client fault: throw std::invalid_argument so
	// the RestRouter dispatch maps it to 400. jsoncpp's error text is an
	// implementation detail and stays in the server log.
	try
	{
		return JSON::parse(reinterpret_cast<const char *>(m_body->data()), m_body->size());
	}
	catch (const std::invalid_argument &e)
	{
		// JSON::parse reports malformed input this way; anything else stays a
		// server fault and keeps its 500 mapping.
		LOG_DBG << fname << "Invalid request body: " << e.what();
		throw std::invalid_argument("request body is not valid JSON");
	}
}

Json::Value HttpRequest::extractJsonObject() const
{
	const static char fname[] = "HttpRequest::extractJsonObject() ";
	auto body = extractJson();
	// Handlers read member names; answer non-object roots consistently instead
	// of leaking the getMemberNames() type error.
	if (!body.isObject())
	{
		LOG_DBG << fname << "Request body type <" << body.type() << "> is not an object";
		throw std::invalid_argument("request body must be a JSON object");
	}
	return body;
}

bool HttpRequest::reply(web::http::status_code status) const { return reply(m_relative_uri, m_uuid, {}, {}, status, ""); }

bool HttpRequest::reply(web::http::status_code status, const Json::Value &body_data) const
{
	return reply(status, body_data, {});
}

bool HttpRequest::reply(web::http::status_code status, const std::vector<std::uint8_t> &body_data) const
{
	return reply(m_relative_uri, m_uuid, body_data, {}, status, web::http::mime_types::application_octetstream);
}

bool HttpRequest::reply(web::http::status_code status, const Json::Value &body_data,
						const std::map<std::string, std::string> &headers) const
{
	// JSON::dump sanitizes invalid UTF-8 to U+FFFD: a reply must never fail on
	// non-UTF-8 argv or stdout (the pstree scenario).
	const auto body = JSON::dump(body_data);
	const auto bodyBytes = std::vector<std::uint8_t>(body.begin(), body.end());
	return reply(m_relative_uri, m_uuid, bodyBytes, headers, status, web::http::mime_types::application_json);
}

bool HttpRequest::reply(web::http::status_code status, std::string &body_data, const std::string &content_type) const
{
	return reply(status, body_data, {}, content_type);
}

bool HttpRequest::reply(web::http::status_code status, const std::string &body_data,
						const std::map<std::string, std::string> &headers, const std::string &content_type) const
{
	const auto bodyBytes = std::vector<std::uint8_t>(body_data.begin(), body_data.end());
	return reply(m_relative_uri, m_uuid, bodyBytes, headers, status, content_type);
}

std::shared_ptr<HttpRequest> HttpRequest::deserialize(const std::string &input, std::shared_ptr<WSS::ReplyContext> ctx)
{
	const static char fname[] = "HttpRequest::deserialize() ";

	Request req;
	if (req.deserialize(input))
	{
		auto request = std::make_shared<HttpRequest>(std::move(req));
		request->m_wsReplyContext = std::move(ctx);
		if (request->m_wsReplyContext &&
			request->m_wsReplyContext->getProtocolType() == WSS::ReplyContext::ProtocolType::Framed)
		{
			// A WebSocket frame can self-declare Request.client_addr. Replace it with
			// connection metadata captured from the actual server-side socket.
			request->m_remote_address = request->m_wsReplyContext->getPeerAddress();
			if (!request->m_wsReplyContext->getPrincipalId().empty())
				request->bindTransportPrincipal(request->m_wsReplyContext->getPrincipalId());
		}
		return request;
	}
	else
	{
		LOG_ERR << fname << "Failed to decode request data";
	}
	return nullptr;
}

void HttpRequest::bindTransportPrincipal(std::string principalId) { m_transportPrincipalId = std::move(principalId); }

bool HttpRequest::isPersistentClientTransport() const
{
	return m_wsReplyContext && m_wsReplyContext->getProtocolType() == WSS::ReplyContext::ProtocolType::Framed;
}

bool HttpRequest::isLoopbackPeer(const std::string &addr)
{
	// The whole 127.0.0.0/8 block is loopback (RFC 1122), plus ::1 and the
	// v4-mapped ::ffff:127.x.x.x a dual-stack listener reports.
	unsigned char bytes[16] = {};
	if (addr.find(':') != std::string::npos)
	{
		if (::inet_pton(AF_INET6, addr.c_str(), bytes) != 1)
			return false;
		static const unsigned char ipv6Loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
		static const unsigned char v4Mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
		if (std::memcmp(bytes, ipv6Loopback, sizeof(ipv6Loopback)) == 0)
			return true;
		return std::memcmp(bytes, v4Mapped, sizeof(v4Mapped)) == 0 && bytes[12] == 127;
	}

	in_addr v4 = {};
	if (::inet_pton(AF_INET, addr.c_str(), &v4) != 1)
		return false;
	return (ntohl(v4.s_addr) & 0xff000000U) == 0x7f000000U;
}

bool HttpRequest::isManagedPrivateTransport() const { return isLoopbackPeer(m_remote_address); }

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

const Json::Value HttpRequest::emptyJsonMessage()
{
	Json::Value emptyBody;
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
	for (const auto &[key, value] : m_query)
		LOG_DBG << fname << "m_query:" << key << "=" << (key == "process_key" ? "<redacted>" : value);
	// for (const auto &h : m_headers)
	//	LOG_DBG << fname << "m_headers:" << h.first << "=" << h.second;
}

bool HttpRequest::reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
						const std::map<std::string, std::string> &headers, const web::http::status_code &status,
						const std::string &bodyType) const
{
	const static char fname[] = "HttpRequest::reply() ";
	LOG_DBG << fname << "Replying status <" << status << "> to request <" << uuid << "> for <" << requestUri << ">";

	auto response = std::make_unique<Response>();
	// Fill response data
	response->uuid = uuid;
	response->request_uri = requestUri;
	response->headers = headers;
	response->http_status = status;
	response->body_msg_type = bodyType;
	// The file route is method-addressed: only the POST (upload) arm carries the
	// upload request headers (mode/overwrite) into the reply path.
	if (requestUri == REST_PATH_FILES && m_method == web::http::methods::POST)
		response->file_upload_request_headers = m_headers;

	if (m_wsReplyContext)
	{
		if (m_wsReplyContext->getProtocolType() == WSS::ReplyContext::ProtocolType::Http)
		{
			// HTTP protocol
			response->applyCorsHeaders(m_headers.get(web::http::header_names::origin));
			response->applySecurityHeaders();
			m_wsReplyContext->replyHTTP(std::to_string(status), std::string(body.begin(), body.end()),
										std::move(response->headers), std::string(bodyType));
			notifyReply(status);
			return true;
		}
		else if (m_wsReplyContext->getProtocolType() == WSS::ReplyContext::ProtocolType::Framed)
		{
			// Framed protocol serializes the whole Response, including its body
			response->body = body;
			m_wsReplyContext->notifyResponse(*response);
			m_wsReplyContext->replyWebSocket(*response, false, true);
			notifyReply(status);
			return true;
		}
		else
		{
			LOG_ERR << fname << "Unknown reply context protocol type";
			return false;
		}
	}

	return false;
}

void HttpRequest::verifyHMAC() const
{
	const auto agent = Configuration::instance()->getApp(SEPARATE_AGENT_APP_NAME, false);
	const auto hmacHeader = this->m_headers.find(HMAC_HTTP_HEADER);
	if (!agent || hmacHeader == this->m_headers.end() || !agent->verifyProcessProof(this->m_uuid, hmacHeader->second))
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
		std::lock_guard lock(m_mutex);
		m_requests[connectionId].emplace_back(request.get(), request);
	}

	void remove(const std::string &connectionId, const HttpRequestAutoCleanup *request)
	{
		std::lock_guard lock(m_mutex);
		const auto it = m_requests.find(connectionId);
		if (it == m_requests.end())
			return;
		auto &requests = it->second;
		requests.erase(std::remove_if(requests.begin(), requests.end(),
									  [request](const auto &entry) { return entry.first == request; }),
					   requests.end());
		if (requests.empty())
			m_requests.erase(it);
	}

	std::vector<std::shared_ptr<HttpRequestAutoCleanup>> take(const std::string &connectionId)
	{
		std::vector<std::shared_ptr<HttpRequestAutoCleanup>> alive;
		std::lock_guard lock(m_mutex);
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

HttpRequestAutoCleanup::HttpRequestAutoCleanup(const std::shared_ptr<HttpRequest> &message,
											   const std::shared_ptr<Application> &appObj)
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

	this->registerTimer(m_timerResponseId, 1000L * timeoutSeconds, 0, fname,
						std::bind(&HttpRequestWithTimeout::onTimerResponse, this));
	LOG_DBG << fname << "registered timer " << m_timerResponseId << " for request " << this->m_uuid << " with timeout "
			<< timeoutSeconds << " seconds";
	return true;
}

bool HttpRequestWithTimeout::onTimerResponse()
{
	const static char fname[] = "HttpRequestWithTimeout::onTimerResponse() ";
	LOG_DBG << fname << "Request <" << this->m_uuid << "> timed out";

	// Flag-gated via the virtual reply() override; no-op if a worker already replied.
	// Say why, so a caller sees more than a bare 408 (the workflow engine surfaces this text).
	HttpRequest::reply(web::http::status_codes::RequestTimeout,
					   Utility::text2json("task timed out: the application did not reply within the requested timeout"));

	return false;
}

bool HttpRequestWithTimeout::replied() const { return m_httpRequestReplyFlag.load(); }

bool HttpRequestWithTimeout::interrupt()
{
	return HttpRequest::reply(web::http::status_codes::ExpectationFailed,
							  Utility::text2json("task interrupted: the application stopped or the task was cancelled"));
}

void HttpRequestWithTimeout::abandon()
{
	cancelTimer(m_timerResponseId);
	m_httpRequestReplyFlag.store(true);
}

bool HttpRequestWithTimeout::reply(const std::string &requestUri, const std::string &uuid,
								   const std::vector<std::uint8_t> &body, const std::map<std::string, std::string> &headers,
								   const web::http::status_code &status, const std::string &bodyType) const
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
	// Output views held on a plain HTTP connection, indexed by that connection so its
	// close can answer them at once. Multiplexed transports register nothing.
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
			std::lock_guard lock(m_mutex);
			m_views[connectionId].emplace_back(view.get(), view);
		}

		void remove(const std::string &connectionId, const HttpRequestOutputView *view)
		{
			std::lock_guard lock(m_mutex);
			const auto it = m_views.find(connectionId);
			if (it == m_views.end())
				return;
			auto &views = it->second;
			views.erase(
				std::remove_if(views.begin(), views.end(), [view](const auto &entry) { return entry.first == view; }),
				views.end());
			if (views.empty())
				m_views.erase(it);
		}

		std::vector<std::shared_ptr<HttpRequestOutputView>> take(const std::string &connectionId)
		{
			std::vector<std::shared_ptr<HttpRequestOutputView>> alive;
			std::lock_guard lock(m_mutex);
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

HttpRequestOutputView::HttpRequestOutputView(const std::shared_ptr<HttpRequest> &message,
											 const std::shared_ptr<Application> &appObj)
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
	if (auto it = m_query.find(HTTP_QUERY_KEY_stdout_index); it != m_query.end())
	{
		std::size_t parsed = 0;
		long long index = -1;
		try
		{
			index = std::stoll(it->second, &parsed);
		}
		catch (const std::exception &)
		{
			parsed = 0;
		}
		if (index < 0 || parsed != it->second.size())
			throw std::invalid_argument("stdout_index must be a non-negative integer");
	}

	auto app = m_app.lock();
	if (!app)
	{
		HttpRequest::reply(web::http::status_codes::ExpectationFailed);
		return;
	}

	// Clamp rather than reject: on multiplexed transports only this timer bounds a held view.
	const size_t timeout = std::min<size_t>(RestParams(*this).duration(HTTP_QUERY_KEY_stdout_timeout, 0, 0, 0),
											MAX_OUTPUT_VIEW_TIMEOUT_SECONDS);
	const auto requestedRun = RestParams(*this).string(HTTP_QUERY_KEY_process_uuid);
	if (timeout > 0)
	{
		auto weakSelf =
			std::weak_ptr<HttpRequestOutputView>(std::static_pointer_cast<HttpRequestOutputView>(shared_from_this()));
		const auto subscription = app->subscribeRunCompletion(requestedRun,
															  [weakSelf]()
															  {
																  if (auto self = weakSelf.lock())
																	  self->response();
															  });
		if (subscription == Application::INVALID_RUN_COMPLETION_SUBSCRIPTION)
		{
			response();
			return;
		}
		m_completionSubscription.store(subscription, std::memory_order_release);
		this->registerTimer(m_timerResponseId, 1000L * timeout, 0, fname,
							std::bind(&HttpRequestOutputView::onTimerResponse, this));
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

			long pos = RestParams(*this).integer(HTTP_QUERY_KEY_stdout_position, 0, 0, 0);
			int index = static_cast<int>(RestParams(*this).integer(HTTP_QUERY_KEY_stdout_index, 0, 0, 0));
			long maxSize = RestParams(*this).duration(
					HTTP_QUERY_KEY_stdout_maxsize, APP_STD_OUT_VIEW_DEFAULT_SIZE, 1024, APP_STD_OUT_VIEW_DEFAULT_SIZE);
			size_t timeout = 0;
			std::string processUuid = RestParams(*this).string(HTTP_QUERY_KEY_process_uuid);
			bool outputHtml = RestParams(*this).string(HTTP_QUERY_KEY_html).length();
			bool outputJson = RestParams(*this).string(HTTP_QUERY_KEY_json).length();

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
				static const auto html =
					Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "grafana_infinity.html").string());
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
				auto jsonArray = Json::Value(Json::arrayValue);
				for (std::size_t i = 0; i < lines.size(); ++i)
				{
					jsonArray[(Json::ArrayIndex)i]["index"] = (Json::Int64)i + 1;
					jsonArray[(Json::ArrayIndex)i]["stdout"] = lines[i];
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
	const auto subscription =
		m_completionSubscription.exchange(Application::INVALID_RUN_COMPLETION_SUBSCRIPTION, std::memory_order_acq_rel);
	if (auto app = m_app.lock())
		app->unsubscribeRunCompletion(subscription);
}

////////////////////////////////////////////////////////////////////////////////
// TaskRequest - manages task request/response flow between clients and server.
// Multiple clients can queue tasks concurrently; the server process fetches
// and replies to them one at a time in FIFO order.
////////////////////////////////////////////////////////////////////////////////

////////////////////////////////////////////////////////////////////////////////
// HttpRequestTaskStream - task request parked on an SSE stream
////////////////////////////////////////////////////////////////////////////////
HttpRequestTaskStream::HttpRequestTaskStream(const std::shared_ptr<HttpRequest> &message, std::shared_ptr<SseSink> sink,
											   std::string sseStreamId)
	: HttpRequestWithTimeout(message), m_sink(std::move(sink)), m_sseStreamId(std::move(sseStreamId))
{
}

bool HttpRequestTaskStream::sendPartial(std::string_view payload)
{
	if (!m_sink || !m_sink->isOpen())
		return false;
	const char *begin = payload.empty() ? "" : payload.data();
	Json::Value data;
	data["data"] = Json::Value(begin, begin + payload.size());
	return m_sink->sendEvent("partial", JSON::dump(data));
}

TaskRequest::SupersededRequests TaskRequest::activate(const std::string &processKey)
{
	std::lock_guard guard(m_mutex);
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
		std::lock_guard guard(m_mutex);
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
		std::lock_guard guard(m_mutex);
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
		taskRequest->reply(web::http::status_codes::ServiceUnavailable,
						   Utility::text2json("task queue full, try again later"));
	}
}

void TaskRequest::verifyProcessKeyLocked(const std::string &processKey) const
{
	if (processKey.empty() || !Utility::secureCompare(processKey, m_processKey))
		throw std::runtime_error("Process key mismatch");
}

void TaskRequest::partialReply(const std::string &processKey, std::string_view payload, bool &delivered)
{
	const static char fname[] = "TaskRequest::partialReply() ";
	std::shared_ptr<HttpRequestWithTimeout> active;
	{
		std::lock_guard guard(m_mutex);
		verifyProcessKeyLocked(processKey);
		active = m_activeTask;
	}
	if (auto stream = std::dynamic_pointer_cast<HttpRequestTaskStream>(active))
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

bool TaskRequest::deleteTask()
{
	// Cancel only the in-flight (active) task — the one currently dispatched to
	// the server process. Queued tasks belong to other clients still blocking on
	// their own requests and each carry their own timeout, so they are left
	// intact: one client's cancel must not abort everyone else's pending work.
	// Full teardown of the queue happens in terminate() on app stop/remove.
	std::shared_ptr<HttpRequestWithTimeout> activeTask;
	{
		std::lock_guard guard(m_mutex);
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
		std::lock_guard guard(m_mutex);
		if (m_activeTask && m_activeTask->sseStreamId() == sseStreamId)
			activeTask = std::move(m_activeTask);
	}
	return activeTask && activeTask->interrupt();
}

void TaskRequest::fetchTask(const std::string &processKey, std::shared_ptr<void> &serverRequest)
{
	const static char fname[] = "TaskRequest::fetchTask() ";
	std::shared_ptr<HttpRequestWithTimeout> fetchTask;
	std::shared_ptr<HttpRequestWithTimeout> activeTask;
	std::shared_ptr<HttpRequestWithTimeout> previousFetch;
	std::shared_ptr<HttpRequestWithTimeout> previousReply;
	std::shared_ptr<HttpRequestWithTimeout> repliedActive;
	std::vector<std::shared_ptr<HttpRequestWithTimeout>> abandoned; // released outside the lock
	{
		std::lock_guard guard(m_mutex);
		verifyProcessKeyLocked(processKey);
		previousFetch = std::move(m_fetchTask);
		m_fetchTask = std::static_pointer_cast<HttpRequestWithTimeout>(serverRequest);
		previousReply = std::move(m_replyTask);

		// A restarted worker must receive the existing in-flight task before the
		// queued tail; only advance FIFO after that task has replied.
		repliedActive = releaseRepliedRequestLocked(m_activeTask);
		// A queued client that already timed out (408) is gone: never hand its task to
		// the worker — it would do work (and an LLM worker would pay for it) that nobody
		// receives, while real requests wait behind it.
		while (!m_taskQueue.empty() && m_taskQueue.front()->replied())
		{
			LOG_WAR << fname << "dropping queued task whose client already timed out: " << m_taskQueue.front()->m_uuid;
			abandoned.push_back(std::move(m_taskQueue.front()));
			m_taskQueue.pop();
		}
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
		std::lock_guard guard(m_mutex);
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
		replyTask->reply(web::http::status_codes::ExpectationFailed,
						 Utility::text2json("no message request from client waiting for response"));
		return;
	}
	LOG_DBG << fname << "respond to client: " << activeTask->m_method << " " << activeTask->m_relative_uri;

	// Forward the server's reply to the original client request.
	activeTask->reply(web::http::status_codes::OK, *replyTask->m_body);

	// Acknowledge server's reply.
	replyTask->reply(web::http::status_codes::OK);
}

std::shared_ptr<HttpRequestWithTimeout>
TaskRequest::releaseRepliedRequestLocked(std::shared_ptr<HttpRequestWithTimeout> &request)
{
	const static char fname[] = "TaskRequest::releaseRepliedRequestLocked() ";

	if (request && request->replied())
	{
		LOG_WAR << fname << "clean replied request: " << request->m_uuid << " " << request->m_method << " "
				<< request->m_relative_uri;
		return std::move(request);
	}
	return {};
}

std::tuple<int, std::string> TaskRequest::taskStatus()
{
	std::shared_ptr<HttpRequestWithTimeout> repliedActive;
	std::tuple<int, std::string> result;
	{
		std::lock_guard guard(m_mutex);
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

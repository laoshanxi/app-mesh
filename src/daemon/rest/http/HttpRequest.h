#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <string_view>
#include <vector>

#include <json/json.h>

#include "../../../common/HttpHeaderMap.h"
#include "../../../common/TimerHandler.h"
#include "../../../common/Utility.h"
#include "../event/Data.h"

class WebSocketSession;
struct HttpReplyMetricState;
namespace WSS
{
	class ReplyContext;
}

class HttpRequest
{
public:
	explicit HttpRequest(Request &&request);

	virtual ~HttpRequest();

	/// Extract and parse the HTTP body as JSON; malformed input throws std::invalid_argument.
	Json::Value extractJson() const;

	/// Same as extractJson(), but rejects a non-object root with "request body must be a JSON object".
	Json::Value extractJsonObject() const;

	bool reply(web::http::status_code status) const;

	bool reply(web::http::status_code status, const Json::Value &body_data) const;

	bool reply(web::http::status_code status, const std::vector<std::uint8_t> &body_data) const;

	bool reply(web::http::status_code status, const Json::Value &body_data,
			   const std::map<std::string, std::string> &headers) const;

	/// Callers need not block until the response is sent before body_data is destroyed.
	bool reply(web::http::status_code status, std::string &body_data,
			   const std::string &content_type = web::http::mime_types::text_plain_utf8) const;

	bool reply(web::http::status_code status, const std::string &body_data,
			   const std::map<std::string, std::string> &headers,
			   const std::string &content_type = web::http::mime_types::text_plain_utf8) const;

	static std::shared_ptr<HttpRequest> deserialize(const std::string &input, std::shared_ptr<WSS::ReplyContext> ctx);
	std::string serialize() const;
	static const Json::Value emptyJsonMessage();
	void dump() const;
	void verifyHMAC() const;
	/// Reply metric callback; zero status means no response was sent.
	void setReplyMetricCallback(std::function<void(int)> callback);

	virtual bool reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
					   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
					   const std::string &bodyType) const;

	const std::shared_ptr<WSS::ReplyContext> &wsReplyContext() const { return m_wsReplyContext; }
	bool isPersistentClientTransport() const;
	const std::string &transportPrincipalId() const { return m_transportPrincipalId; }
	/// Mark a loopback-only WebSocket session that is restricted to managed worker RPC.
	bool isManagedPrivateTransport() const;
	/// True for the loopback peer addresses 127.0.0.1, ::1 and ::ffff:127.0.0.1.
	static bool isLoopbackPeer(const std::string &addr);
	/// Keep a sync reply's on-demand run readable for paging; no-op for requests without a run.
	virtual void setRunRetention(int seconds) {}

	std::string m_uuid;
	web::http::method m_method;
	std::string m_relative_uri;
	std::string m_remote_address;
	std::string m_connection_id;
	std::shared_ptr<std::vector<std::uint8_t>> m_body;
	std::map<std::string, std::string> m_query;
	HttpHeaderMap m_headers;

private:
	void notifyReply(int status) const;
	void bindTransportPrincipal(std::string principalId);
	std::shared_ptr<HttpReplyMetricState> m_replyMetric;
	std::shared_ptr<WSS::ReplyContext> m_wsReplyContext;
	std::string m_transportPrincipalId;
};

class Application;

class HttpRequestAutoCleanup : public HttpRequest
{
public:
	explicit HttpRequestAutoCleanup(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj);
	virtual ~HttpRequestAutoCleanup();

	static void onConnectionClosed(const std::string &connectionId);
	/// Pin the request to its connection so onConnectionClosed can find it; call once after construction.
	static void holdForDisconnect(const std::shared_ptr<HttpRequestAutoCleanup> &request);

	void setRunRetention(int seconds) override;

private:
	void abortDisconnectedRun() const;

	std::weak_ptr<Application> m_app;
	std::atomic<int> m_runRetentionSeconds{0};
};

class HttpRequestWithTimeout : public HttpRequest, public TimerHandler
{
public:
	using HttpRequest::reply;
	explicit HttpRequestWithTimeout(const std::shared_ptr<HttpRequest> &message);
	virtual ~HttpRequestWithTimeout();

	bool initTimer(int timeoutSeconds);

	bool onTimerResponse();
	bool replied() const;

	/// Interrupt this request with ExpectationFailed status.
	bool interrupt();
	void abandon();
	/// Non-empty only for a parked SSE stream request: the sink marker that lets a disconnect cancel its own task.
	virtual std::string sseStreamId() const { return {}; }

protected:
	virtual bool reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
					   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
					   const std::string &bodyType) const override;

private:
	mutable std::atomic_long m_timerResponseId;
	mutable std::atomic<bool> m_httpRequestReplyFlag;
};

class HttpRequestOutputView : public HttpRequest, public TimerHandler
{
public:
	explicit HttpRequestOutputView(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj);
	~HttpRequestOutputView();
	void init();

	void response();

	bool onTimerResponse();

	static void onConnectionClosed(const std::string &connectionId);

private:
	void unsubscribeRunCompletion();

	std::atomic_long m_timerResponseId;
	std::weak_ptr<Application> m_app;
	std::atomic<std::uint64_t> m_completionSubscription{0};
	std::atomic_bool m_responseStarted{false};
};

class HttpRequestTaskStream : public HttpRequestWithTimeout
{
public:
	HttpRequestTaskStream(const std::shared_ptr<HttpRequest> &message, std::shared_ptr<class SseSink> sink,
						  std::string sseStreamId);
	~HttpRequestTaskStream() override = default;

	/// Emit one "partial" event; returns false when the stream is gone.
	bool sendPartial(std::string_view payload);
	std::string sseStreamId() const override { return m_sseStreamId; }

private:
	std::shared_ptr<class SseSink> m_sink;
	std::string m_sseStreamId;
};

class TaskRequest
{
public:
	using SupersededRequests = std::array<std::shared_ptr<HttpRequestWithTimeout>, 2>;

	TaskRequest() = default;
	virtual ~TaskRequest() = default;

	SupersededRequests activate(const std::string &processKey);
	void terminate();

	void sendTask(std::shared_ptr<HttpRequestWithTimeout> &taskRequest);
	bool deleteTask();
	/// Cancel the active task only when it is the stream's own request; another client's disconnect must not abort it.
	bool deleteTask(const std::string &sseStreamId);
	void fetchTask(const std::string &processKey, std::shared_ptr<void> &serverRequest);
	void replyTask(const std::string &processKey, std::shared_ptr<void> &serverRequest);
	/// Worker incremental result (X-Appmesh-Process-Key auth): deliver to the in-flight streaming caller, else ignore.
	void partialReply(const std::string &processKey, std::string_view payload, bool &delivered);
	std::tuple<int, std::string> taskStatus();

private:
	std::shared_ptr<HttpRequestWithTimeout> releaseRepliedRequestLocked(std::shared_ptr<HttpRequestWithTimeout> &request);
	/// Throw when the worker's process key does not match the accepted one; call with m_mutex held.
	void verifyProcessKeyLocked(const std::string &processKey) const;

	std::mutex m_mutex;
	std::string m_processKey;
	std::queue<std::shared_ptr<HttpRequestWithTimeout>> m_taskQueue;
	std::shared_ptr<HttpRequestWithTimeout> m_activeTask;
	std::shared_ptr<HttpRequestWithTimeout> m_fetchTask;
	std::shared_ptr<HttpRequestWithTimeout> m_replyTask;
	int m_taskId{0};
};

// src/daemon/rest/HttpRequest.h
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
#include <vector>

#include <nlohmann/json.hpp>

#include "../../common/HttpHeaderMap.h"
#include "../../common/TimerHandler.h"
#include "../../common/Utility.h"
#include "Data.h"

class WebSocketSession;
struct HttpReplyMetricState;

// HttpRequest is a wrapper of <web::http::http_request>
//   - Used for REST server to forward requests to TCP server and wait for TCP result before responding to REST client
//   - Used for TCP server to send results to REST server
//   - Serializes between RestTcpServer & RestChildObject
//   - Handles cross-domain reply headers
class HttpRequest
{
public:
	// Constructor for deserialization
	// TCP REST Server receives and decodes this
	explicit HttpRequest(Request &&request, int tcpClientId);

	virtual ~HttpRequest();

	// Extracts and parses HTTP body as JSON; malformed input throws
	// std::invalid_argument with a stable client-facing message. The root may
	// be any JSON type (the role routes take an array).
	// Always use this function to get HTTP body for consistent serialization
	nlohmann::json extractJson() const;

	// Same as extractJson(), but also rejects a non-object root with
	// "request body must be a JSON object".
	nlohmann::json extractJsonObject() const;

	// Responds to this HTTP request with status only
	bool reply(web::http::status_code status) const;

	// Responds to this HTTP request with JSON body
	bool reply(web::http::status_code status, const nlohmann::json &body_data) const;

	// Responds to this HTTP request with raw bytes
	bool reply(web::http::status_code status, const std::vector<std::uint8_t> &body_data) const;

	// Responds to this HTTP request with JSON body and custom headers
	bool reply(web::http::status_code status, const nlohmann::json &body_data, const std::map<std::string, std::string> &headers) const;

	// Responds to this HTTP request with a string body
	// Callers do NOT need to block waiting for the response to be sent before the body data is destroyed or goes out of scope
	bool reply(web::http::status_code status,
			   std::string &body_data,
			   const std::string &content_type = web::http::mime_types::text_plain_utf8) const;

	// Responds to this HTTP request with string body and custom headers
	bool reply(web::http::status_code status,
			   const std::string &body_data,
			   const std::map<std::string, std::string> &headers,
			   const std::string &content_type = web::http::mime_types::text_plain_utf8) const;

	static std::shared_ptr<HttpRequest> deserialize(const ByteBuffer &input, int tcpClientId, LwsSessionRef lwsRef);
	std::string serialize() const;
	static const nlohmann::json emptyJsonMessage();
	void dump() const;
	void verifyHMAC() const;
	// Zero status means no response was sent.
	void setReplyMetricCallback(std::function<void(int)> callback);

	std::string m_uuid;
	web::http::method m_method;
	std::string m_relative_uri;
	std::string m_remote_address;
	// Front-end-assigned identity of the carrying HTTP connection; empty on
	// multiplexed transports where an id does not map to one connection.
	std::string m_connection_id;
	std::shared_ptr<std::vector<std::uint8_t>> m_body; // Shared pointer to avoid copying large data
	std::map<std::string, std::string> m_query;
	HttpHeaderMap m_headers;

	// Sends REST response to client through TCP handler
	virtual bool reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
					   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
					   const std::string &bodyType) const;

	int tcpClientId() const { return m_tcpClientId; }
	const LwsSessionRef &lwsRef() const { return m_lwsRef; }
	/// Return true when the frontend transport can receive later event frames.
	bool isPersistentClientTransport() const;
	/// Bind the immutable principal established by a WebSocket upgrade. Framed
	/// requests may omit Authorization; policy is still checked for every route.
	void bindTransportPrincipal(std::string principalId);
	const std::string &transportPrincipalId() const { return m_transportPrincipalId; }
	/// Mark a loopback-only WebSocket session that is restricted to managed worker RPC.
	void markManagedWorkerTransport() { m_managedWorkerTransport = true; }
	bool isManagedWorkerTransport() const { return m_managedWorkerTransport; }
	bool isManagedPrivateTransport() const;
	/// Keep the on-demand run of a sync reply readable for a client that must page
	/// the rest of its output. No-op for requests that own no run.
	virtual void setRunRetention(int seconds) {}

private:
	void notifyReply(int status) const;
	std::shared_ptr<HttpReplyMetricState> m_replyMetric;
	const int m_tcpClientId;
	LwsSessionRef m_lwsRef;
	std::string m_transportPrincipalId;
	bool m_managedWorkerTransport{false};
};

class Application;

// HttpRequest that automatically removes Application when reply finishes
// Used to manage Application lifecycle tied to request completion
class HttpRequestAutoCleanup : public HttpRequest
{
public:
	explicit HttpRequestAutoCleanup(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj);
	virtual ~HttpRequestAutoCleanup();

	/// Answer sync-runs held on a closed connection: the caller is gone, so its
	/// on-demand run is stopped and removed instead of living out its lifecycle
	/// with no one reading the result.
	static void onConnectionClosed(const std::string &connectionId);
	/// Pin the request to its connection so onConnectionClosed can find it.
	/// Call once after construction, while the shared_ptr exists.
	static void holdForDisconnect(const std::shared_ptr<HttpRequestAutoCleanup> &request);

	void setRunRetention(int seconds) override;

private:
	void abortDisconnectedRun() const;

	std::weak_ptr<Application> m_app;
	std::atomic<int> m_runRetentionSeconds{0};
};

// HttpRequest with timeout support
// Automatically responds with timeout status if not replied within specified duration
class HttpRequestWithTimeout : public HttpRequest, public TimerHandler
{
public:
	using HttpRequest::reply;
	explicit HttpRequestWithTimeout(const std::shared_ptr<HttpRequest> &message);
	virtual ~HttpRequestWithTimeout();

	bool initTimer(int timeoutSeconds);

	// Timer callback invoked when timeout expires
	virtual bool onTimerResponse();
	bool replied() const;

	// Interrupts this request with ExpectationFailed status
	bool interrupt();
	/// Non-empty only for a parked SSE stream request: the sink marker that
	/// lets a disconnect cancel its own task without touching anyone else's.
	virtual std::string sseStreamId() const { return std::string(); }

protected:
	// Overridden reply to ensure single response by canceling timer and checking reply flag
	virtual bool reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
					   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
					   const std::string &bodyType) const override;

	mutable std::atomic_long m_timerResponseId;
	mutable std::atomic<bool> m_httpRequestReplyFlag;
};

// Task request parked on an SSE stream: the final reply maps onto terminal SSE
// events through the sink (200 becomes "final" + "end", anything else an "end"
// error frame); this subclass also adds the partial-delivery channel the worker
// drives via TaskRequest::partialReply.
class HttpRequestTaskStream : public HttpRequestWithTimeout
{
public:
	HttpRequestTaskStream(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<class SseSink> &sink,
						  std::string sseStreamId);
	~HttpRequestTaskStream() override = default;

	// Emits one "partial" event. Returns false when the stream is gone.
	bool sendPartial(const std::string &payload);
	std::string sseStreamId() const override { return m_sseStreamId; }

	// Maps the timeout onto the terminal end{timeout} frame via the virtual reply.
	bool onTimerResponse() override;

protected:
	// Overridden reply: routes the single final response into the sink.
	virtual bool reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
					   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
					   const std::string &bodyType) const override;

private:
	std::shared_ptr<class SseSink> m_sink;
	std::string m_sseStreamId;
};

// HttpRequest for viewing application output
// Waits for an application run to finish, then responds with output (or on timeout).
class HttpRequestOutputView : public HttpRequest, public TimerHandler
{
public:
	explicit HttpRequestOutputView(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj);
	~HttpRequestOutputView();
	void init();

	// Triggers immediate response with current output
	void response();

	// Timer callback to respond with application output
	bool onTimerResponse();

	// Answers every view still held on that HTTP connection: a plain HTTP long-poll pins
	// its connection, so a client that disconnects must not wait out the timer.
	static void onConnectionClosed(const std::string &connectionId);

private:
	void unsubscribeRunCompletion();

	std::atomic_long m_timerResponseId;
	std::weak_ptr<Application> m_app;
	std::atomic<std::uint64_t> m_completionSubscription{0};
	std::atomic_bool m_responseStarted{false};
};

// Manages task request/response communication between client and server
// Coordinates message flow for bidirectional task handling
// Manages task communication between multiple clients and a single server process.
// Clients send tasks via sendTask (queued); the server fetches one at a time via fetchTask
// and returns results via replyTask. Each client request gets its own queue entry,
// so concurrent run_task calls cannot overwrite one another.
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
	/// Cancels the active task only when it is the stream's own request: a
	/// queued client's disconnect must not abort another client's in-flight one.
	bool deleteTask(const std::string &sseStreamId);
	void fetchTask(const std::string &processKey, std::shared_ptr<void> &serverRequest);
	void replyTask(const std::string &processKey, std::shared_ptr<void> &serverRequest);
	// Worker incremental result (X-Appmesh-Process-Key auth): delivers to the
	// in-flight caller when it parked an SSE stream, otherwise ignored.
	void partialReply(const std::string &processKey, const std::string &payload, bool &delivered);
	std::tuple<int, std::string> taskStatus();

private:
	std::shared_ptr<HttpRequestWithTimeout> releaseRepliedRequestLocked(
		std::shared_ptr<HttpRequestWithTimeout> &request);
	/// Throws when the worker's process key does not match the accepted one; call with m_mutex held.
	void verifyProcessKeyLocked(const std::string &processKey) const;

private:
	std::mutex m_mutex;
	std::string m_processKey;
	std::queue<std::shared_ptr<HttpRequestWithTimeout>> m_taskQueue; // pending client requests
	std::shared_ptr<HttpRequestWithTimeout> m_activeTask;            // task currently being processed by server
	std::shared_ptr<HttpRequestWithTimeout> m_fetchTask;             // server blocking on GET waiting for next task
	std::shared_ptr<HttpRequestWithTimeout> m_replyTask;             // server PUT with response payload
	int m_taskId{0};
};

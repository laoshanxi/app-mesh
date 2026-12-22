// src/daemon/rest/event/ForwardingManager.h
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

#include <boost/unordered/concurrent_flat_map.hpp>

#include "../../../common/TimerHandler.h"

class ForwardingStream;
class HttpRequest;
class Response;

/// Represents a single forwarding connection to a remote host, with a map
/// of pending requests awaiting responses (correlated by UUID).
struct ForwardingConnection
{
	struct PendingRequest
	{
		std::shared_ptr<HttpRequest> request;
		int64_t createdAtMs = 0;
		int64_t deadlineMs = 0;
	};

	std::shared_ptr<ForwardingStream> stream;
	// Both maps lock internally per operation; whoever erases a request owns
	// its reply (addRequest vs failAll race rule).
	using PendingRequestMap = boost::concurrent_flat_map<std::string, PendingRequest>;
	PendingRequestMap pending_requests;
	using SubscriptionMap = boost::concurrent_flat_map<std::string, std::shared_ptr<HttpRequest>>;
	SubscriptionMap subscriptions;
	std::atomic<bool> closed{false};
	// Time of the last accepted connect or received response.
	std::atomic<int64_t> lastResponseTime{0};
	// Time of the last inbound data frame (excludes initial connect).
	std::atomic<int64_t> lastInboundTime{0};
	// Time the oldest pending request was added; staleness is measured from it.
	std::atomic<int64_t> oldestPendingTime{0};

	// Identity of the hop, so the pool key never has to be parsed apart.
	std::string host;
	int port = 0;
	std::string bearerFingerprint; // empty when the transport pins no principal

	/// Atomically checks closed flag and binds request under pending_requests lock.
	/// Returns false if the connection is closed or bind fails.
	bool addRequest(const std::string &uuid, std::shared_ptr<HttpRequest> request, int64_t timeoutMs);

	std::shared_ptr<HttpRequest> findRequest(const std::string &uuid);
	std::shared_ptr<HttpRequest> takeRequest(const std::string &uuid);
	void rememberSubscription(const std::string &subscriptionId, std::shared_ptr<HttpRequest> request);
	std::shared_ptr<HttpRequest> findSubscription(const std::string &subscriptionId);
	void removeSubscription(const std::string &subscriptionId);
	void handleResponse(Response &response);
	void failAll(const std::string &msg);
	/// Expires overdue pending requests with 504; returns true if the connection should be evicted.
	bool expireTimedOut(int64_t nowMs);

	/// True when any pending request has passed its deadline.
	bool hasStaleRequests();

	/// True when the hop carries no work and stayed silent past the idle bound.
	bool idleReapable();
};

/// Manages a pool of forwarding connections to remote hosts.
///
/// Key rule: getOrCreateConnection() must not touch the pool map while the
/// blocking connect/TLS handshake runs — map operations are internally
/// locked, so a connect inside a visitation would stall the event loop's
/// close/unbind path.
class ForwardingManager
{
public:
	ForwardingManager() = default;
	~ForwardingManager();

	ForwardingManager(const ForwardingManager &) = delete;
	ForwardingManager &operator=(const ForwardingManager &) = delete;

	static ForwardingManager &instance();

	/// Forward an HTTP request to a remote host. Returns true if the request
	/// was handled (even if forwarding failed — the request gets a 502 reply).
	bool forward(const std::string &host, int port, const std::shared_ptr<HttpRequest> &request);

private:
	void ensureSweepTimer();
	void sweep();
	std::shared_ptr<ForwardingConnection> getOrCreateConnection(const std::string &host, int port,
																const std::string &bearer);

	using ForwardingClientMap = boost::concurrent_flat_map<std::string, std::shared_ptr<ForwardingConnection>>;
	ForwardingClientMap m_connections;
	std::once_flag m_sweepInitFlag;
	std::atomic_long m_sweepTimerId{INVALID_TIMER_ID};
};

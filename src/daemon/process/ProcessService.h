#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>

/// Asio service for process engine I/O: exit waits and pump lifecycle; a second thread runs exit callbacks, a third runs liveness polls.
/// Handlers run on their service thread; shutdown's bounded drain also runs the io and callback queues on the caller thread (pipes are polled by the shared pump poller).
class ProcessService
{
public:
	/// Process-wide singleton (thread-safe function-local static).
	static ProcessService *instance();

	ProcessService();
	~ProcessService();

	ProcessService(const ProcessService &) = delete;
	ProcessService &operator=(const ProcessService &) = delete;
	ProcessService(ProcessService &&) = delete;
	ProcessService &operator=(ProcessService &&) = delete;

	boost::asio::io_context &io();
	void post(std::function<void()> task);
	/// Queue an application exit-callback task off the engine thread so docker-backed callbacks cannot stall it.
	void postCallback(std::function<void()> task);
	/// Queue a polled liveness task (periodic docker inspect) on its own thread so a hung docker stalls only polling.
	void postPoll(std::function<void()> task);
	/// Run a task on the io thread and wait (direct when already there); exceptions propagate; tasks must take no app locks.
	/// Callers may hold application locks while they wait, so a task taking one could deadlock.
	bool dispatchSync(const std::function<void()> &task);
	/// Stop the service and join threads; best effort, idempotent; queued work gets a bounded drain before the rest is dropped.
	void shutdown();

private:
	bool onIoThread() const;
	bool onCallbackThread() const;
	bool onPollThread() const;
	void ensureCallbackThread();
	void ensurePollThread();
	/// Body of the three service threads: a throwing task must not kill the daemon.
	void runServiceLoop(boost::asio::io_context &context, const char *threadName, const char *logTag);

	/// One dispatchSync wait; released by shutdown after the io thread joins.
	struct SyncWaiter;

	boost::asio::io_context m_ioContext;
	boost::asio::executor_work_guard<boost::asio::io_context::executor_type> m_workGuard;
	std::thread m_ioThread;
	std::thread::id m_ioThreadId;

	boost::asio::io_context m_callbackContext;
	boost::asio::executor_work_guard<boost::asio::io_context::executor_type> m_callbackGuard;
	std::thread m_callbackThread;
	std::thread::id m_callbackThreadId;
	mutable std::mutex m_callbackMutex; ///< Guards lazy start/join of m_callbackThread and its id.

	boost::asio::io_context m_pollContext;
	boost::asio::executor_work_guard<boost::asio::io_context::executor_type> m_pollGuard;
	std::thread m_pollThread;
	std::thread::id m_pollThreadId;
	mutable std::mutex m_pollMutex; ///< Guards lazy start/join of m_pollThread and its id.

	std::atomic<bool> m_stopped{false};
	std::mutex m_syncMutex;                                 ///< Guards m_syncWaiters.
	std::vector<std::shared_ptr<SyncWaiter>> m_syncWaiters; ///< dispatchSync waits shutdown must release.
};

#pragma once

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>

/// Return true to continue a recurring timer, false to stop; ignored for one-shot timers.
using TimerCallback = std::function<bool(void)>;

constexpr long INVALID_TIMER_ID = -1L;

constexpr bool isValidTimerId(long timerId) noexcept { return timerId != INVALID_TIMER_ID; }

inline bool isValidTimerId(const std::atomic_long &timerId) noexcept
{
	return isValidTimerId(timerId.load(std::memory_order_acquire));
}

/// Base class for object-owned timers; not stack-allocated due to enable_shared_from_this.
/// std::enable_shared_from_this keeps the object alive while timers are active.
class TimerHandler : public std::enable_shared_from_this<TimerHandler>
{
public:
	virtual ~TimerHandler() = default;

	/// Register a timer; intervalMilliseconds 0 means one-shot. Returns a timer token or INVALID_TIMER_ID on failure.
	long registerTimer(std::size_t delayMilliseconds, std::size_t intervalMilliseconds, const std::string &from,
					   const TimerCallback &handler);

	/// Register a timer and publish its token into timerId before the timer can fire.
	/// The slot must outlive the timer (member of the bound object or shared callback state).
	long registerTimer(std::atomic_long &timerId, std::size_t delayMilliseconds, std::size_t intervalMilliseconds,
					   const std::string &from, const TimerCallback &handler);

	/// Cancel a timer; returns true if it was still active. Safe from the timer's own callback.
	/// Cancellation is async on the io thread; a callback already dispatching runs to completion.
	bool cancelTimer(std::atomic_long &timerId) noexcept;

protected:
	TimerHandler() = default;

private:
	TimerHandler(const TimerHandler &) = delete;
	TimerHandler &operator=(const TimerHandler &) = delete;
};

class TimerState;

/// Runs a dedicated thread with a boost::asio::io_context of steady_timer instances.
/// Callbacks execute on that thread without any lock held.
class TimerManager
{
public:
	TimerManager();
	~TimerManager();

	/// Register a timer kept alive by timerObj (nullptr for lambda-only); returns a stable token.
	long registerTimer(std::size_t delayMilliseconds, std::size_t intervalMilliseconds, const std::string &from,
					   std::shared_ptr<TimerHandler> timerObj, const TimerCallback &handler);
	/// Atomic-slot overload: cancels any timer already published in the slot before registering the replacement.
	long registerTimer(std::atomic_long &timerId, std::size_t delayMilliseconds, std::size_t intervalMilliseconds,
					   const std::string &from, std::shared_ptr<TimerHandler> timerObj, const TimerCallback &handler);
	long registerTimer(std::size_t delayMilliseconds, std::size_t intervalMilliseconds, const std::string &from,
					   const TimerCallback &handler);

	/// Cancel a logical timer token asynchronously on the io thread.
	bool cancelTimer(long timerToken) noexcept;
	/// Cancel a timer (thread-safe); safe from the timer's own callback.
	bool cancelTimer(std::atomic_long &timerId) noexcept;

private:
	friend class TimerState;

	TimerManager(const TimerManager &) = delete;
	TimerManager &operator=(const TimerManager &) = delete;

	long registerTimerImpl(std::atomic_long *ownerTimerId, std::size_t delayMilliseconds, std::size_t intervalMilliseconds,
						   const std::string &from, std::shared_ptr<TimerHandler> timerObj, const TimerCallback &handler);
	long allocateTimerToken() noexcept;
	void releaseTimerToken(long timerToken) noexcept;

	// Timer event loop: all steady_timer member calls happen on m_ioThread.
	boost::asio::io_context m_ioContext;
	boost::asio::executor_work_guard<boost::asio::io_context::executor_type> m_workGuard;
	std::thread m_ioThread;

	// m_timerIdMutex serializes retained-token publication and cancellation; m_timerRegistryMutex
	// protects only token ownership and is released before posting to the event loop.
	std::mutex m_timerIdMutex;
	std::mutex m_timerRegistryMutex;
	std::map<long, std::shared_ptr<TimerState>> m_timerRegistry;
	long m_nextTimerToken{1};
};

/// Process-wide TimerManager singleton (thread-safe function-local static).
struct TIMER_MANAGER
{
	static TimerManager *instance()
	{
		static TimerManager manager;
		return &manager;
	}
};

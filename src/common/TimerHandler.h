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

/**
 * @return true to continue recurring timer, false to stop. Ignored for one-shot timers.
 */
using TimerCallback = std::function<bool(void)>;

constexpr long INVALID_TIMER_ID = -1L;

constexpr bool isValidTimerId(long timerId) noexcept { return timerId != INVALID_TIMER_ID; }

inline bool isValidTimerId(const std::atomic_long &timerId) noexcept
{
	return isValidTimerId(timerId.load(std::memory_order_acquire));
}

/**
 * For lambda-only timers without an object, use TIMER_MANAGER directly.
 * @note Does not support stack allocation due to enable_shared_from_this.
 */
class TimerHandler : public std::enable_shared_from_this<TimerHandler>
{
public:
	virtual ~TimerHandler() = default;

	/**
	 * @param intervalMilliseconds Interval in milliseconds. 0 for one-shot timer.
	 * @return Stable timer token (never reused), or INVALID_TIMER_ID on failure.
	 */
	long registerTimer(std::size_t delayMilliseconds, std::size_t intervalMilliseconds, const std::string &from,
					   const TimerCallback &handler);

	/**
	 * @brief Registers a timer and publishes its token into the slot before the timer can fire.
	 *
	 * An existing timer in the same slot is canceled before the replacement is
	 * published. The slot must outlive the timer (member of the bound object or
	 * shared callback state).
	 */
	long registerTimer(std::atomic_long &timerId, std::size_t delayMilliseconds, std::size_t intervalMilliseconds,
					   const std::string &from, const TimerCallback &handler);

	/**
	 * @param timerId Timer token (atomically reset to INVALID_TIMER_ID).
	 * @return true if the timer was still active. Cancellation takes effect on the
	 *         io thread asynchronously; a callback already dispatching runs to completion.
	 * @note Canceling the currently executing timer from its own callback is safe.
	 */
	bool cancelTimer(std::atomic_long &timerId) noexcept;

protected:
	TimerHandler() = default;

private:
	TimerHandler(const TimerHandler &) = delete;
	TimerHandler &operator=(const TimerHandler &) = delete;
};

class TimerState;

/**
 * A dedicated thread runs a boost::asio::io_context of steady_timer instances
 * (monotonic clock). Callbacks execute on that thread without any lock held.
 */
class TimerManager
{
public:
	TimerManager();
	~TimerManager();

	/**
	 * @param intervalMilliseconds Interval in milliseconds. 0 for one-shot.
	 * @param timerObj Optional shared_ptr to TimerHandler (nullptr for lambda-only), kept alive until the timer stops.
	 * @return Stable timer token, or INVALID_TIMER_ID on failure (logged at CRITICAL here).
	 */
	long registerTimer(std::size_t delayMilliseconds, std::size_t intervalMilliseconds, const std::string &from,
					   std::shared_ptr<TimerHandler> timerObj, const TimerCallback &handler);

	/// @brief Atomic-slot overload: cancels any timer already published in the slot before registering the replacement.
	long registerTimer(std::atomic_long &timerId, std::size_t delayMilliseconds, std::size_t intervalMilliseconds,
					   const std::string &from, std::shared_ptr<TimerHandler> timerObj, const TimerCallback &handler);

	long registerTimer(std::size_t delayMilliseconds, std::size_t intervalMilliseconds, const std::string &from,
					   const TimerCallback &handler);

	/// @brief Cancels a logical timer token. Cancellation takes effect on the io thread asynchronously.
	bool cancelTimer(long timerToken) noexcept;

	/// @brief Cancels timer (thread-safe); safe from the timer's own callback.
	bool cancelTimer(std::atomic_long &timerId) noexcept;

private:
	friend class TimerState;

	TimerManager(const TimerManager &) = delete;
	TimerManager &operator=(const TimerManager &) = delete;

	long registerTimerImpl(std::atomic_long *ownerTimerId, std::size_t delayMilliseconds, std::size_t intervalMilliseconds,
						   const std::string &from, std::shared_ptr<TimerHandler> timerObj, const TimerCallback &handler);
	long allocateTimerToken() noexcept;
	void releaseTimerToken(long timerToken) noexcept;

	boost::asio::io_context m_ioContext;
	boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
		m_workGuard;
	std::thread m_ioThread;
	std::mutex m_timerIdMutex;
	std::mutex m_timerRegistryMutex;
	std::map<long, std::shared_ptr<TimerState>> m_timerRegistry;
	long m_nextTimerToken{1};
};

struct TIMER_MANAGER
{
	static TimerManager *instance()
	{
		static TimerManager manager;
		return &manager;
	}
};

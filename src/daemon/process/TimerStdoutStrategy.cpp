// src/daemon/process/TimerStdoutStrategy.cpp
#include "TimerStdoutStrategy.h"

#include <json/json.h>

#include "../../common/StreamLogger.h"
#include "../application/Application.h"
#include "../DaemonContext.h"
#include "../rest/event/EventDispatcher.h"

TimerStdoutStrategy::TimerStdoutStrategy(std::string appName, std::weak_ptr<Application> owner)
	: m_state(std::make_shared<State>(std::move(appName), std::move(owner)))
{
}

TimerStdoutStrategy::~TimerStdoutStrategy()
{
	// Destructors must not throw: shutdown may already have torn down the timer service.
	try
	{
		teardown();
	}
	catch (...)
	{
	}
}

void TimerStdoutStrategy::activate(TimerHandler &owner, const std::string &processUuid)
{
	const static char fname[] = "TimerStdoutStrategy::activate() ";
	auto state = m_state;
	std::lock_guard registrationGuard(state->registrationMutex);
	state->processUuid = processUuid;
	state->stopped.store(false, std::memory_order_release);
	owner.registerTimer(state->timerId, 0, 1000, fname, [state]() { return onTimerDispatch(state); });
	if (!isValidTimerId(state->timerId))
		state->stopped.store(true, std::memory_order_release);
}

long TimerStdoutStrategy::dispatchedBytes() const { return m_state->dispatchedBytes.load(std::memory_order_acquire); }

void TimerStdoutStrategy::teardown()
{
	auto state = m_state;
	{
		std::lock_guard registrationGuard(state->registrationMutex);
		state->stopped.store(true, std::memory_order_release);
		TIMER_MANAGER::instance()->cancelTimer(state->timerId);
	}
	std::unique_lock guard(state->dispatchMutex);
	state->dispatchCv.wait(guard, [&state] { return !state->dispatchInProgress; });
}

bool TimerStdoutStrategy::onTimerDispatch(const std::shared_ptr<State> &state)
{
	const static char fname[] = "TimerStdoutStrategy::onTimerDispatch() ";

	std::string processUuid;
	{
		std::lock_guard registrationGuard(state->registrationMutex);
		if (state->stopped.load(std::memory_order_acquire))
			return false;
		processUuid = state->processUuid;
	}
	auto owner = state->owner.lock();
	if (!owner)
		return false;
	auto *context = DaemonContext::instance();
	if (!context || !context->eventDispatcher().hasStdoutSubscriber(state->appName))
		return !state->stopped.load(std::memory_order_acquire);
	try
	{
		long pos = state->dispatchedBytes.load(std::memory_order_acquire);
		const long startPos = pos;
		auto result = owner->getOutput(pos, 64 * 1024, processUuid, 0, 0);
		auto &output = std::get<0>(result);
		{
			std::lock_guard guard(state->dispatchMutex);
			if (state->stopped.load(std::memory_order_acquire))
				return false;
			if (output.empty())
				return true; // stopped was checked false above
			state->dispatchInProgress = true;
		}
		// Wakes teardown() on every exit path.
		struct DispatchInProgressGuard
		{
			State &state;
			explicit DispatchInProgressGuard(State &s) : state(s) {}
			~DispatchInProgressGuard()
			{
				{
					std::lock_guard guard(state.dispatchMutex);
					state.dispatchInProgress = false;
				}
				state.dispatchCv.notify_all();
			}
		} inProgressGuard(*state);
		// Runs unlocked: dispatch() may block on a slow subscriber.
		Json::Value data;
		data["output"] = output;
		data["position"] = (Json::Int64)startPos;
		data["finished"] = std::get<1>(result);
		context->eventDispatcher().dispatch(state->appName, AppEventType::STDOUT_OUTPUT, data);
		state->dispatchedBytes.store(pos, std::memory_order_release);
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "failed for app=" << state->appName << ": " << e.what();
	}
	return !state->stopped.load(std::memory_order_acquire);
}

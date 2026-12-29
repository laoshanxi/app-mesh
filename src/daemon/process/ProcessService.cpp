#include "ProcessService.h"

#if !defined(_WIN32)
#include "StdoutPump.h"
#endif

#include <algorithm>
#include <condition_variable>
#include <exception>
#include <memory>
#include <stdexcept>
#include <utility>

#include <boost/asio/post.hpp>

#include "../../common/StreamLogger.h"
#include "../../common/Utility.h"

struct ProcessService::SyncWaiter
{
	std::mutex mutex;
	std::condition_variable cv;
	bool done = false;
	bool interrupted = false;
	std::exception_ptr error;
};

ProcessService *ProcessService::instance()
{
	static ProcessService service;
	return &service;
}

ProcessService::ProcessService()
	: m_workGuard(boost::asio::make_work_guard(m_ioContext)),
	  m_callbackGuard(boost::asio::make_work_guard(m_callbackContext)),
	  m_pollGuard(boost::asio::make_work_guard(m_pollContext))
{
	const static char fname[] = "ProcessService::ProcessService() ";
	LOG_DBG << fname;
	try
	{
		m_ioThread = std::thread(
			[this]()
			{
				Utility::setThreadName("appmesh-proc");
				m_ioContext.run();
			});
		m_ioThreadId = m_ioThread.get_id();
	}
	catch (const std::exception &ex)
	{
		LOG_CRT << fname << "FATAL: failed to start a process service thread: " << ex.what();
		if (m_ioThread.joinable())
			m_ioThread.join();
		throw std::runtime_error("failed to start a process service thread");
	}
}

ProcessService::~ProcessService() { shutdown(); }

void ProcessService::shutdown()
{
	const static char fname[] = "ProcessService::shutdown() ";
	if (m_stopped.exchange(true))
		return;
	if (onIoThread() || onCallbackThread() || onPollThread())
	{
		LOG_CRT << fname << "called on a service thread, skipping join";
		return;
	}
	m_workGuard.reset();
	m_ioContext.stop();
	if (m_ioThread.joinable())
		m_ioThread.join();
	std::vector<std::shared_ptr<SyncWaiter>> waiters;
	{
		std::lock_guard lock(m_syncMutex);
		waiters = std::move(m_syncWaiters);
	}
	for (const auto &waiter : waiters)
	{
		std::lock_guard lock(waiter->mutex);
		waiter->interrupted = true;
		waiter->cv.notify_all();
	}
#if !defined(_WIN32)
	StopStdoutPumpPoller();
#endif
	{
		std::lock_guard lock(m_callbackMutex);
		m_callbackGuard.reset();
		m_callbackContext.stop();
		if (m_callbackThread.joinable())
			m_callbackThread.join();
	}
	{
		std::lock_guard lock(m_pollMutex);
		m_pollGuard.reset();
		m_pollContext.stop();
		if (m_pollThread.joinable())
			m_pollThread.join();
	}
	LOG_INF << fname << "process service threads stopped";
}

boost::asio::io_context &ProcessService::io() { return m_ioContext; }

void ProcessService::post(std::function<void()> task) { boost::asio::post(m_ioContext, std::move(task)); }

void ProcessService::ensureCallbackThread()
{
	std::lock_guard lock(m_callbackMutex);
	if (m_stopped.load(std::memory_order_acquire) || m_callbackThread.get_id() != std::thread::id())
		return;
	m_callbackThread = std::thread(
		[this]()
		{
			Utility::setThreadName("appmesh-exit");
			m_callbackContext.run();
		});
	m_callbackThreadId = m_callbackThread.get_id();
}

void ProcessService::ensurePollThread()
{
	std::lock_guard lock(m_pollMutex);
	if (m_stopped.load(std::memory_order_acquire) || m_pollThread.get_id() != std::thread::id())
		return;
	m_pollThread = std::thread(
		[this]()
		{
			Utility::setThreadName("appmesh-poll");
			m_pollContext.run();
		});
	m_pollThreadId = m_pollThread.get_id();
}

void ProcessService::postCallback(std::function<void()> task)
{
	if (!m_stopped.load(std::memory_order_acquire))
	{
		try
		{
			ensureCallbackThread();
		}
		catch (const std::exception &ex)
		{
			LOG_CRT << "ProcessService::postCallback() FATAL: cannot start the exit-callback thread: " << ex.what();
			task();
			return;
		}
	}
	boost::asio::post(m_callbackContext, std::move(task));
}

void ProcessService::postPoll(std::function<void()> task)
{
	if (!m_stopped.load(std::memory_order_acquire))
	{
		try
		{
			ensurePollThread();
		}
		catch (const std::exception &ex)
		{
			LOG_CRT << "ProcessService::postPoll() FATAL: cannot start the liveness-poll thread: " << ex.what();
			task();
			return;
		}
	}
	boost::asio::post(m_pollContext, std::move(task));
}

bool ProcessService::onIoThread() const { return std::this_thread::get_id() == m_ioThreadId; }

bool ProcessService::onCallbackThread() const
{
	std::lock_guard lock(m_callbackMutex);
	return std::this_thread::get_id() == m_callbackThreadId;
}

bool ProcessService::onPollThread() const
{
	std::lock_guard lock(m_pollMutex);
	return std::this_thread::get_id() == m_pollThreadId;
}

bool ProcessService::dispatchSync(const std::function<void()> &task)
{
	if (onIoThread())
	{
		task();
		return true;
	}
	auto waiter = std::make_shared<SyncWaiter>();
	{
		std::lock_guard lock(m_syncMutex);
		if (m_stopped.load(std::memory_order_acquire))
			return false;
		m_syncWaiters.push_back(waiter);
	}
	post(
		[waiter, task]()
		{
			std::exception_ptr error;
			try
			{
				task();
			}
			catch (...)
			{
				error = std::current_exception();
			}
			std::lock_guard lock(waiter->mutex);
			waiter->error = error;
			waiter->done = true;
			waiter->cv.notify_all();
		});
	bool ran = false;
	std::exception_ptr error;
	{
		std::unique_lock lock(waiter->mutex);
		waiter->cv.wait(lock, [waiter]() { return waiter->done || waiter->interrupted; });
		error = waiter->error;
		ran = waiter->done;
	}
	{
		std::lock_guard lock(m_syncMutex);
		m_syncWaiters.erase(std::remove(m_syncWaiters.begin(), m_syncWaiters.end(), waiter), m_syncWaiters.end());
	}
	if (error)
		std::rethrow_exception(error);
	return ran;
}

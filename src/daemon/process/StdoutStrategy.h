// src/daemon/process/StdoutStrategy.h
#pragma once

#include <cstddef>
#include <memory>
#include <mutex>
#include <string>

#include "../../common/AtomicHandleGuard.hpp"

class Application;
class TimerHandler;

// Abstract base for stdout dispatch strategies.
class StdoutStrategy
{
public:
	virtual ~StdoutStrategy() = default;

	// Start dispatch only after the PROCESS_START event has been published.
	virtual void activate(TimerHandler &owner, const std::string &runId) = 0;
	virtual long dispatchedBytes() const = 0;
	virtual bool isActive() const = 0;
	virtual void teardown() = 0;

	static std::unique_ptr<StdoutStrategy> create(std::string appName, native_fd pipeRead, native_fd diskWrite,
												  std::shared_ptr<std::mutex> diskMutex, std::weak_ptr<Application> owner,
												  std::string stdoutFile = "", size_t maxBytes = 0);

protected:
	StdoutStrategy() = default;

private:
	StdoutStrategy(const StdoutStrategy &) = delete;
	StdoutStrategy &operator=(const StdoutStrategy &) = delete;
};

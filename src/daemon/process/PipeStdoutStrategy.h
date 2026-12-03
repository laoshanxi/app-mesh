// src/daemon/process/PipeStdoutStrategy.h
#pragma once

#include <atomic>
#include <memory>

#include "StdoutStrategy.h"

class StdoutPump;

// POSIX pipe pump strategy: owns a StdoutPump read by the shared pump
// poller; activation and teardown hop through the ProcessService io thread
// so pump state stays single-threaded.
class PipeStdoutStrategy : public StdoutStrategy
{
public:
	// construction creates the pump (fd ownership transfers to the pump)
	PipeStdoutStrategy(std::string appName, int pipeReadFd, int diskWriteFd, std::shared_ptr<std::mutex> diskMutex,
					   std::string stdoutFile = "", size_t maxBytes = 0);
	~PipeStdoutStrategy() override;

	void activate(TimerHandler &owner, const std::string &runId) override;
	long dispatchedBytes() const override;
	bool isActive() const override { return !m_tornDown.load(std::memory_order_acquire) && m_pump != nullptr; }
	void teardown() override;

private:
	std::shared_ptr<StdoutPump> m_pump;
	std::atomic<long> m_snapshotBytes{0};
	std::atomic<bool> m_tornDown{false};
};

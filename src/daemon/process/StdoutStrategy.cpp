// src/daemon/process/StdoutStrategy.cpp
#include "StdoutStrategy.h"
#include "../../common/Utility.h"
#include "PipeStdoutStrategy.h"
#include "TimerStdoutStrategy.h"

// No-op strategy for processes without stdout capture.
class NullStdoutStrategy : public StdoutStrategy
{
public:
	void activate(TimerHandler &, const std::string &) override {}
	long dispatchedBytes() const override { return 0; }
	bool isActive() const override { return false; }
	void teardown() override {}
};

std::unique_ptr<StdoutStrategy> StdoutStrategy::create(std::string appName, native_fd pipeRead, native_fd diskWrite,
													   std::shared_ptr<std::mutex> diskMutex,
													   std::weak_ptr<Application> owner, std::string stdoutFile,
													   size_t maxBytes)
{
#if !defined(_WIN32)
	if (pipeRead != INVALID_FD && diskWrite != INVALID_FD)
		return std::make_unique<PipeStdoutStrategy>(std::move(appName), static_cast<int>(pipeRead),
													static_cast<int>(diskWrite), std::move(diskMutex),
													std::move(stdoutFile), maxBytes);
#else
	(void)stdoutFile;
	(void)maxBytes;
	if (diskWrite != INVALID_FD)
		return std::make_unique<TimerStdoutStrategy>(std::move(appName), std::move(owner));
#endif
	return std::make_unique<NullStdoutStrategy>();
}

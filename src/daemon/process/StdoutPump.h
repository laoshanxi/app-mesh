#pragma once

#if !defined(_WIN32)

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <vector>

class PumpPoller;

// Pipe reader for captured stdout: a shared poller polls pipes, tees to disk, dispatches events (off the asio reactor).
// Off-reactor is deliberate: in concurrent-run launch storms the reactor consumed pipe bytes whose
// completions never reached the handler (zero-byte capture with exit code 0).
class StdoutPump : public std::enable_shared_from_this<StdoutPump>
{
public:
	StdoutPump(std::string appName, int pipeReadFd, int diskWriteFd, std::shared_ptr<std::mutex> diskMutex,
			   std::string stdoutFile = "", size_t maxBytes = 0);
	// Read fd is owned from construction until the pump stops; the destructor covers an unactivated pump.
	~StdoutPump();

	StdoutPump(const StdoutPump &) = delete;
	StdoutPump &operator=(const StdoutPump &) = delete;

	// Register the pipe with the poller; no-op when stopped or at EOF; idempotent, a racing stop() is undone.
	void activate();
	// Idempotent; detaches from the poller, drains any pipe remainder, and final-flushes the batch.
	void stop();
	// Snapshot of bytes handed to tee so far; read after stop().
	long acceptedBytes() const { return m_acceptedBytes.load(std::memory_order_acquire); }

private:
	friend class PumpPoller;
	void handleReadable();
	// Coalesce flush on the poll timeout pass; skips batches younger than the window.
	void flushIdle();
	void teeToDisk(const char *data, size_t length);
	void accumulate(size_t length);
	// flushAll also emits a trailing incomplete character instead of carrying it (teardown path).
	void flushBatch(bool flushAll);
	void dispatchPayload(long start, std::string &&payload);

	const std::string m_appName;
	int m_pipeReadFd; // owned from construction, closed on pump destruction
	// Identity of the pipe read fd at construction: stop() re-checks it before draining.
	dev_t m_pipeStatDev{0};
	ino_t m_pipeStatIno{0};
	mode_t m_pipeStatMode{0};
	bool m_statValid{false};
	// AppProcess owns this handle; rotation dup2s the fresh file onto the same fd number.
	const int m_diskWrite;
	// shared_ptr so the mutex outlives whichever (pump or AppProcess) destructs first.
	const std::shared_ptr<std::mutex> m_diskMutex;
	const std::string m_stdoutFileName;
	const size_t m_diskMaxBytes{0};
	size_t m_diskWritten{0};
	// Set when rotation fails: further writes would land in the backup or grow past the cap, so the tee stops.
	bool m_diskTeeBroken{false};
	// m_eof, m_stopped, m_pollActive are atomic; every other member is touched only by the poller or detached stop().
	std::atomic<bool> m_eof{false};
	std::atomic<bool> m_stopped{false};
	// Set while the poller thread is inside this pump; stop() waits for it to clear before touching the pipe.
	std::atomic<bool> m_pollActive{false};
	// Coalesce window collecting reads into one STDOUT_OUTPUT event, flushed on threshold, age, or teardown.
	std::string m_batch;
	long m_batchStart{0};
	std::chrono::steady_clock::time_point m_batchSince{};
	std::atomic<long> m_acceptedBytes{0};
	std::vector<char> m_readBuf;
};

// Stop the shared poller thread; called once after the process io thread joined.
void StopStdoutPumpPoller();

#endif

#pragma once

#include <atomic>
#include <chrono>

/// Process exit flag with platform exit-signal plumbing (POSIX self-pipe, Windows console handler).
/// Waiters use waitForExit() instead of polling sleep; a second signal forces an immediate exit.
class QuitHandler
{
public:
	static QuitHandler *instance();

	/// Check if an exit has been requested (lock-free).
	bool shouldExit() const;
	/// Request an exit from thread context: sets the flag, wakes waiters, logs.
	void requestExit();
	/// Async-signal-safe: sets the flag and wakes waiters, nothing else.
	void markExit();
	/// Blocks until an exit is requested or the timeout elapses; true if exiting.
	bool waitForExit(std::chrono::milliseconds timeout);

private:
	QuitHandler() = default;
	~QuitHandler() = default;

	QuitHandler(const QuitHandler &) = delete;
	QuitHandler &operator=(const QuitHandler &) = delete;

	std::atomic<bool> m_exitFlag{false};
};

/// Registers the platform exit handlers (POSIX signals / Windows console); true on success.
bool setupQuitHandler();

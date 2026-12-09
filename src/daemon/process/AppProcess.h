// src/daemon/process/AppProcess.h
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "../../common/AtomicHandleGuard.hpp"
#include "../../common/TimerHandler.h"
#include "../../common/Utility.h"
#include "../../common/os/process.h"
#if defined(_WIN32)
#include "../../common/os/jobobject.hpp"
#endif
#include "LandlockPolicy.h"

class LinuxCgroup;
class ResourceLimitation;
class Application;
class StdoutStrategy;

struct ProcessStartResult
{
	bool accepted = false;
	pid_t pid = INVALID_PID;
	std::string error;
};

// Process Object supporting:
//  - cgroup resource limitation
//  - stdin/stdout/stderr pipe redirection
//  - auto kill on timeout
//  - stdout dispatch via StdoutStrategy (pump or timer)
class AppProcess : public TimerHandler
{
public:
	explicit AppProcess(std::weak_ptr<Application> owner);
	virtual ~AppProcess();

	// Lifecycle
	ProcessStartResult start(std::string cmd, std::string user, std::string workDir,
							 std::map<std::string, std::string> envMap, std::shared_ptr<ResourceLimitation> limit,
							 const std::string &stdoutFile = "", const Json::Value &stdinFileContent = EMPTY_STR_JSON,
							 int maxStdoutSize = APP_STD_OUT_MAX_FILE_SIZE, bool stdinPipe = false,
							 const SandboxSpec &sandbox = {});
	void terminate();
	void scheduleTermination(std::size_t timeoutSec, const std::string &from);
	// Virtual: backends with detached activities (API image pulls) stay alive
	// without a PID.
	virtual bool running() const;
	// Wait for AppMesh finalization (stdout drained and Application exit state committed),
	// not for OS reaping. Returns the run's native PID, 0 on timeout, or
	// INVALID_PID when a finalized backend run never exposed a native PID.
	// A zero timeout polls.
	pid_t wait(std::chrono::milliseconds timeout, int *status = nullptr);

	// Identity and result
	virtual pid_t getpid() const;
	virtual int returnValue() const;
	const std::string &getUuid() const;
	const std::string &getKey() const;
	const std::string startError() const;
	virtual std::string containerId() const { return std::string(); }

	// Output and process metrics
	virtual const std::string getOutputMsg(long *position = nullptr, int maxSize = APP_STD_OUT_VIEW_DEFAULT_SIZE,
										   bool readLine = false);
	/// Injects bytes into a pipe-backed stdin (see start(stdinPipe=true)).
	/// Non-blocking: a full pipe reports the bytes already written. `closePipe`
	/// closes the write end so the process reads EOF. Returns bytes written.
	long writeStdin(const std::vector<std::uint8_t> &data, bool closePipe);
	// Health probe where the run actually lives: inside the container for
	// Docker backends. Returns the probe exit code; nullopt when this backend
	// cannot probe (the caller decides the fail-closed semantics).
	virtual std::optional<int> execHealthProbe(const std::string &cmd) { return std::nullopt; }
	// The image HEALTHCHECK verdict Docker already maintains (State.Health).
	// 0 healthy / 1 unhealthy / nullopt when the image defines no HEALTHCHECK —
	// read, never re-executed.
	virtual std::optional<int> containerHealthVerdict() { return std::nullopt; }
	// Container backends whose host PID is invisible from this process (the
	// daemon itself runs in a container) cannot gate on PID liveness: they need
	// the docker-authoritative exit poll on every scheduler tick.
	virtual bool needsAlwaysExitPoll() const { return false; }
	// True when the backend poll is due even while event markers look fresh.
	// True by default: a backend without an event channel has no marker to trust.
	virtual bool backendLivenessPollDue() const { return true; }
	// After a daemon restart, re-bind a recovered container run to its container (verifying the ownership
	// labels): without the ID a stop degrades to a host SIGKILL, exit codes fake to 0, the probe loses its target.
	virtual void adoptRecoveredContainer() {}
	// Fetch the authoritative run state and report the exit when the run really
	// ended; container backends override to consult Docker instead of the OS.
	virtual void reportBackendExit();
	std::tuple<bool, uint64_t, float, uint64_t, std::string, pid_t>
	getProcessDetails(void *ptree = nullptr, bool includeTreeString = true, bool metricsSample = false);

protected:
	// Backend contract
	virtual pid_t startImpl(std::string cmd, std::string user, std::string workDir,
							std::map<std::string, std::string> envMap, std::shared_ptr<ResourceLimitation> limit,
							const std::string &stdoutFile, const Json::Value &stdinFileContent, int maxStdoutSize,
							bool stdinPipe, const SandboxSpec &sandbox);
	virtual void terminateImpl();

	// Backend state publication
	void attach(int pid, const std::string &stdoutFile = "");
	void detach();
	// Container backends may prove that creation/start succeeded after the host PID
	// has already disappeared. Preserve that accepted start, then report its exit.
	void reportEarlyExit(int exitCode);
	// Publish a run exit; backends without a child-wait callback (attached
	// containers, detached API pulls) call this exactly once from their own thread.
	// The exit-phase guard deduplicates every later report.
	void onExit(int exitCode);
	void setStartError(const std::string &error);
	// The owning Application; expired after the application dropped the run.
	std::weak_ptr<Application> owner() const { return m_owner; }
	// Publish an accepted start; container backends without a PID use the same
	// handshake as reportEarlyExit.
	void resolveStart(bool accepted, pid_t pid);
	bool isStartAccepted() const;

private:
	static constexpr int FORCED_TERMINATION_EXIT_CODE = 9;
	friend class Application;

	// Application integration
	void markRecovered();
	bool isRecovered() const;
	void startStdoutMonitoring();
	bool isFinalized() const noexcept;
	bool canReportExit() const noexcept;
	pid_t lastPid() const;
	// Polled-exit report for runs without a child exit callback; container exit
	// codes need a blocking backend inspect and are fetched off the caller's thread.
	void reportPolledExitAsync();

	// Runs on the ProcessService thread: stdout teardown and application
	// callbacks may block safely outside the exit-observation context.
	void finalizeExit() noexcept;

	// Native process and resource helpers
	int validateCommand(const std::vector<std::string> &argv, const std::string &workDir);
	void prepareEnvironment(std::map<std::string, std::string> &envMap);
	long cleanupResources();
	bool onTimerTerminate();
	bool onTimerCheckStdout();
	static bool running(pid_t pid);
	static bool sameProcessRunning(pid_t pid, std::uint64_t expectedStart);

	// Ownership and timers
	const std::weak_ptr<Application> m_owner;
	// Ownerless runs (health checks, docker CLI helpers) log start/exit at debug.
	const bool m_internal;
	std::atomic_long m_timerTerminateId;
	std::atomic_long m_timerCheckStdoutId;
	off_t m_stdOutMaxSize;
	mutable std::mutex m_processMutex;

	// Redirected I/O
	AtomicHandleGuard m_stdinHandler;
	// Daemon-side write end of an interactive stdin pipe (invalid otherwise).
	AtomicHandleGuard m_stdinWriteHandler;
	std::mutex m_stdinWriteMutex;
	AtomicHandleGuard m_stdoutHandler;
	std::string m_stdinFileName;
	std::string m_stdoutFileName;
	// shared_ptr so the mutex outlives whichever (AppProcess or StdoutPump) destructs first.
	mutable std::shared_ptr<std::mutex> m_outFileMutex;
#if defined(_WIN32)
	SharedHandle m_job;
#endif

	// Metrics sampling
	mutable std::mutex m_cpuMutex;
	uint64_t m_lastProcCpuTime;
	std::chrono::steady_clock::time_point m_lastCpuSampleTime;
	uint64_t m_lastMetricProcCpuTime;
	std::chrono::steady_clock::time_point m_lastMetricCpuSampleTime;

	// Native resources and identity
	std::unique_ptr<LinuxCgroup> m_cgroup;
	const std::string m_uuid;
	const std::string m_key;
	std::atomic<pid_t> m_pid;
	std::atomic<pid_t> m_lastPid; // startImpl() writes without m_processMutex
	std::uint64_t m_processStartToken;
	bool m_recovered;
	std::atomic<int> m_returnValue;

	// Start/exit coordination
	struct Lifecycle;
	std::unique_ptr<Lifecycle> m_lifecycle;

	// Runtime stdout delivery
	std::unique_ptr<StdoutStrategy> m_stdoutStrategy;
};

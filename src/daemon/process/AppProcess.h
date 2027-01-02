#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <limits>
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
#include "LandlockPolicy.h"
#if defined(_WIN32)
#include "../../common/os/jobobject.hpp"
#endif

class LinuxCgroup;
class ResourceLimitation;
class Application;
class StdoutStrategy;

struct ProcessStartResult
{
	bool accepted = false;
	bool permanent = false;
	pid_t pid = INVALID_PID;
	std::string error;
};

class AppProcess : public TimerHandler
{
public:
	/// Exit code sentinel for a run whose exit was never observed (e.g. it ended while the daemon was down).
	static constexpr int UNKNOWN_RETURN_CODE = std::numeric_limits<int>::min();

	explicit AppProcess(std::weak_ptr<Application> owner);
	virtual ~AppProcess();

	ProcessStartResult start(std::string cmd, std::string user, std::string workDir,
							 std::map<std::string, std::string> envMap, std::shared_ptr<ResourceLimitation> limit,
							 const std::string &stdoutFile = "", const Json::Value &stdinFileContent = EMPTY_STR_JSON,
							 int maxStdoutSize = APP_STD_OUT_MAX_FILE_SIZE, bool stdinPipe = false,
							 const SandboxSpec &sandbox = {});
	void terminate();
	void scheduleTermination(std::size_t timeoutSec, const std::string &from);
	/// True for backends with detached activities (API image pulls) without a PID.
	virtual bool running() const;
	/// Wait for AppMesh finalization; returns the run PID, 0 on timeout, or INVALID_PID; zero timeout polls.
	pid_t wait(std::chrono::milliseconds timeout, int *status = nullptr);

	virtual pid_t getpid() const;
	virtual int returnValue() const;
	/// True when the last run was killed by the OOM killer (cgroup counter or backend report).
	virtual bool oomKilled() const;
	const std::string &getUuid() const;
	const std::string &getKey() const;
	const std::string startError() const;
	virtual std::string containerId() const { return std::string(); }
	virtual const std::string getOutputMsg(long *position = nullptr, int maxSize = APP_STD_OUT_VIEW_DEFAULT_SIZE,
										   bool readLine = false, bool *moreAfter = nullptr);
	/// Block (bounded) until the output backend finished draining, so a one-shot reply reflects the whole output.
	/// `diedAtNs` is the daemon-clock exit observation; no-op by default (native output drains before completion).
	virtual void waitOutputDrained(std::int64_t diedAtNs) {}
	/// Inject bytes into a pipe-backed stdin; closePipe sends EOF, a full pipe reports bytes written; returns bytes written.
	long writeStdin(const std::vector<std::uint8_t> &data, bool closePipe);

	/// Health probe in the run's location; returns the probe exit code, nullopt when unprobeable.
	virtual std::optional<int> execHealthProbe(const std::string &cmd) { return std::nullopt; }
	/// Docker image HEALTHCHECK verdict: 0 healthy, 1 unhealthy, nullopt when undefined.
	virtual std::optional<int> containerHealthVerdict() { return std::nullopt; }
	/// True when the host PID is invisible and the backend needs the docker exit poll every tick.
	virtual bool needsAlwaysExitPoll() const { return false; }
	/// True when the backend poll is due even while event markers look fresh.
	virtual bool backendLivenessPollDue() const { return true; }
	/// After daemon restart, re-bind a recovered container run to its container by ownership labels.
	virtual void adoptRecoveredContainer() {}
	/// Fetch the authoritative run state and report the exit when the run ended.
	virtual void reportBackendExit();
	std::tuple<bool, uint64_t, float, uint64_t, std::string, pid_t>
	getProcessDetails(void *ptree = nullptr, bool includeTreeString = true, bool metricsSample = false);

protected:
	virtual pid_t startImpl(std::string cmd, std::string user, std::string workDir,
							std::map<std::string, std::string> envMap, std::shared_ptr<ResourceLimitation> limit,
							const std::string &stdoutFile, const Json::Value &stdinFileContent, int maxStdoutSize,
							bool stdinPipe, const SandboxSpec &sandbox);
	/// True when a live target was actually signaled/stopped; false lets the pending wait deliver the natural exit.
	virtual bool terminateImpl();

	void attach(int pid, const std::string &stdoutFile = "");
	void detach();
	/// Preserve an accepted start whose host PID already disappeared, then report its exit.
	void reportEarlyExit(int exitCode);
	/// Publish a run exit; backends without child-wait call this once from their thread (deduplicated).
	void onExit(int exitCode);
	void setStartError(const std::string &error, bool permanent = false);
	/// The owning Application; expired after the application dropped the run.
	std::weak_ptr<Application> owner() const { return m_owner; }
	/// Publish an accepted start; container backends without a PID use the same handshake as reportEarlyExit.
	void resolveStart(bool accepted, pid_t pid);
	bool isStartAccepted() const;
	/// True once a run exit was observed and its code recorded; returnValue() is final then.
	bool exitObserved() const;

private:
	static constexpr int FORCED_TERMINATION_EXIT_CODE = 9;
	friend class Application;

	void markRecovered();
	bool isRecovered() const;
	void startStdoutMonitoring();
	bool isFinalized() const noexcept;
	bool canReportExit() const noexcept;
	pid_t lastPid() const;
	/// Polled-exit report for runs without a child exit callback; container exit codes need a blocking inspect off the caller's thread.
	void reportPolledExitAsync();
	// Runs on the ProcessService thread: teardown and callbacks may block safely.
	void finalizeExit() noexcept;
	int validateCommand(const std::vector<std::string> &argv, const std::string &workDir);
	void prepareEnvironment(std::map<std::string, std::string> &envMap);
	long cleanupResources();
	bool onTimerTerminate();
	bool onTimerCheckStdout();
	static bool running(pid_t pid);
	static bool sameProcessRunning(pid_t pid, std::uint64_t expectedStart);

	const std::weak_ptr<Application> m_owner;
	// Ownerless runs (health checks, docker CLI helpers) log start/exit at debug.
	const bool m_internal;
	std::atomic_long m_timerTerminateId;
	std::atomic_long m_timerCheckStdoutId;
	off_t m_stdOutMaxSize;
	mutable std::mutex m_processMutex;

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

	mutable std::mutex m_cpuMutex;
	uint64_t m_lastProcCpuTime;
	std::chrono::steady_clock::time_point m_lastCpuSampleTime;
	uint64_t m_lastMetricProcCpuTime;
	std::chrono::steady_clock::time_point m_lastMetricCpuSampleTime;

	std::unique_ptr<LinuxCgroup> m_cgroup;
	const std::string m_uuid;
	const std::string m_key;
	std::atomic<pid_t> m_pid;
	// startImpl() writes m_lastPid without holding m_processMutex.
	std::atomic<pid_t> m_lastPid;
	std::uint64_t m_processStartToken;
	bool m_recovered;
	std::atomic<int> m_returnValue;
	std::atomic<bool> m_oomKilled;

	struct Lifecycle;
	std::unique_ptr<Lifecycle> m_lifecycle;

	std::unique_ptr<StdoutStrategy> m_stdoutStrategy;
};

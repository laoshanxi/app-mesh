#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include <boost/smart_ptr/shared_ptr.hpp>
#include <boost/thread/mutex.hpp>
#include <boost/thread/synchronized_value.hpp>
#include <json/json.h>

#include "../../common/TimerHandler.h"
#include "../../common/os/models.h"
#include "../process/LandlockPolicy.h"
#include "../process/ShellScriptLaunch.h"
#include "../rest/http/HttpRequest.h"
#include "AppBehavior.h"
#include "AppStdoutLog.h"
#include "AppUtils.h"

class AppTimer;
class CounterMetric;
class GaugeMetric;
class AppProcess;
class DailyLimitation;
class HMACVerifier;
class ResourceLimitation;
class TaskRequest;

using AppMeshProcess = boost::synchronized_value<std::shared_ptr<AppProcess>, boost::mutex>;

class Application : public TimerHandler, public AppBehavior
{
public:
	static constexpr int DEFAULT_STARTUP_PHASE = 100;
	/// Schedule-interval fallback for a recovered definition whose interval no longer parses.
	static constexpr int DEFAULT_START_INTERVAL_SECONDS = 7 * 24 * 3600;

	/// startHeld keeps the schedule dormant until releaseStart() (same-name replacement in Configuration::addApp).
	explicit Application(bool startHeld = false);
	virtual ~Application();

	const std::string &getName() const;
	pid_t getpid() const;
	int health() const;
	const std::string &healthCheckCmd() const;
	const std::string &getNamespace() const;
	const std::string &getNamespaceUid() const;
	void setNamespaceUid(const std::string &uid);
	const std::string &getOwnerPrincipalId() const;
	int getOwnerPermission() const;
	/// Sandbox of the next start of this application (Off for containers and system applications).
	SandboxMode effectiveSandboxMode() const;
	bool isPersistAble() const;
	bool isManaged() const;
	bool isOneShot() const;
	/// Base app name this on-demand run instance was spawned from (run_base marker); empty otherwise.
	const std::string &runBaseApp() const { return m_runBaseApp; }
	/// App-event fan-out name: run instances report under the base app where subscribers registered.
	const std::string &eventAppName() const { return m_runBaseApp.empty() ? m_name : m_runBaseApp; }
	/// True for cron and interval schedules (point-in-time runs).
	bool isRecurring() const;
	// stop_grace_period in seconds; 0 unset (containers apply their own default).
	int stopGraceSeconds() const { return m_bufferTime; }
	bool isContainerized() const { return !m_dockerImage.empty(); }
	/// Per-application workspace path under work/workspaces.
	std::string sandboxWorkdir() const;
	/// Container HEALTHCHECK verdict (read, never re-executed; bypasses health_check_cmd), else nullopt.
	std::optional<int> probeContainerHealth();
	/// Starts health_check_cmd of a native application; a refused probe carries the reason.
	std::shared_ptr<AppProcess> startHealthCheck();
	bool isEnabled() const;
	/// Error of the last start attempt when it failed with a permanent policy rejection; empty otherwise.
	std::string startRejectionError() const;
	bool isSystemProtected() const;
	int startupPhase() const;
	const std::vector<std::string> &dependsOn() const;
	void health(bool health);
	void setUnPersistable();

	static void FromJson(const std::shared_ptr<Application> &app, const Json::Value &obj) noexcept(false);
	virtual Json::Value AsJson(bool returnRuntimeInfo, void *ptree = nullptr);
	virtual void save();
	virtual void remove();
	/// A same-name replacement writes the same stdout paths; destruction must not delete them.
	void releaseStdoutFiles();
	/// Remove the scratch workspace of an anonymous run or workspaces of a deleted definition.
	void removeScratchWorkspace();
	void removeDefinitionWorkspaces();
	/// Deletes every workspace of a Principal (work/workspaces/<principal>).
	static void removePrincipalWorkspaces(const std::string &principalId);

	virtual void dump();

	bool available(const std::chrono::system_clock::time_point &now = std::chrono::system_clock::now());
	/// Adopts a recovered (daemon-restart orphaned) pid; returns true when the process is alive.
	bool attach(int pid);
	void execute(void *ptree = nullptr, bool refreshMetrics = false);
	void enable();
	/// Flips the status to DISABLED and suspends scheduling; callers stop the runs.
	void disable();
	/// Stops the current and buffer runs; idempotent.
	void stopAllProcesses();
	void destroy();
	void scheduleRemoval(int timeoutSeconds);

	std::string runAsync(int timeoutSeconds) noexcept(false);
	std::string runSync(int timeoutSeconds, std::shared_ptr<HttpRequest> asyncHttpRequest) noexcept(false);
	std::tuple<std::string, bool, int> getOutput(long &position, long maxSize, const std::string &processUuid = "",
												 int index = 0, size_t timeout = 0);

	void sendTask(std::shared_ptr<HttpRequest> asyncHttpRequest);
	bool deleteTask();
	/// Cancels the active task only when it belongs to that SSE stream.
	bool deleteTask(const std::string &sseStreamId);
	void fetchTask(const std::string &processKey, std::shared_ptr<HttpRequest> asyncHttpRequest);
	void replyTask(const std::string &processKey, std::shared_ptr<HttpRequest> asyncHttpRequest);
	// Worker incremental result: delivered when the in-flight caller streams.
	void partialTask(const std::string &processKey, std::string_view payload, bool &delivered);
	std::tuple<int, std::string> taskStatus();

	// Interactive stdin (pipe apps): inject bytes; `closePipe` sends EOF. Returns bytes written.
	long writeStdin(const std::vector<std::uint8_t> &data, bool closePipe, const std::string &processUuid = "");

	bool isCurrentProcessUuid(const std::string &processUuid);
	/// True while a run occupies the slot and has not finalized; false between runs.
	bool hasLiveRun();
	/// UUID of the run currently in the slot; empty when the slot is empty.
	std::string currentProcessUuid();
	/// Verify the caller's per-request HMAC proof and return the process UUID.
	std::string currentProcessUuidForProof(const std::string &message, const std::string &hmacSignature);
	/// Verifies a per-request HMAC signature against the current process pre-shared key.
	bool verifyProcessProof(const std::string &message, const std::string &hmacSignature);
	/// Signs a message with the current process pre-shared key; empty when no proof exists.
	std::string signProcessProof(const std::string &message);

	// A container die event pushed by the agent: reports the exit like the scheduler poll.
	void reportContainerEvent(const std::string &containerId);
	/// Blocks until the spawned process has read its pre-shared key (startup fail-fast).
	bool waitProcessProofRead();

	void initMetrics();
	void initMetrics(std::shared_ptr<Application> fromApp);
	void clearMetrics();

private:
	friend class AppProcess;
	friend class HttpRequestOutputView;
	friend class Configuration;

	STATUS getStatus() const;
	std::string getYamlPath();

	/// Delete this application's YAML only when the file still carries its exact name.
	void removeOwnedYamlFile(const std::string &path);

	// The bool marks an abandoned completion: the application was destroyed before the run could
	// report, so waiters must answer their callers without an exit code.
	using RunCompletionCallback = std::function<void(bool abandoned)>;
	using RunCompletionSubscription = std::uint64_t;
	static constexpr RunCompletionSubscription INVALID_RUN_COMPLETION_SUBSCRIPTION = 0;

	/// Re-arms the schedule after construction with startHeld; no-op unless enabled.
	void releaseStart();
	// Lifecycle convergence (scheduler thread)
	void maintainRuntime(const std::chrono::system_clock::time_point &now);
	// Fills `unmet` with dependencies that are disabled, not running, or unhealthy.
	bool unmetDependencies(std::vector<std::string> &unmet) const;
	// Recomputes the gate, updates the waiting_for snapshot, logs transitions.
	bool refreshDependencyGate();
	const std::vector<std::string> waitingFor() const;
	void stopUnavailableRun(const std::chrono::system_clock::time_point &now);
	bool stopCurrentRun();
	bool onTimerRemoval();
	// Uses the scheduler's shared process snapshot.
	void collectMetrics(void *ptree, bool refreshMetrics);
	void healthCheck();
	void applyExitPolicy();

	std::string startRun(bool onDemand, int timeoutSeconds, const std::shared_ptr<HttpRequest> &completionRequest = nullptr,
						 std::uint64_t lifecycleGeneration = 0);
	std::shared_ptr<AppProcess> createProcess(const std::string &dockerImage, const std::string &appName,
											  const std::string &workingDir);
	// Merge docker_ports/volumes/network into a Docker create request body copy.
	void compileDockerContainerFields(Json::Value &createBody) const;
	void terminate(std::shared_ptr<AppProcess> process);
	void onStartAccepted(const std::string &runId, pid_t pid);
	void recordStartFailure(const std::string &runId, const std::string &error, bool onDemand, bool permanent = false);
	// Natural exits latch restart only when reporter is the current run.
	void recordProcessExit(int code, bool naturalExit, AppProcess *reporter, long stdoutDispatchedBytes);
	void completeRun(const std::string &runId);
	// App teardown answer for waiters that can never see an exit report.
	void abandonPendingRunCompletions();

	// Managed process proof (Agent, Workflow): per-spawn PSK handed over through shared memory on every start.
	bool usesProcessProof() const;
	std::shared_ptr<HMACVerifier> issueProcessProof(const std::string &execUser,
													std::map<std::string, std::string> &envMap) const;
	void activateProcessProof(const std::string &runId, const std::shared_ptr<HMACVerifier> &proof, bool startAccepted);

	RunCompletionSubscription subscribeRunCompletion(const std::string &processUuid, RunCompletionCallback callback);
	void unsubscribeRunCompletion(RunCompletionSubscription subscription);

	// Restart ignores timer spacing (keepalive), so crash-loop backoff must throttle it.
	std::chrono::seconds restartDelay(bool bypassesSchedule = false);
	void scheduleNext(std::chrono::system_clock::time_point startFrom = std::chrono::system_clock::now(),
					  std::chrono::system_clock::time_point minNext = std::chrono::system_clock::time_point::min());
	void scheduleStartAt(const std::chrono::system_clock::time_point &when);
	std::uint64_t consumeScheduledStart(const std::chrono::system_clock::time_point &now);

	/// True for native applications Landlock can confine.
	bool sandboxApplies() const;
	/// True for non-system container applications, which get a workspace but no Landlock mode.
	bool containerWorkspaceApplies() const;
	/// The directory a run starts in: the sandbox workspace when the next start is sandboxed.
	std::string effectiveWorkdir() const;
	static std::string principalWorkspaceDir(const std::string &principalId);
	std::string ensureWorkspaceOwner(const std::string &workdir, const std::string &execUser);
	/// Create workspace directories and note whether this run created them; returns failure reason or empty.
	std::string createSandboxWorkspace(const std::string &workdir);
	/// Validate a sandboxed start and ready its workspace; returns rejection reason or empty.
	std::string prepareSandboxRun(SandboxSpec &sandbox, const std::string &workdir,
								  std::map<std::string, std::string> &envMap);

	const std::string getExecUser() const;
	const std::string &getCmdLine() const;
	std::map<std::string, std::string> getMergedEnvMap() const;
	// Sudo login wrapper target user; empty when no passthrough (session_login/Docker) is needed.
	std::string sudoLoginUser() const;

	void setLastError(const std::string &error) noexcept(false);
	const std::string getLastError() const noexcept(false);
	void setUnavailableError() noexcept(false);

	enum class Kind
	{
		Managed,
		OneShot,
		SystemAgent,
		System
	};

	std::shared_ptr<AppTimer> m_timer;
	Kind m_kind;

	std::string m_name;
	std::string m_namespace;
	std::string m_namespaceUid;
	std::string m_commandLine;
	std::string m_description;
	// run_base marker: set only by AppHandler::parseAndRegRunApp; never client-writable.
	std::string m_runBaseApp;
	// Deadline of the armed removal hold; scheduleRemoval never shortens it.
	std::chrono::steady_clock::time_point m_removeDeadline{};
	std::string m_ownerPrincipalId;
	std::string m_executionUser;
	int m_startupPhase;
	std::vector<std::string> m_dependsOn;
	int m_ownerPermission;
	// Definition carried explicit permission; 0 must survive GET->PUT instead of absent-field default.
	bool m_ownerPermissionExplicit{false};
	std::string m_workdir;
	std::string m_stdoutFile;
	Json::Value m_metadata;
	// "stdin": "pipe" — the daemon keeps the pipe write end open for writeStdin.
	bool m_stdinPipe{false};
	bool m_shellApp;
	bool m_sessionLogin;
	int m_stdoutCacheNum;
	std::shared_ptr<ShellAppFileGen> m_shellAppFile;
	std::shared_ptr<LogFileQueue> m_stdoutFileQueue;
	// stdout bytes pumped for the last exited run (-1 before exit); distinguishes never-reached vs lost.
	std::atomic<long> m_lastStdoutDispatchedBytes{-1};

	std::chrono::system_clock::time_point m_startTime;
	std::chrono::system_clock::time_point m_endTime;
	std::string m_startIntervalValue;
	int m_startInterval;
	std::string m_bufferTimeValue;
	int m_bufferTime;
	enum class ScheduleKind
	{
		Continuous,
		Interval,
		Cron
	};
	ScheduleKind m_scheduleKind;
	std::shared_ptr<AppProcess> m_bufferProcess;

	std::chrono::system_clock::time_point m_regTime;
	std::string m_healthCheckCmd;
	const std::string m_appId;

	std::atomic_long m_timerRemoveId;
	std::shared_ptr<DailyLimitation> m_dailyLimit;
	std::shared_ptr<ResourceLimitation> m_resourceLimit;
	std::map<std::string, std::string> m_envMap;
	std::map<std::string, std::string> m_secEnvMap;
	std::string m_dockerImage;
	std::vector<std::string> m_dockerPorts;
	std::vector<std::string> m_dockerVolumes;
	std::string m_dockerNetwork;

	AppMeshProcess m_process;
	// This run created its sandbox workspace, so no earlier data lives in it.
	std::atomic<bool> m_sandboxWorkspaceCreated{false};
	// effectiveSandboxMode() runs per probe/validation, so its degrade warning must fire only once.
	mutable std::atomic<bool> m_sandboxDegradeWarned{false};
	// Per-spawn PSK proof for managed system processes (Agent/Workflow); replaced per spawn, under lock.
	std::shared_ptr<HMACVerifier> m_processProof;
	std::atomic_bool m_health;
	std::atomic<STATUS> m_status;
	mutable std::mutex m_saveMutex; // Serialise concurrent save() on same app yaml.

	// Runtime lifecycle details are intentionally hidden from Application's interface;
	// the definition owns the run snapshot, completion registry, backoff, and their locks.
	struct Runtime;
	std::unique_ptr<Runtime> m_runtime;

	boost::synchronized_value<std::string> m_lastError;
	// Dependency names not yet satisfied at the last scheduler pass (runtime info).
	boost::synchronized_value<std::vector<std::string>> m_waitingFor;
	TaskRequest m_task;

	// Metrics shared by replacement Application instances
	struct MetricsState
	{
		std::mutex mutex;
		// Identity only; never dereferenced (may point to a destroyed instance).
		const Application *owner = nullptr;
		std::shared_ptr<CounterMetric> startCount;
		std::shared_ptr<CounterMetric> collectionError;
		std::shared_ptr<GaugeMetric> memory;
		std::shared_ptr<GaugeMetric> cpu;
		std::shared_ptr<GaugeMetric> appPid;
		std::shared_ptr<GaugeMetric> fileDesc;
		std::shared_ptr<GaugeMetric> enabled;
		std::shared_ptr<GaugeMetric> running;
		std::shared_ptr<GaugeMetric> healthy;
		unsigned long long starts = 0;
	};
	std::shared_ptr<MetricsState> m_metrics;
	void syncStateMetrics();
	static void resetMetricHandles(MetricsState &metrics);
};

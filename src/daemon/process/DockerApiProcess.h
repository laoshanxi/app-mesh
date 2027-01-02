#pragma once

#include <atomic>
#include <map>
#include <optional>
#include <string>

#include <json/json.h>

#include "AppProcess.h"

struct HttpResponse;

// Exit code marker for container-channel failures that never produced an exit code.
constexpr int DOCKER_COMMAND_ERROR = -200;

// Ownership labels stamped at create by the agent; cleanup only deletes owned containers.
constexpr const char *const DOCKER_LABEL_MANAGED = "appmesh.managed";
constexpr const char *const DOCKER_LABEL_APP = "appmesh.app";
// Which node owns the container: nodes sharing one Docker engine must never judge or delete each other's.
constexpr const char *const DOCKER_LABEL_NODE = "appmesh.node";

/// Node identity stamped into ownership labels (the OS hostname).
std::string dockerNodeIdentity();

/// Why container applications cannot run on this node; empty when usable.
std::string dockerUnavailableReason();

/// High-risk host-facing Docker settings; host bind mounts must stay inside workspaceRoot.
std::vector<std::string> dockerHostSecurityFindings(Json::Value &createBody, const std::string &workspaceRoot = {},
													const std::string &hostWorkspaceRoot = {});

// Daemon-owned run-state machine driving the agent's container lifecycle service over the loopback REST listener (PSK-signed).
class DockerApiProcess : public AppProcess
{
public:
	DockerApiProcess(std::weak_ptr<Application> owner, const std::string &appName, const std::string &dockerImage);
	~DockerApiProcess() override;

	/// Signed ping through the container service at boot; noop without Docker.
	static void selfCheckDockerAgent();
	/// Log or with APPMESH_DOCKER_ORPHAN_SWEEP=delete remove labeled containers of gone applications.
	static void sweepOrphanContainers();
	/// Liveness of the agent's event pushes: fresh markers demote the scheduler poll.
	static void noteContainerEventsAlive();
	static bool containerEventsFresh();
	/// "appmesh-<node>-<app>" container name, namespaced by node and app.
	static std::string namespacedContainerName(const std::string &appName);
	/// Request the local agent's container service; timeoutSeconds 0 keeps the default.
	static std::shared_ptr<HttpResponse> requestDockerAgent(const web::http::method &mtd, const std::string &path,
															std::map<std::string, std::string> query, Json::Value *body,
															long timeoutSeconds = 0);

	pid_t getpid() const override;
	std::string containerId() const override;
	int returnValue() const override;
	/// True once the engine reported this container as OOM killed.
	bool oomKilled() const override;
	/// Get stdout from the agent's log projection, or from this run's archive once the container is gone.
	/// `moreAfter` reports a capped fetch that left log undelivered: a raw-capped page can hold
	/// fewer payload bytes than `maxSize` (per-line stamps), so size alone is no truncation signal.
	const std::string getOutputMsg(long *position = nullptr, int maxSize = APP_STD_OUT_VIEW_DEFAULT_SIZE,
								   bool readLine = false, bool *moreAfter = nullptr) override;
	/// Bounded wait for the engine to finish copying stdout into the container log after the die report.
	void waitOutputDrained(std::int64_t diedAtNs) override;
	/// Health probe inside the container via the exec operation.
	std::optional<int> execHealthProbe(const std::string &cmd) override;
	void reportBackendExit() override;
	/// Re-bind a recovered run to its container by name and ownership labels.
	void adoptRecoveredContainer() override;
	/// Image HEALTHCHECK verdict from the inspect projection (Health status).
	std::optional<int> containerHealthVerdict() override;
	/// An image pull is a detached activity; the run stays alive until the pull thread reports.
	bool running() const override;

protected:
	// stdinPipe is rejected at registration; unused, satisfies the backend contract.
	pid_t startImpl(std::string cmd, std::string execUser, std::string workDir, std::map<std::string, std::string> envMap,
					std::shared_ptr<ResourceLimitation> limit, const std::string &stdoutFile,
					const Json::Value &stdinFileContent, int maxStdoutSize, bool stdinPipe,
					const SandboxSpec &sandbox) override;
	bool terminateImpl() override;

private:
	// POST /image/ensure on a worker thread; progress lands in the stdout file.
	void startApiImagePull(std::map<std::string, std::string> envMap, int pullTimeoutSeconds, const std::string &stdoutFile);
	// Persist the container's final logs before deletion, best effort.
	void archiveContainerLogs(const std::string &containerId);
	// The agent's inspect projection; nullopt on any failure, never a fabricated state.
	std::optional<Json::Value> inspectState(const std::string &idOrName) const;
	static std::string joinLogLines(const Json::Value &logs);
	// This run's own stdout archive slot; guarded by m_dockerMutex.
	std::string stdoutArchiveFile() const;
	// SIGTERM grace before SIGKILL: stop_grace_period, docker's 10s default.
	int stopGraceSeconds() const;
	void setContainerId(const std::string &containerId);
	std::string takeContainerId();
	const std::string &legacyContainerName() const { return m_legacyContainerName; }
	bool needsAlwaysExitPoll() const override;
	bool backendLivenessPollDue() const override;

	const std::string m_containerName;
	const std::string m_dockerImage;
	// The pre-namespacing container name, kept to clean up containers created before namespacing.
	const std::string m_legacyContainerName;
	// Where the exit archive lands; empty without a stdout file.
	std::string m_stdoutFile;
	// Set right after attach(): the host PID is observable.
	std::atomic_bool m_hostPidVisible{false};
	mutable std::atomic_bool m_containerRunning{false};
	mutable std::atomic_bool m_oomKilled{false};
	// Last backend poll time in steady ms; bounds how long fresh markers suppress the poll.
	mutable std::atomic<int64_t> m_lastBackendPollMs{0};
	// A pull is a detached thread kept alive through this in-flight flag.
	std::atomic_bool m_pullInFlight{false};
	std::atomic_bool m_pullCancelled{false};
	std::string m_containerId;
	mutable std::mutex m_dockerMutex;
	// docker's log since filter is inclusive: lines stamped exactly at the output cursor return on
	// every read; remember how many were handed out so the next read skips them. m_dockerMutex-guarded.
	long m_outputCursorNs{0};
	int m_outputCursorDups{0};
};

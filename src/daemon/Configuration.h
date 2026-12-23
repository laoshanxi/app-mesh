// src/daemon/Configuration.h
#pragma once

#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <ace/Map_Manager.h>
#include <ace/Recursive_Thread_Mutex.h>
#include <boost/filesystem.hpp>
#include <nlohmann/json.hpp>

class RestHandler;
class AuthorizationStore;
class Label;
class Application;

/// <summary>
/// Configuration file <config.yaml> parse/update
/// </summary>
struct JsonDocker
{
	// Docker container support master switch; absent key keeps true so an
	// upgrade never silently strands existing container applications.
	bool m_enable = true;
	// off | audit | enforce; anything else keeps off so a typo cannot weaken it.
	std::string m_hostSecurityPolicy = "off";
	static std::shared_ptr<JsonDocker> FromJson(const nlohmann::json &jsonValue);
	nlohmann::json AsJson() const;
};

class Configuration
{
public:
	struct BaseConfig
	{
		BaseConfig();
		static std::shared_ptr<BaseConfig> FromJson(const nlohmann::json &jsonObj);
		nlohmann::json AsJson() const;

		std::string m_defaultExecUser;
		std::string m_defaultWorkDir;
		int m_scheduleInterval;
		bool m_disableExecUser;
		std::string m_logLevel;
		std::string m_posixTimezone;
	};
	struct JsonSsl
	{
		static std::shared_ptr<JsonSsl> FromJson(const nlohmann::json &jsonObj);
		nlohmann::json AsJson() const;
		// False = plaintext listeners (TLS terminates at an upstream gateway).
		bool m_sslEnabled;
		bool m_sslVerifyServer;
		bool m_sslVerifyClient;
		std::string m_certFile;
		std::string m_certKeyFile;
		std::string m_clientCertFile;
		std::string m_clientCertKeyFile;
		std::string m_sslCaPath;
		JsonSsl();
	};

	struct JsonRest
	{
		JsonRest();
		/// `previous` seeds the invalid-value fallbacks on reload (SIGHUP):
		/// an unusable hardening mode keeps the running setting instead of
		/// silently resetting to the boot default.
		static std::shared_ptr<JsonRest> FromJson(const nlohmann::json &jsonObj, const JsonRest *previous = nullptr);
		nlohmann::json AsJson() const;

		bool m_restEnabled;
		bool m_corsDisabled;
		// Metrics endpoints require bearer auth + config-view; false is an escape
		// hatch for a trusted-network Prometheus scraper (exposes host internals).
		bool m_metricsRequireAuth;
		// CORS: Origins echoed in Access-Control-Allow-Origin. Empty (default)
		// sends no CORS headers at all — the UI is a same-origin proxy.
		std::set<std::string> m_corsAllowOrigins;
		std::set<std::string> m_csrfAllowedOrigins; // CSRF: Origins allowed for cookie-auth state-changing requests
		// Request hardening: nonce replay protection and HMAC request signature,
		// each one of off | audit | enforce; window bounds both the nonce memory
		// and the accepted X-Timestamp skew (10..3600s).
		std::string m_requestReplayProtection;
		std::string m_requestSignature;
		int m_requestReplayWindowSeconds;
		std::string m_fileAllowedBaseDir;
		int m_workerThreads;
		int m_transportIoThreads;
		int m_restListenPort;
		int m_promListenPort;
		std::string m_restListenAddress;
		int m_tcpApiPort;
		int m_webSocketPort;
		std::shared_ptr<JsonSsl> m_ssl;
	};

	Configuration();
	virtual ~Configuration();

	static std::shared_ptr<Configuration> instance();
	static void instance(std::shared_ptr<Configuration> config);
	static std::string readConfiguration();
	static void handleSignal();
	/// Reload the configuration if SIGHUP asked for it; call from the main loop.
	static void reloadOnSignal();

	/// `previous` (hot reload) seeds invalid-value fallbacks in the nested
	/// FromJson parsers, so a bad reload keeps the running setting.
	static std::shared_ptr<Configuration> FromJson(nlohmann::json &jsonValue, bool applyEnv = false,
												   const Configuration *previous = nullptr) noexcept(false);
	nlohmann::json AsJson();
	void loadApps(const boost::filesystem::path &appDir);
	void saveConfigToDisk();
	void hotUpdateAndSave(nlohmann::json &config);
	void hotUpdate(nlohmann::json &config);
	/// `reportIgnored` is false for a side document: its variables belong to the main configuration.
	static bool overrideConfigWithEnv(nlohmann::json &jsonConfig, bool reportIgnored = true);
	static bool applyEnvConfig(nlohmann::json &jsonValue, std::string envValue);
	void registerPrometheus();
	bool prometheusEnabled() const;

	std::vector<std::shared_ptr<Application>> getApps() const;
	/// Registers an application. The map update is atomic under the mutation
	/// lock; slow replacement (old app destruction) and start-up run outside
	/// it. With enforceRegistration, a registration slot no longer holding
	/// expectedRegistration is a lost race and yields nullptr (409 at REST).
	std::shared_ptr<Application> addApp(const nlohmann::json &jsonApp, bool persistable = true,
		const std::shared_ptr<Application> &expectedRegistration = nullptr, bool enforceRegistration = false);
	/// Removes an application; the map update is atomic, destruction runs
	/// outside the mutation lock. Returns false when an expected pointer no
	/// longer matches (stale request).
	bool removeApp(const std::string &appName, const Application *expected = nullptr);
	std::shared_ptr<Application> parseApp(const nlohmann::json &jsonApp);
	/// Registers a parsed application from app recovery without REST-path
	/// validation (see validateRecoveredDependencies). Takes the app mutation lock.
	void registerRecoveredApp(const std::shared_ptr<Application> &app);
	/// Rejects non-converging depends_on: on-demand or recurring apps, unknown
	/// names, cycles.
	void validateDependencies(const std::shared_ptr<Application> &app, bool persistable) const noexcept(false);
	/// Graph-wide depends_on validation of recovered apps; call once after all
	/// loadApps calls. Cycles refuse partial recovery, dangling names only warn.
	void validateRecoveredDependencies() const noexcept(false);
	/// Removes applications whose custom namespace was deleted or recreated
	/// (namespace uid mismatch). Called after a replicated tenancy apply.
	void reconcileTenancyNamespaces();

	int getScheduleInterval();
	int getRestListenPort();
	// Docker.HostSecurityPolicy: off (default) | audit | enforce, hot-reloaded.
	std::string getDockerHostSecurityPolicy();
	// Docker.Enable master switch (default true), hot-reloaded.
	bool getDockerEnabled();
	std::string getRestListenAddress();
	int getTcpApiPort();
	int getWebSocketPort();
	nlohmann::json serializeApplication(bool returnRuntimeInfo, const std::string &user, bool returnUnPersistApp,
										const std::string &namespaceName = "default") const;
	std::shared_ptr<Application> getApp(const std::string &appName, bool throwOnNotFound = true) const noexcept(false);
	/// Name lookup restricted to a namespace; an app in another namespace is treated as not found.
	std::shared_ptr<Application> getAppInNamespace(const std::string &appName, const std::string &namespaceName,
												   bool throwOnNotFound = true) const noexcept(false);
	std::shared_ptr<Application> getApp(const void *app) const;
	bool isAppExist(const std::string &appName);
	std::string generateRunAppName(const std::string &provideAppName);
	/// Stops and removes the on-demand run instances spawned from `baseName`
	/// (their `<base>_N` registrations). Used by base-app delete; the delete
	/// permission check on the base governs the cascade. Returns the removal
	/// count, or -1 when instances kept re-registering past the resweep bound.
	int removeRunInstances(const std::string &baseName);
	/// Removes runtime/stdout files of applications that are no longer registered
	/// (run instances whose exit-grace window spanned a daemon restart). Call once
	/// per boot after every application object is restored (recovered definitions
	/// and the agent app alike), so their files count as owned.
	void sweepOrphanStdoutFiles();
	/// Flips the status to DISABLED and persists it under the mutation lock;
	/// stopping the runs happens outside the lock (a slow Docker backend must
	/// not stall other application management). Returns false on a stale
	/// expected pointer.
	bool disableApp(const std::string &appName, const Application *expected = nullptr);
	void enableApp(const std::string &appName);
	const nlohmann::json getAgentAppJson() const;

	std::shared_ptr<Label> getLabel() { return m_label; }

	const std::string getLogLevel() const;
	const std::string getDefaultExecUser() const;
	bool getDisableExecUser() const;
	const std::string getWorkDir() const;
	/// work/share under the working directory: shared exchange area, default app workdir.
	const std::string getWorkShareDir() const;
	/// work/runtime under the working directory: daemon-private state root (stdio, shell, snapshot).
	const std::string getRuntimeDir() const;
	bool getSslVerifyClient() const;
	bool getSslVerifyServer() const;
	bool getSslEnabled() const;
	std::string getSSLCertificateFile() const;
	std::string getSSLCertificateKeyFile() const;
	std::string getSSLCaPath() const;
	bool getRestEnabled() const;
	bool getCorsDisabled() const;
	bool metricsRequireAuth() const;
	std::set<std::string> getCorsAllowOrigins() const;
	/// Shared CORS decision (opt-in, no wildcard): true when the origin may be echoed.
	bool corsAllowsOrigin(const std::string &origin) const;
	std::string getRequestReplayProtection() const;
	std::string getRequestSignature() const;
	int getRequestReplayWindowSeconds() const;
	std::set<std::string> getCsrfAllowedOrigins() const;
	std::string getFileAllowedBaseDir() const;
	/// The file-jail 403 body: when the default work-tree jail refused the path
	/// it names the exchangeable share/, an explicit base is named as is.
	std::string filePathNotAllowedMessage() const;
	std::size_t getWorkerThreads() const;
	std::size_t getTransportIoThreads() const;
	const std::string getPosixTimezone() const;

	bool checkOwnerPermission(const std::string &principalId, const std::string &ownerPrincipalId,
		int appPermission, bool requestWrite) const;

	void dump();

private:
	friend class RestHandler;
	friend class AuthorizationStore;
	std::unique_lock<std::recursive_mutex> lockAppMutation() const;
	bool isCurrentApp(const std::string &appName, const std::shared_ptr<Application> &expected) const;
	/// True when same-namespace depends_on edges reachable from `seedDeps` reach `targetName`.
	bool dependencyCycleExists(const std::vector<std::string> &seedDeps, const std::string &targetName,
							   const std::string &namespaceName) const;

private:
	mutable ACE_Map_Manager<std::string, std::shared_ptr<Application>, ACE_Recursive_Thread_Mutex> m_apps;
	mutable ACE_Map_Manager<std::string, int, ACE_Recursive_Thread_Mutex> m_appNameIndexMap;
	// Serializes same-name replacement/removal across parse, metric transfer and map mutation.
	mutable std::recursive_mutex m_appMutationMutex;
	std::shared_ptr<BaseConfig> m_baseConfig;
	std::shared_ptr<JsonRest> m_rest;
	std::shared_ptr<JsonDocker> m_docker;
	// Runtime exporter state is fixed at startup.
	bool m_runtimePrometheusEnabled = false;

	mutable std::recursive_mutex m_hotupdateMutex;

	std::shared_ptr<Label> m_label;

	static std::shared_ptr<Configuration> m_instance;
};

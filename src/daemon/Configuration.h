// src/daemon/Configuration.h
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <boost/unordered/concurrent_flat_map.hpp>
#include <filesystem>
#include <json/json.h>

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
	static std::shared_ptr<JsonDocker> FromJson(const Json::Value &jsonValue);
	Json::Value AsJson() const;
};

/// Node-level sandbox switch and default mode (config.yaml `Sandbox`).
struct JsonSandbox
{
	bool m_enable = false;
	std::string m_mode = "off";
	/// `previous` seeds the invalid-value fallback on reload.
	static std::shared_ptr<JsonSandbox> FromJson(const Json::Value &jsonValue, const JsonSandbox *previous = nullptr);
	Json::Value AsJson() const;
};

class Configuration
{
public:
	struct BaseConfig
	{
		BaseConfig();
		static std::shared_ptr<BaseConfig> FromJson(const Json::Value &jsonObj);
		Json::Value AsJson() const;

		std::string m_defaultExecUser;
		std::string m_defaultWorkDir;
		int m_scheduleInterval;
		bool m_disableExecUser;
		std::string m_logLevel;
		std::string m_posixTimezone;
	};
	struct JsonSsl
	{
		static std::shared_ptr<JsonSsl> FromJson(const Json::Value &jsonObj);
		Json::Value AsJson() const;
		// False = plaintext listeners (TLS terminates at an upstream gateway).
		bool m_sslEnabled;
		bool m_sslVerifyServer;
		bool m_sslVerifyClient;
		// Packaged defaults so a minimal config.yaml still provisions and
		// resolves the generated set; empty would silently skip auto-TLS.
		std::string m_certFile = "ssl/server.pem";
		std::string m_certKeyFile = "ssl/server-key.pem";
		std::string m_clientCertFile;
		std::string m_clientCertKeyFile;
		std::string m_sslCaPath = "ssl/ca.pem";
		JsonSsl();
	};

	struct JsonRest
	{
		JsonRest();
		/// `previous` seeds the invalid-value fallbacks on reload (SIGHUP):
		/// an unusable hardening mode keeps the running setting instead of
		/// silently resetting to the boot default.
		static std::shared_ptr<JsonRest> FromJson(const Json::Value &jsonObj, const JsonRest *previous = nullptr);
		Json::Value AsJson() const;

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
		int m_workerThreads;      // 0 = derive from the CPUs the daemon may use
		int m_transportIoThreads; // 0 = derive from the CPUs the daemon may use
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
	static std::string readConfiguration(const std::string &explicitConfigPath = "");
	// The --config file: read, save and initPaths all target it when set.
	static const std::string &getExplicitConfigPath();
	static void setExplicitConfigPath(const std::string &path);
	static void handleSignal();
	/// Reload the configuration if SIGHUP asked for it; call from the main loop.
	static void reloadOnSignal();

	/// `previous` (hot reload) seeds invalid-value fallbacks in the nested
	/// FromJson parsers, so a bad reload keeps the running setting.
	static std::shared_ptr<Configuration> FromJson(Json::Value &jsonValue, bool applyEnv = false,
												   const Configuration *previous = nullptr) noexcept(false);
	Json::Value AsJson();
	void loadApps(const std::filesystem::path &appDir);
	void saveConfigToDisk();
	void hotUpdateAndSave(Json::Value &config);
	void hotUpdate(Json::Value &config);
	/// REST.SSL keys read only at startup and rejected by hot update.
	static const std::vector<std::string> &startupOnlySslKeys();
	/// `reportIgnored` is false for a side document: its variables belong to the main configuration.
	static bool overrideConfigWithEnv(Json::Value &jsonConfig, bool reportIgnored = true);
	void registerPrometheus();
	bool prometheusEnabled() const;

	std::vector<std::shared_ptr<Application>> getApps() const;
	/// Registers or replaces an application. With enforceRegistration, returns
	/// nullptr on a stale add (registered app != expectedRegistration); slow
	/// replacement and start-up run outside the mutation lock.
	std::shared_ptr<Application> addApp(const Json::Value &jsonApp, bool persistable = true,
										const std::shared_ptr<Application> &expectedRegistration = {},
										bool enforceRegistration = false);
	/// Removes an application. Returns false when `expected` no longer matches
	/// the registered application (stale remove). The map update is atomic;
	/// process destruction and persistence run outside the mutation lock.
	bool removeApp(const std::string &appName, const Application *expected = nullptr);
	/// Existing name matching `appName` case-insensitively but not exactly, or empty.
	std::string caseInsensitiveNameConflict(const std::string &appName) const;
	/// Graph-wide depends_on validation of recovered apps; call once after all
	/// loadApps calls. Cycles refuse partial recovery, dangling names only warn.
	void validateRecoveredDependencies() const noexcept(false);
	void reconcileTenancyNamespaces();

	int getScheduleInterval();
	int getRestListenPort();
	// Docker.HostSecurityPolicy: off (default) | audit | enforce, hot-reloaded.
	std::string getDockerHostSecurityPolicy();
	bool getDockerEnabled();
	/// Sandbox.Enable; false ignores every Principal sandbox.mode.
	bool sandboxEnabled() const;
	/// Sandbox.Mode: off | write | strict, the default for Principals without sandbox.mode.
	const std::string getSandboxMode() const;
	std::string getRestListenAddress();
	int getTcpApiPort();
	int getWebSocketPort();
	Json::Value serializeApplication(bool returnRuntimeInfo, const std::string &user, bool returnUnPersistApp,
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
	/// Disables an application; false on a stale disable. Status flip and save
	/// under the mutation lock, termination outside it.
	bool disableApp(const std::string &appName, const Application *expected = nullptr);
	void enableApp(const std::string &appName);
	const Json::Value getAgentAppJson() const;

	std::shared_ptr<Label> getLabel() { return m_label; }

	const std::string getLogLevel() const;
	const std::string getDefaultExecUser() const;
	bool getDisableExecUser() const;
	const std::string getWorkDir() const;
	/// work/share under the working directory: shared exchange area, default app workdir.
	const std::string getWorkShareDir() const;
	/// work/runtime under the working directory: daemon-private state root (stdio, shell, uploads, snapshot).
	const std::string getRuntimeDir() const;
	bool getSslVerifyClient() const;
	bool getSslVerifyServer() const;
	bool getSslEnabled() const;
	std::string getSSLCertificateFile() const;
	std::string getSSLCertificateKeyFile() const;
	std::string getSSLCaPath() const;
	std::string getSSLClientCertificateFile() const;
	std::string getSSLClientCertificateKeyFile() const;
	bool getRestEnabled() const;
	bool metricsRequireAuth() const;
	std::set<std::string> getCorsAllowOrigins() const;
	/// Shared CORS decision (opt-in, no wildcard): true when the origin may be echoed.
	bool corsAllowsOrigin(const std::string &origin) const;
	std::string getRequestReplayProtection() const;
	std::string getRequestSignature() const;
	int getRequestReplayWindowSeconds() const;
	std::set<std::string> getCsrfAllowedOrigins() const;
	std::string getFileAllowedBaseDir() const;
	/// Effective worker threads: the configured value, or the CPU-derived default
	/// (capped) when the configuration leaves it at 0.
	std::size_t getWorkerThreads() const;
	/// Effective IO threads per transport listener, CPU-derived when configured as 0.
	std::size_t getTransportIoThreads() const;
	const std::string getPosixTimezone() const;

	bool checkOwnerPermission(const std::string &principalId, const std::string &ownerPrincipalId, int appPermission,
							  bool requestWrite) const;

	void dump();

private:
	friend class AppHandler;
	friend class TenancyHandler;
	friend class AuthorizationStore;
	static bool applyEnvConfig(Json::Value &jsonValue, std::string envValue);
	std::shared_ptr<Application> parseApp(const Json::Value &jsonApp);
	/// Registers a parsed application from app recovery without REST-path
	/// validation (see validateRecoveredDependencies). Takes the app mutation lock.
	void registerRecoveredApp(const std::shared_ptr<Application> &app);
	/// Rejects non-converging depends_on: on-demand or recurring apps, unknown
	/// names, cycles.
	void validateDependencies(const std::shared_ptr<Application> &app, bool persistable) const noexcept(false);
	bool getCorsDisabled() const;
	std::unique_lock<std::recursive_mutex> lockAppMutation() const;
	bool isCurrentApp(const std::string &appName, const std::shared_ptr<Application> &expected) const;
	/// True when same-namespace depends_on edges reachable from `seedDeps` reach `targetName`.
	bool dependencyCycleExists(const std::vector<std::string> &seedDeps, const std::string &targetName,
							   const std::string &namespaceName) const;

private:
	// Registered applications keyed by name; the concurrent maps lock
	// internally per operation. The mutex below still serializes same-name
	// replacement across parse, metric transfer and map mutation.
	mutable boost::concurrent_flat_map<std::string, std::shared_ptr<Application>> m_apps;
	mutable boost::concurrent_flat_map<std::string, int> m_appNameIndexMap;
	// Serializes the multi-step run-name generation (read index, probe, write).
	mutable std::mutex m_appIndexGenMutex;
	mutable std::recursive_mutex m_appMutationMutex;
	std::shared_ptr<BaseConfig> m_baseConfig;
	std::shared_ptr<JsonRest> m_rest;
	std::shared_ptr<JsonDocker> m_docker;
	std::shared_ptr<JsonSandbox> m_sandbox;
	// Runtime exporter state is fixed at startup.
	std::atomic<bool> m_runtimePrometheusEnabled = false; // read without m_hotupdateMutex

	mutable std::recursive_mutex m_hotupdateMutex;

	std::shared_ptr<Label> m_label;

	static std::shared_ptr<Configuration> m_instance;
};

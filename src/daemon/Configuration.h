#pragma once

#include <atomic>
#include <filesystem>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <boost/unordered/concurrent_flat_map.hpp>
#include <json/json.h>

class RestHandler;
class AuthorizationStore;
class Label;
class Application;

struct JsonDocker
{
	static std::shared_ptr<JsonDocker> FromJson(const Json::Value &jsonValue);
	Json::Value AsJson() const;

	// Container support master switch; absent key keeps true so an upgrade never strands container applications.
	bool m_enable = true;
	// Host security policy: off | audit | enforce; anything else keeps the default.
	std::string m_hostSecurityPolicy = "enforce";
};

struct JsonSandbox
{
	/// `previous` seeds the invalid-value fallback on reload.
	static std::shared_ptr<JsonSandbox> FromJson(const Json::Value &jsonValue, const JsonSandbox *previous = nullptr);
	Json::Value AsJson() const;

	bool m_enable = true;
	std::string m_mode = "write";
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
		JsonSsl();
		static std::shared_ptr<JsonSsl> FromJson(const Json::Value &jsonObj);
		Json::Value AsJson() const;

		// False = plaintext listeners (TLS terminates at an upstream gateway).
		bool m_sslEnabled;
		bool m_sslVerifyServer;
		bool m_sslVerifyClient;
		// Packaged defaults so a minimal config still provisions auto-TLS; empty would silently skip it.
		std::string m_certFile = "ssl/server.pem";
		std::string m_certKeyFile = "ssl/server-key.pem";
		std::string m_clientCertFile;
		std::string m_clientCertKeyFile;
		std::string m_sslCaPath = "ssl/ca.pem";
	};

	struct JsonRest
	{
		JsonRest();
		/// `previous` keeps a running hardening mode across SIGHUP reload instead of resetting it.
		static std::shared_ptr<JsonRest> FromJson(const Json::Value &jsonObj, const JsonRest *previous = nullptr);
		Json::Value AsJson() const;

		bool m_restEnabled;
		bool m_corsDisabled;
		// Metrics require bearer auth + config-view; false is an escape hatch for trusted scrapers.
		bool m_metricsRequireAuth;
		// CORS origins echoed in Access-Control-Allow-Origin; empty sends none (UI is same-origin).
		std::set<std::string> m_corsAllowOrigins;
		std::set<std::string> m_csrfAllowedOrigins; // CSRF: Origins allowed for cookie-auth state-changing requests
		// Roles granted to unauthenticated requests via system:anonymous; empty enforces auth; startup-only.
		std::set<std::string> m_anonymousRoles;
		// Hardening modes (off | audit | enforce); window bounds nonce memory and skew (10..3600s).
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

	/// `previous` (hot reload) keeps running values when nested FromJson sees invalid input.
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
	/// Register or replace an app; with enforceRegistration, nullptr on stale add; slow work runs unlocked.
	std::shared_ptr<Application> addApp(const Json::Value &jsonApp, bool persistable = true,
										const std::shared_ptr<Application> &expectedRegistration = {},
										bool enforceRegistration = false);
	/// Remove an app; false when `expected` is stale. Map update is atomic; persistence and destroy run unlocked.
	bool removeApp(const std::string &appName, const Application *expected = nullptr);
	/// Existing name matching `appName` case-insensitively but not exactly, or empty.
	std::string caseInsensitiveNameConflict(const std::string &appName) const;
	/// Validate recovered depends_on; cycles refuse recovery, dangling names only warn.
	void validateRecoveredDependencies() const noexcept(false);
	void reconcileTenancyNamespaces();
	std::shared_ptr<Application> getApp(const std::string &appName, bool throwOnNotFound = true) const noexcept(false);
	/// Name lookup restricted to a namespace; an app in another namespace is treated as not found.
	std::shared_ptr<Application> getAppInNamespace(const std::string &appName, const std::string &namespaceName,
												   bool throwOnNotFound = true) const noexcept(false);
	std::shared_ptr<Application> getApp(const void *app) const;
	bool isAppExist(const std::string &appName);
	std::string generateRunAppName(const std::string &provideAppName);
	/// Stop/remove on-demand instances spawned from `baseName` (base delete cascades); count or -1 if endless.
	int removeRunInstances(const std::string &baseName);
	/// Remove runtime/stdout files of unregistered apps (restart-spanning runs); call once per boot after restore.
	void sweepOrphanStdoutFiles();
	/// Disable an app; false on stale disable. Status flip and save under lock, termination outside.
	bool disableApp(const std::string &appName, const Application *expected = nullptr);
	void enableApp(const std::string &appName);
	const Json::Value getAgentAppJson() const;
	Json::Value serializeApplication(bool returnRuntimeInfo, const std::string &user, bool returnUnPersistApp,
									 const std::string &namespaceName = "default") const;

	bool checkOwnerPermission(const std::string &principalId, const std::string &ownerPrincipalId, int appPermission,
							  bool requestWrite) const;

	int getScheduleInterval();
	int getRestListenPort();
	// Docker.HostSecurityPolicy: off | audit | enforce (default), hot-reloaded.
	std::string getDockerHostSecurityPolicy();
	bool getDockerEnabled();
	/// Sandbox.Enable; false ignores every Principal sandbox.mode.
	bool sandboxEnabled() const;
	/// Sandbox.Mode: off | write | strict, the default for Principals without sandbox.mode.
	const std::string getSandboxMode() const;
	std::string getRestListenAddress();
	int getTcpApiPort();
	int getWebSocketPort();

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
	std::set<std::string> anonymousRoles() const;
	std::string getFileAllowedBaseDir() const;
	/// Effective worker threads: configured value or CPU-derived capped default when 0.
	std::size_t getWorkerThreads() const;
	/// Effective IO threads per transport listener, CPU-derived when configured as 0.
	std::size_t getTransportIoThreads() const;
	const std::string getPosixTimezone() const;

	void dump();

private:
	friend class AppHandler;
	friend class TenancyHandler;
	friend class AuthorizationStore;
	static bool applyEnvConfig(Json::Value &jsonValue, std::string envValue);
	std::shared_ptr<Application> parseApp(const Json::Value &jsonApp, bool startHeld = false);
	/// Register a recovered app without REST-path validation.
	void registerRecoveredApp(const std::shared_ptr<Application> &app);
	/// Reject non-converging depends_on: on-demand, recurring, unknown names, cycles.
	void validateDependencies(const std::shared_ptr<Application> &app, bool persistable) const noexcept(false);
	bool getCorsDisabled() const;
	std::unique_lock<std::recursive_mutex> lockAppMutation() const;
	bool isCurrentApp(const std::string &appName, const std::shared_ptr<Application> &expected) const;
	/// True when same-namespace depends_on edges reachable from `seedDeps` reach `targetName`.
	bool dependencyCycleExists(const std::vector<std::string> &seedDeps, const std::string &targetName,
							   const std::string &namespaceName) const;

	// Concurrent maps lock per operation; this mutex serializes same-name replacement.
	mutable boost::concurrent_flat_map<std::string, std::shared_ptr<Application>> m_apps;
	mutable boost::concurrent_flat_map<std::string, int> m_appNameIndexMap;
	// Serializes the multi-step run-name generation (read index, probe, write).
	mutable std::mutex m_appIndexGenMutex;
	mutable std::recursive_mutex m_appMutationMutex;
	std::shared_ptr<BaseConfig> m_baseConfig;
	std::shared_ptr<JsonRest> m_rest;
	std::shared_ptr<JsonDocker> m_docker;
	std::shared_ptr<JsonSandbox> m_sandbox;
	// Runtime exporter state, fixed at startup; read without m_hotupdateMutex.
	std::atomic<bool> m_runtimePrometheusEnabled = false;

	mutable std::recursive_mutex m_hotupdateMutex;

	std::shared_ptr<Label> m_label;

	static std::shared_ptr<Configuration> m_instance;
};

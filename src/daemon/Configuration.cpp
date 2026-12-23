// src/daemon/Configuration.cpp
#include <chrono>
#include <csignal>
#include <exception>
#include <functional>
#include <set>
#include <thread>
#include <unistd.h> //environ

#include <ace/Signal.h>
#include <boost/algorithm/string_regex.hpp>
#include <boost/filesystem.hpp>
#include <nlohmann/json.hpp>

#include "Configuration.h"
#include "Label.h"
#include "ResourceCollection.h"
#include "application/Application.h"
#include "rest/EventDispatcher.h"
#include "rest/PrometheusRest.h"
#include "rest/RestHandler.h"
#include "security/AuthorizationEngine.h"
#include "security/Security.h"
#include "security/TenancyStore.h"

#include "process/LinuxCgroup.h"

#include "../common/DateTime.h"
#include "../common/DurationParse.h"
#include "../common/Utility.h"
#include "../common/os/filesystem.h"
#include "../common/os/pstree.h"

extern char **environ; // unistd.h

namespace
{
	// CPUs the daemon may actually use. Cgroup cpuset and quota limits apply inside
	// containers, where hardware_concurrency() reports the host count instead.
	std::size_t availableCpuCount()
	{
		static const std::size_t count = []()
		{
			const int cgroupCount = LinuxCgroup::hostCpuCount();
			if (cgroupCount > 0)
				return static_cast<std::size_t>(cgroupCount);
			const auto hardware = std::thread::hardware_concurrency();
			return hardware > 0 ? static_cast<std::size_t>(hardware) : static_cast<std::size_t>(MIN_WORKER_THREADS);
		}();
		return count;
	}

	// Logs when the app-mutation critical section is held long enough to stall
	// concurrent application management (for example a Docker backend blocking
	// inside a synchronous container call while destroy() runs under the lock).
	class AppMutationLockSentinel
	{
	public:
		explicit AppMutationLockSentinel(const char *fn) : m_fn(fn), m_waitStart(std::chrono::steady_clock::now()) {}
		void acquired() { m_acquired = std::chrono::steady_clock::now(); }
		~AppMutationLockSentinel()
		{
			const auto now = std::chrono::steady_clock::now();
			const auto waitSeconds = std::chrono::duration<double>(m_acquired - m_waitStart).count();
			const auto holdSeconds = std::chrono::duration<double>(now - m_acquired).count();
			if (holdSeconds >= 0.5)
				LOG_WAR << m_fn << " held m_appMutationMutex for <" << holdSeconds
						<< "s> (waited <" << waitSeconds << "s>); concurrent app management was stalled";
		}

	private:
		const char *m_fn;
		std::chrono::steady_clock::time_point m_waitStart;
		std::chrono::steady_clock::time_point m_acquired = m_waitStart;
	};
}

std::shared_ptr<Configuration> Configuration::m_instance = nullptr;
Configuration::Configuration()
{
	m_baseConfig = std::make_shared<BaseConfig>();
	m_label = std::make_unique<Label>();
	m_rest = std::make_shared<JsonRest>();
	m_docker = std::make_shared<JsonDocker>();
}

Configuration::~Configuration()
{
}

std::shared_ptr<Configuration> Configuration::instance()
{
	return m_instance;
}

void Configuration::instance(std::shared_ptr<Configuration> config)
{
	if (config)
	{
		std::lock_guard<std::recursive_mutex> guard(config->m_hotupdateMutex);
		config->m_runtimePrometheusEnabled = config->m_rest->m_restEnabled && config->m_rest->m_promListenPort > 1024;
	}
	m_instance = std::move(config);
}

std::shared_ptr<Configuration> Configuration::FromJson(nlohmann::json &jsonValue, bool applyEnv,
													   const Configuration *previous)
{
	try
	{
		if (applyEnv)
		{
			Configuration::overrideConfigWithEnv(jsonValue);
		}
	}
	catch (const std::exception &e)
	{
		LOG_ERR << "Failed to apply environment overrides to configuration with error <" << e.what() << ">";
		throw std::invalid_argument("Failed to parse configuration file, please check json configuration file format");
	}
	catch (...)
	{
		LOG_ERR << "Failed to apply environment overrides to configuration with error <unknown exception>";
		throw std::invalid_argument("Failed to parse configuration file, please check json configuration file format");
	}
	auto config = std::make_shared<Configuration>();

	// Base config
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_BaseConfig))
	{
		config->m_baseConfig = BaseConfig::FromJson(jsonValue.at(JSON_KEY_BaseConfig));
	}

	// REST
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_REST))
	{
		config->m_rest = JsonRest::FromJson(jsonValue.at(JSON_KEY_REST), previous ? previous->m_rest.get() : nullptr);
	}

	// Docker
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_Docker))
	{
		config->m_docker = JsonDocker::FromJson(jsonValue.at(JSON_KEY_Docker));
	}

	// Labels
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_Labels))
	{
		config->m_label = Label::FromJson(jsonValue.at(JSON_KEY_Labels));
		// add default label here
		config->m_label->readDefaultLabel();
	}

	return config;
}

std::string Configuration::readConfiguration()
{
	return Utility::readFileCpp(Utility::getConfigFilePath(APPMESH_CONFIG_YAML_FILE));
}

namespace
{
	// Written by the signal handler only; the main loop acts on it.
	volatile sig_atomic_t g_reloadRequested = 0;
}

void SigHupHandler(int /*signo*/)
{
	// Async-signal-safe: the reload itself locks and spawns, so it runs on the main loop.
	g_reloadRequested = 1;
}

void Configuration::reloadOnSignal()
{
	if (g_reloadRequested == 0)
		return;
	g_reloadRequested = 0;

	const static char fname[] = "Configuration::reloadOnSignal() ";

	LOG_INF << fname << "Reloading configuration on SIGHUP";
	auto config = Configuration::instance();
	if (config != nullptr)
	{
		try
		{
			auto configJson = Utility::yamlToJson(YAML::Load(Configuration::readConfiguration()));
			Configuration::overrideConfigWithEnv(configJson); // same precedence as at boot
			config->hotUpdate(configJson);
		}
		catch (const std::exception &e)
		{
			LOG_ERR << fname << "Failed to reload configuration: " << e.what();
		}
		catch (...)
		{
			LOG_ERR << fname << "Failed to reload configuration with unknown exception";
		}
	}
}

void Configuration::handleSignal()
{
	static ACE_Sig_Action *sig_action = nullptr;
	if (!sig_action)
	{
		sig_action = new ACE_Sig_Action();
		sig_action->handler(SigHupHandler);
		sig_action->register_action(SIGHUP);
	}

	static ACE_Sig_Action *sig_pipe = nullptr;
	if (!sig_pipe)
	{
		sig_pipe = new ACE_Sig_Action((ACE_SignalHandler)SIG_IGN);
		sig_pipe->register_action(SIGPIPE, 0);
	}
}

nlohmann::json Configuration::AsJson()
{
	nlohmann::json result = nlohmann::json::object();

	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);

	// base config
	result[JSON_KEY_BaseConfig] = m_baseConfig->AsJson();

	// REST
	result[JSON_KEY_REST] = m_rest->AsJson();

	// Docker
	result[JSON_KEY_Docker] = m_docker->AsJson();

	// Labels
	result[JSON_KEY_Labels] = m_label->AsJson();

	// Build version
	result[JSON_KEY_VERSION] = std::string(__MICRO_VAR__(BUILD_TAG));

	return result;
}

std::vector<std::shared_ptr<Application>> Configuration::getApps() const
{
	std::vector<std::shared_ptr<Application>> apps;
	apps.reserve(m_apps.current_size());

	ACE_Guard<ACE_Recursive_Thread_Mutex> guard(m_apps.mutex());
	for (const auto &entry : m_apps)
	{
		apps.push_back(entry.int_id_);
	}
	return apps;
}

void Configuration::registerRecoveredApp(const std::shared_ptr<Application> &app)
{
	const static char fname[] = "Configuration::registerRecoveredApp() ";
	std::lock_guard<std::recursive_mutex> mutationGuard(m_appMutationMutex);
	const bool systemApp = app->isSystemProtected() || app->getName() == SEPARATE_AGENT_APP_NAME;
	if (systemApp && app->getNamespace() != "system")
		throw std::invalid_argument("system application must use namespace system");
	if (!systemApp && app->getNamespace() == "system")
		throw std::invalid_argument("namespace system is reserved for system applications");
	std::shared_ptr<Application> existing;
	if (m_apps.find(app->getName(), existing) == 0 && existing && existing->getNamespace() != app->getNamespace())
	{
		throw std::invalid_argument(Utility::stringFormat("application <%s> already exists in namespace <%s>",
														app->getName().c_str(), existing->getNamespace().c_str()));
	}
	if (m_apps.bind(app->getName(), app) == 1)
	{
		LOG_WAR << fname << "Application <" << app->getName() << "> already exists, keep the loaded definition";
	}
}

int Configuration::getScheduleInterval()
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_baseConfig->m_scheduleInterval;
}

std::shared_ptr<JsonDocker> JsonDocker::FromJson(const nlohmann::json &jsonValue)
{
	auto docker = std::make_shared<JsonDocker>();
	// Only an explicit false disables; a typo cannot strand container applications.
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_Docker_Enable) && jsonValue.at(JSON_KEY_Docker_Enable).is_boolean())
		docker->m_enable = jsonValue.at(JSON_KEY_Docker_Enable).get<bool>();
	auto mode = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_Docker_HostSecurityPolicy);
	std::transform(mode.begin(), mode.end(), mode.begin(), [](unsigned char c) { return std::tolower(c); });
	if (mode == "off" || mode == "audit" || mode == "enforce")
		docker->m_hostSecurityPolicy = mode;
	else if (!mode.empty())
		LOG_WAR << "Configuration::JsonDocker::FromJson() ignored invalid HostSecurityPolicy <" << mode
				<< ">, expected off | audit | enforce";
	return docker;
}

nlohmann::json JsonDocker::AsJson() const
{
	auto result = nlohmann::json::object();
	result[JSON_KEY_Docker_Enable] = m_enable;
	result[JSON_KEY_Docker_HostSecurityPolicy] = m_hostSecurityPolicy;
	return result;
}

std::string Configuration::getDockerHostSecurityPolicy()
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_docker ? m_docker->m_hostSecurityPolicy : std::string("off");
}

bool Configuration::getDockerEnabled()
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_docker ? m_docker->m_enable : true;
}

int Configuration::getRestListenPort()
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_restListenPort;
}

std::string Configuration::getRestListenAddress()
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_restListenAddress;
}

int Configuration::getTcpApiPort()
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_tcpApiPort;
}

int Configuration::getWebSocketPort()
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_webSocketPort;
}

nlohmann::json Configuration::serializeApplication(bool returnRuntimeInfo, const std::string &user, bool returnUnPersistApp,
												   const std::string &namespaceName) const
{
	auto allApp = getApps();
	std::vector<std::shared_ptr<Application>> apps;
	std::copy_if(allApp.begin(), allApp.end(), std::back_inserter(apps),
				 [&user, returnUnPersistApp, &namespaceName](std::shared_ptr<Application> app)
				 {
					 if (app->getNamespace() != namespaceName)
						 return false;
					 AuthorizationEngine::Request request;
					 request.principalId = user;
					 request.action = "view";
					 request.resourceType = "apps";
					 request.namespaceName = app->getNamespace();
					 request.resourceName = app->getName();
					 request.ownerPrincipalId = app->getOwnerPrincipalId();
					 request.legacyPermission = app->getOwnerPermission();
					 return (AuthorizationEngine::instance().decide(request).allow && // access permission check
							 ((returnUnPersistApp) || (!returnUnPersistApp && app->isPersistAble())) && // status filter
							 (app->getName() != SEPARATE_AGENT_APP_NAME || namespaceName == "system")); // not expose rest process
				 });

	auto result = nlohmann::json::array();
	// Build Json
	if (returnRuntimeInfo)
	{
		std::vector<pid_t> roots;
		for (const auto &app : apps)
		{
			const auto pid = app->getpid();
			if (pid > 1)
				roots.push_back(pid);
		}
		std::list<os::Process> ptree;
		if (!roots.empty())
			ptree = os::processes(roots);
		for (std::size_t i = 0; i < apps.size(); ++i)
		{
			result.push_back(apps[i]->AsJson(returnRuntimeInfo, (void *)(&ptree)));
		}
	}
	else
	{
		for (std::size_t i = 0; i < apps.size(); ++i)
		{
			result[i] = apps[i]->AsJson(returnRuntimeInfo);
		}
	}

	return result;
}

void Configuration::loadApps(const boost::filesystem::path &appDir)
{
	const static char fname[] = "Configuration::loadApps() ";
	std::vector<std::string> failedDefinitions;

	if (fs::exists(appDir) && fs::is_directory(appDir))
	{
		// Parse one definition file and register it as recovered; failures collect
		// until every file was attempted so recovery refuses with the full list.
		const auto loadDefinition = [&](const std::string &path, const std::function<nlohmann::json()> &parseDefinition)
		{
			LOG_INF << fname << "Loading application file <" << path << ">";
			try
			{
				auto jsonObj = parseDefinition();
				jsonObj[JSON_KEY_APP_from_recover] = true;
				auto app = this->parseApp(jsonObj);
				if (!app)
				{
					LOG_ERR << fname << "Quarantined application definition <" << path
							<< ">; the definition file stays on disk";
					return;
				}
				this->registerRecoveredApp(app);
			}
			catch (const std::exception &e)
			{
				LOG_ERR << fname << "Failed to load application file <" << path << ">, error: " << e.what();
				failedDefinitions.push_back(path);
			}
		};
		// parse YAML format
		for (const auto &jsonFile : fs::directory_iterator(appDir))
		{
			const auto path = jsonFile.path().string();
			if (Utility::isFileExist(path) && (Utility::endWith(path, ".yml") || Utility::endWith(path, ".yaml")))
				loadDefinition(path, [&path] { return Utility::yamlToJson(YAML::LoadFile(path)); });
		}
		// parse JSON format
		for (const auto &jsonFile : fs::directory_iterator(appDir))
		{
			const auto path = jsonFile.path().string();
			if (Utility::isFileExist(path) && Utility::endWith(path, ".json"))
				loadDefinition(path, [&path] { return nlohmann::json::parse(std::ifstream(path)); });
		}
		if (!failedDefinitions.empty())
		{
			throw std::runtime_error(Utility::stringFormat(
				"refusing partial application recovery: %zu definition(s) failed validation; "
				"correct or explicitly migrate the files reported above before restarting",
				failedDefinitions.size()));
		}
	}
	else
	{
		Utility::createDirectory(appDir.string());
	}
}

void Configuration::validateRecoveredDependencies() const
{
	const static char fname[] = "Configuration::validateRecoveredDependencies() ";
	// Graph-wide validation; call once after every loadApps call so a dependency
	// in a later directory is not reported as unknown. Dangling references only
	// warn (they do not gate at runtime); cycles refuse partial recovery.
	std::vector<std::string> failedDefinitions;
	for (const auto &app : getApps())
	{
		const auto &dependsOn = app->dependsOn();
		if (dependsOn.empty())
			continue;
		if (app->isRecurring())
			LOG_WAR << fname << "depends_on ignored for recurring application <" << app->getName() << ">";
		for (const auto &depName : dependsOn)
		{
			auto dependency = getAppInNamespace(depName, app->getNamespace(), false);
			if (!dependency && app->getNamespace() == "default")
			{
				dependency = getAppInNamespace(depName, "system", false);
				if (dependency && !dependency->isSystemProtected())
					dependency.reset();
			}
			if (!dependency)
				LOG_WAR << fname << "Application <" << app->getName()
						<< "> depends on unknown application <" << depName << ">";
		}
		if (dependencyCycleExists(dependsOn, app->getName(), app->getNamespace()))
		{
			LOG_ERR << fname << "depends_on cycle detected through application <" << app->getName()
					<< ">; edit its definition to break the cycle";
			failedDefinitions.push_back(app->getName());
		}
	}
	if (!failedDefinitions.empty())
	{
		throw std::runtime_error(Utility::stringFormat(
			"refusing partial application recovery: %zu definition(s) failed validation; "
			"correct or explicitly migrate the definitions reported above before restarting",
			failedDefinitions.size()));
	}
}

bool Configuration::disableApp(const std::string &appName, const Application *expected)
{
	std::shared_ptr<Application> app;
	{
		// Scoped with the guard so the reported hold time is the real critical
		// section, not the unlocked stop that follows.
		AppMutationLockSentinel lockSentinel("Configuration::disableApp()");
		std::lock_guard<std::recursive_mutex> mutationGuard(m_appMutationMutex);
		lockSentinel.acquired();
		app = getApp(appName, false);
		if (expected != nullptr && app.get() != expected)
		{
			LOG_DBG << "Ignoring stale disable for application <" << appName << ">";
			return false;
		}
		if (!app)
			throw NotFoundException("No such application");
		if (app->isSystemProtected())
			throw AuthorizationException("system applications cannot be disabled through the application API");
		// save() stays under the lock: it must not resurrect a file removeApp() is deleting.
		app->disable();
		app->save();
	}
	// Stopping may block on a slow Docker backend for its full timeout (same rule as removeApp).
	app->stopAllProcesses();
	return true;
}
void Configuration::enableApp(const std::string &appName)
{
	std::lock_guard<std::recursive_mutex> mutationGuard(m_appMutationMutex);
	auto app = getApp(appName);
	if (app->isSystemProtected())
		throw AuthorizationException("system applications cannot be changed through the application API");
	app->enable();
	app->save();
}

std::unique_lock<std::recursive_mutex> Configuration::lockAppMutation() const
{
	return std::unique_lock<std::recursive_mutex>(m_appMutationMutex);
}

bool Configuration::isCurrentApp(const std::string &appName, const std::shared_ptr<Application> &expected) const
{
	return getApp(appName, false) == expected;
}

const std::string Configuration::getLogLevel() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_baseConfig->m_logLevel;
}

const std::string Configuration::getDefaultExecUser() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_baseConfig->m_defaultExecUser;
}

bool Configuration::getDisableExecUser() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_baseConfig->m_disableExecUser || os::get_uid() != 0;
}

const std::string Configuration::getWorkDir() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	if (m_baseConfig->m_defaultWorkDir.length())
		return m_baseConfig->m_defaultWorkDir;
	else
		return (fs::path(Utility::getHomeDir()) / APPMESH_WORK_DIR).string();
}

const std::string Configuration::getWorkShareDir() const
{
	return (fs::path(getWorkDir()) / APPMESH_WORK_SHARE_DIR).string();
}

const std::string Configuration::getRuntimeDir() const
{
	return (fs::path(getWorkDir()) / APPMESH_RUNTIME_DIR).string();
}

bool Configuration::getSslVerifyClient() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_ssl->m_sslVerifyClient;
}

bool Configuration::getSslVerifyServer() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_ssl->m_sslVerifyServer;
}

bool Configuration::getSslEnabled() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_ssl->m_sslEnabled;
}

std::string Configuration::getSSLCertificateFile() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_ssl->m_certFile;
}

std::string Configuration::getSSLCertificateKeyFile() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_ssl->m_certKeyFile;
}

std::string Configuration::getSSLCaPath() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_ssl->m_sslCaPath;
}

bool Configuration::getRestEnabled() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_restEnabled;
}

bool Configuration::getCorsDisabled() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_corsDisabled;
}

bool Configuration::metricsRequireAuth() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_metricsRequireAuth;
}

std::set<std::string> Configuration::getCorsAllowOrigins() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_corsAllowOrigins;
}

bool Configuration::corsAllowsOrigin(const std::string &origin) const
{
	// CORS is opt-in: no wildcard. The request Origin is echoed only when it is
	// in REST.CorsAllowOrigins; otherwise no CORS headers are sent at all.
	return !getCorsDisabled() && !origin.empty() && getCorsAllowOrigins().count(origin) != 0;
}

std::string Configuration::getRequestReplayProtection() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_requestReplayProtection;
}

std::string Configuration::getRequestSignature() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_requestSignature;
}

int Configuration::getRequestReplayWindowSeconds() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_requestReplayWindowSeconds;
}

std::set<std::string> Configuration::getCsrfAllowedOrigins() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_rest->m_csrfAllowedOrigins;
}

std::string Configuration::getFileAllowedBaseDir() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	// Unset means the daemon's work directory tree, not the whole filesystem:
	// the file API defaults closed (inside it the own-installation exclusion
	// still applies, leaving work/share as the exchangeable area).
	if (m_rest->m_fileAllowedBaseDir.empty())
		return getWorkDir();
	return m_rest->m_fileAllowedBaseDir;
}

std::string Configuration::filePathNotAllowedMessage() const
{
	const auto allowedBaseDir = getFileAllowedBaseDir();
	// The default work-tree jail still only exchanges share/; naming the bare
	// work dir sent clients retrying paths that keep refusing.
	if (allowedBaseDir == getWorkDir())
		return "File path is not allowed; only <" + (fs::path(getWorkDir()) / APPMESH_WORK_SHARE_DIR).string() +
			   "> is exchangeable under the default file jail";
	return Utility::filePathNotAllowedMessage(allowedBaseDir);
}

std::size_t Configuration::getWorkerThreads() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	if (m_rest->m_workerThreads > 0)
		return static_cast<std::size_t>(m_rest->m_workerThreads);
	// The transport event loops bound throughput; workers only add headroom for slow
	// operations (file transfer, forwarding). Derive within a fixed band so large
	// machines don't spawn mostly idle threads.
	const std::size_t derived = availableCpuCount();
	return std::max<std::size_t>(static_cast<std::size_t>(MIN_WORKER_THREADS),
								 std::min<std::size_t>(static_cast<std::size_t>(MAX_WORKER_THREADS), derived));
}

std::size_t Configuration::getTransportIoThreads() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	if (m_rest->m_transportIoThreads > 0)
		return static_cast<std::size_t>(m_rest->m_transportIoThreads);
	// The shared reactor multiplexes every listener plus the stdout pumps and only
	// wakes on readiness, so a small pool is enough; it scales with the machine
	// rather than following it.
	const std::size_t derived = availableCpuCount() / 2;
	return std::max<std::size_t>(static_cast<std::size_t>(MIN_TRANSPORT_IO_THREADS),
								 std::min<std::size_t>(static_cast<std::size_t>(MAX_TRANSPORT_IO_THREADS), derived));
}

const std::string Configuration::getPosixTimezone() const
{
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	return m_baseConfig->m_posixTimezone;
}

bool Configuration::checkOwnerPermission(const std::string &principalId, const std::string &ownerPrincipalId,
	int appPermission, bool requestWrite) const
{
	// Compatibility wrapper: default-namespace app check through the single engine.
	AuthorizationEngine::Request request;
	request.principalId = principalId;
	request.action = requestWrite ? "edit" : "view";
	request.resourceType = "apps";
	request.namespaceName = "default";
	request.ownerPrincipalId = ownerPrincipalId;
	request.legacyPermission = appPermission;
	return AuthorizationEngine::instance().decide(request).allow;
}

void Configuration::dump()
{
	const static char fname[] = "Configuration::dump() ";

	auto configJson = this->AsJson();
	LOG_DBG << fname << configJson.dump();

	auto apps = getApps();
	for (auto &app : apps)
	{
		app->dump();
	}
}

void Configuration::validateDependencies(const std::shared_ptr<Application> &app, bool persistable) const
{
	const auto &dependsOn = app->dependsOn();
	if (dependsOn.empty())
		return;
	if (!persistable)
		throw std::invalid_argument("depends_on is not supported for on-demand applications");
	if (app->isRecurring())
		throw std::invalid_argument("depends_on is only supported for continuously scheduled applications");
	const auto &namespaceName = app->getNamespace();
	for (const auto &depName : dependsOn)
	{
		auto dependency = getAppInNamespace(depName, namespaceName, false);
		if (!dependency && namespaceName == "default")
		{
			dependency = getAppInNamespace(depName, "system", false);
			if (dependency && !dependency->isSystemProtected())
				dependency.reset();
		}
		if (!dependency)
			throw std::invalid_argument("depends_on references unknown application: " + depName);
	}
	if (dependencyCycleExists(dependsOn, app->getName(), namespaceName))
		throw std::invalid_argument("depends_on cycle detected through application: " + app->getName());
}

bool Configuration::dependencyCycleExists(const std::vector<std::string> &seedDeps, const std::string &targetName,
										  const std::string &namespaceName) const
{
	// Walks depends_on edges from the candidate's own dependencies within its
	// namespace; registered graphs are cycle-free, so any cycle returns to the
	// candidate name.
	std::set<std::string> visited(seedDeps.begin(), seedDeps.end());
	std::vector<std::string> pending(seedDeps.begin(), seedDeps.end());
	while (!pending.empty())
	{
		const auto current = std::move(pending.back());
		pending.pop_back();
		if (current == targetName)
			return true;
		const auto app = getApp(current, false);
		if (!app || app->getNamespace() != namespaceName)
			continue;
		for (const auto &dep : app->dependsOn())
		{
			if (visited.insert(dep).second)
				pending.push_back(dep);
		}
	}
	return false;
}

std::shared_ptr<Application> Configuration::addApp(const nlohmann::json &jsonApp, bool persistable,
	const std::shared_ptr<Application> &expectedRegistration, bool enforceRegistration)
{
	const static char fname[] = "Configuration::addApp() ";
	std::shared_ptr<Application> oldApp;
	std::shared_ptr<Application> app;
	{
		AppMutationLockSentinel lockSentinel("Configuration::addApp()");
		std::lock_guard<std::recursive_mutex> mutationGuard(m_appMutationMutex);
		lockSentinel.acquired();
		app = parseApp(jsonApp);
		const bool systemApp = app->isSystemProtected() || app->getName() == SEPARATE_AGENT_APP_NAME;
		if (systemApp && app->getNamespace() != "system")
			throw std::invalid_argument("system application must use namespace system");
		if (!systemApp && app->getNamespace() == "system")
			throw std::invalid_argument("namespace system is reserved for system applications");
		// Re-check the immutable owner binding while holding the same mutation lock
		// used by Principal deletion. A request authenticated just before an
		// administrator tombstones that Principal must not create a newly orphaned
		// application after the deletion commits.
		Security::instance()->principal(app->getOwnerPrincipalId());
		// Reject unusable depends_on definitions before any state is replaced.
		validateDependencies(app, persistable);
		oldApp = getApp(app->getName(), false);
		if (oldApp && oldApp->getNamespace() != app->getNamespace())
		{
			LOG_INF << fname << "Cross-namespace application name collision for <" << app->getName() << "> in <"
					<< oldApp->getNamespace() << ">";
			throw ConflictException("application name is already in use");
		}
		if (persistable && app->isSystemProtected())
			throw AuthorizationException("system applications can only be loaded from the installed apps directory");
		if (oldApp && oldApp->isSystemProtected())
			throw AuthorizationException("system applications cannot be replaced through the application API");
		if (enforceRegistration && oldApp.get() != expectedRegistration.get())
		{
			// The caller verified the registration slot it means to replace while
			// it held the mutation lock; another add or remove won that race since.
			LOG_DBG << fname << "Refusing stale add for application <" << app->getName() << ">";
			return nullptr;
		}
		if (oldApp)
		{
			if (!persistable)
				throw std::invalid_argument("on-demand application name is already in use");
			if (app->getName() == SEPARATE_AGENT_APP_NAME)
			{
				throw std::invalid_argument("not permited");
			}
		}

		if (!persistable)
		{
			app->setUnPersistable();
		}
		else
		{
			// Persist the candidate first so a write failure does not destroy the current app.
			app->save();
		}
		// The map update stays atomic under the mutation lock.
		m_apps.rebind(app->getName(), app, oldApp);
	}

	// Replacement and start-up run outside the mutation lock: destroying the old
	// application can block on a slow Docker backend for its full timeout, and
	// one slow application must not stall every other application management.
	if (oldApp)
	{
		// The replacement writes the same stdout files; release ownership after
		// destroy() so destruction spares them and no late spawn sees the cleared path.
		oldApp->destroy();
		oldApp->releaseStdoutFiles();
		app->initMetrics(std::move(oldApp));
	}
	else
	{
		app->initMetrics();
	}

	// invoke immediately
	app->execute();
	app->dump();
	return app;
}

bool Configuration::removeApp(const std::string &appName, const Application *expected)
{
	const static char fname[] = "Configuration::removeApp() ";
	std::shared_ptr<Application> app;
	{
		// Scoped with the guard so the reported hold time is the real critical
		// section, not the unlocked destroy() that follows.
		AppMutationLockSentinel lockSentinel("Configuration::removeApp()");
		std::lock_guard<std::recursive_mutex> mutationGuard(m_appMutationMutex);
		lockSentinel.acquired();
		if (expected != nullptr && getApp(appName, false).get() != expected)
		{
			LOG_DBG << fname << "Ignoring stale remove for application <" << appName << ">";
			return false;
		}
		auto current = getApp(appName, false);
		if (current && current->isSystemProtected())
			throw AuthorizationException("system applications cannot be removed through the application API");

		LOG_DBG << fname << "Removing application <" << appName << ">";
		std::shared_ptr<Application> empty;
		{
			// TODO: workaround to release memory immediately in case of
			// ACE_Map_Manager manage shared_ptr (might be ACE_HAS_LAZY_MAP_MANAGER)
			ACE_Guard<ACE_Recursive_Thread_Mutex> guard(m_apps.mutex());
			m_apps.rebind(appName, empty, app);
			m_apps.unbind(appName);
		}
		if (app)
		{
			// generateRunAppName() indexes a run instance under its base name, not its own.
			m_appNameIndexMap.unbind(app->eventAppName());
		}
	}
	// Side effects run outside the mutation lock: destroy() may block for a
	// slow Docker backend, and no other application management may depend on it.
	EventDispatcher::instance()->dispatch(appName, AppEventType::APP_REMOVED, {},
										app ? app->getNamespace() : std::string(),
										app ? app->getOwnerPrincipalId() : std::string(),
										app ? app->getOwnerPermission() : 11, app != nullptr);
	if (app)
	{
		// Write to disk
		app->destroy();
		app->clearMetrics();
		app->remove();
		LOG_DBG << fname << "Removed application <" << appName << ">";
	}
	EventDispatcher::instance()->removeByApp(appName);
	return true;
}

void Configuration::saveConfigToDisk()
{
	const static char fname[] = "Configuration::saveConfigToDisk() ";

	// Hold the lock around AsJson() too, so concurrent hotUpdate() can't
	// snapshot a torn config mid-write.
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	auto content = this->AsJson();
	// Atomic replacement also supports readable root-owned files in a writable directory.
	const auto yamlContent = Utility::jsonToYaml(content);
	const auto configFilePath = Utility::getConfigFilePath(APPMESH_CONFIG_YAML_FILE, true);
	uint16_t mode = 0600;
	if (Utility::isFileExist(configFilePath))
	{
		const int existingMode = std::get<0>(os::fileStat(configFilePath));
		if (existingMode >= 0)
			mode = static_cast<uint16_t>(existingMode);
	}
	const auto tmpFile = os::createTmpFile(configFilePath, yamlContent, mode);
	if (tmpFile.empty())
	{
		const auto error = Utility::stringFormat(
			"Failed to create temporary configuration file beside <%s>",
			configFilePath.c_str());
		LOG_ERR << fname << error;
		throw std::runtime_error(error);
	}

	if (ACE_OS::rename(tmpFile.c_str(), configFilePath.c_str()) != 0)
	{
		const auto error = Utility::stringFormat(
			"Failed to replace configuration file <%s>: %s",
			configFilePath.c_str(), last_error_msg());
		Utility::removeFile(tmpFile);
		LOG_ERR << fname << error;
		throw std::runtime_error(error);
	}

	LOG_INF << fname << "Saved configuration file to disk <" << configFilePath << ">";
}

void Configuration::hotUpdateAndSave(nlohmann::json &jsonValue)
{
	const static char fname[] = "Configuration::hotUpdateAndSave() ";
	std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);
	const auto previousConfig = this->AsJson();

	this->hotUpdate(jsonValue);
	try
	{
		this->saveConfigToDisk();
	}
	catch (...)
	{
		const auto writeFailure = std::current_exception();
		try
		{
			auto rollbackConfig = previousConfig;
			this->hotUpdate(rollbackConfig);
			LOG_WAR << fname << "Rolled back runtime configuration after persistence failure";
		}
		catch (const std::exception &e)
		{
			LOG_ERR << fname << "Failed to roll back runtime configuration: " << e.what();
		}
		catch (...)
		{
			LOG_ERR << fname << "Failed to roll back runtime configuration with unknown error";
		}
		std::rethrow_exception(writeFailure);
	}
}

void Configuration::hotUpdate(nlohmann::json &jsonValue)
{
	const static char fname[] = "Configuration::hotUpdate() ";

	LOG_DBG << fname << "Applying configuration hot-update";
	{
		std::lock_guard<std::recursive_mutex> guard(m_hotupdateMutex);

		// Reapply environment overrides after merging the patch.
		auto effectiveJson = this->AsJson();
		effectiveJson.merge_patch(jsonValue);
		auto newConfig = Configuration::FromJson(effectiveJson, true, this);
		// Base config
		if (HAS_JSON_FIELD(jsonValue, JSON_KEY_BaseConfig))
		{
			auto baseConfig = jsonValue.at(JSON_KEY_BaseConfig);
			if (HAS_JSON_FIELD(baseConfig, JSON_KEY_LogLevel))
			{
				const auto requested = GET_JSON_STR_VALUE(baseConfig, JSON_KEY_LogLevel);
				if (this->m_baseConfig->m_logLevel != requested)
				{
					// setLogLevel() ignores unknown names with a log line only;
					// the stored value must not diverge from the effective one.
					if (!Utility::setLogLevel(requested))
						throw std::invalid_argument("unknown log level: " + requested);
					SET_COMPARE(this->m_baseConfig->m_logLevel, requested);
				}
			}

			if (HAS_JSON_FIELD(baseConfig, JSON_KEY_ScheduleIntervalSeconds))
			{
				// FromJson() would silently replace an out-of-range value with
				// the default; reject it here so the caller sees what happened.
				const auto requested = GET_JSON_INT_VALUE(baseConfig, JSON_KEY_ScheduleIntervalSeconds);
				if (requested < 1 || requested > 100)
					throw std::invalid_argument("ScheduleIntervalSeconds must be between 1 and 100");
				SET_COMPARE(this->m_baseConfig->m_scheduleInterval, newConfig->m_baseConfig->m_scheduleInterval);
			}
			if (HAS_JSON_FIELD(baseConfig, JSON_KEY_DefaultExecUser))
				SET_COMPARE(this->m_baseConfig->m_defaultExecUser, newConfig->m_baseConfig->m_defaultExecUser);
			if (HAS_JSON_FIELD(baseConfig, JSON_KEY_DisableExecUser))
				SET_COMPARE(this->m_baseConfig->m_disableExecUser, newConfig->m_baseConfig->m_disableExecUser);
			if (HAS_JSON_FIELD(baseConfig, JSON_KEY_WorkingDirectory))
				SET_COMPARE(this->m_baseConfig->m_defaultWorkDir, newConfig->m_baseConfig->m_defaultWorkDir);
		}

		// Docker
		if (HAS_JSON_FIELD(jsonValue, JSON_KEY_Docker))
		{
			auto docker = jsonValue.at(JSON_KEY_Docker);
			if (HAS_JSON_FIELD(docker, JSON_KEY_Docker_Enable))
				SET_COMPARE(this->m_docker->m_enable, newConfig->m_docker->m_enable);
			if (HAS_JSON_FIELD(docker, JSON_KEY_Docker_HostSecurityPolicy))
				SET_COMPARE(this->m_docker->m_hostSecurityPolicy, newConfig->m_docker->m_hostSecurityPolicy);
		}

		// REST
		if (HAS_JSON_FIELD(jsonValue, JSON_KEY_REST))
		{
			auto rest = jsonValue.at(JSON_KEY_REST);
			if (HAS_JSON_FIELD(rest, JSON_KEY_RestEnabled))
				SET_COMPARE(this->m_rest->m_restEnabled, newConfig->m_rest->m_restEnabled);
			if (HAS_JSON_FIELD(rest, JSON_KEY_CorsDisabled))
				SET_COMPARE(this->m_rest->m_corsDisabled, newConfig->m_rest->m_corsDisabled);
			if (HAS_JSON_FIELD(rest, JSON_KEY_MetricsRequireAuth))
				SET_COMPARE(this->m_rest->m_metricsRequireAuth, newConfig->m_rest->m_metricsRequireAuth);
			if (HAS_JSON_FIELD(rest, JSON_KEY_CorsAllowOrigins))
				SET_COMPARE(this->m_rest->m_corsAllowOrigins, newConfig->m_rest->m_corsAllowOrigins);
			if (HAS_JSON_FIELD(rest, JSON_KEY_CsrfAllowedOrigins))
				SET_COMPARE(this->m_rest->m_csrfAllowedOrigins, newConfig->m_rest->m_csrfAllowedOrigins);
			if (HAS_JSON_FIELD(rest, JSON_KEY_RequestReplayProtection))
				SET_COMPARE(this->m_rest->m_requestReplayProtection, newConfig->m_rest->m_requestReplayProtection);
			if (HAS_JSON_FIELD(rest, JSON_KEY_RequestSignature))
				SET_COMPARE(this->m_rest->m_requestSignature, newConfig->m_rest->m_requestSignature);
			if (HAS_JSON_FIELD(rest, JSON_KEY_RequestReplayWindowSeconds))
				SET_COMPARE(this->m_rest->m_requestReplayWindowSeconds, newConfig->m_rest->m_requestReplayWindowSeconds);
			if (HAS_JSON_FIELD(rest, JSON_KEY_FileAllowedBaseDir))
				SET_COMPARE(this->m_rest->m_fileAllowedBaseDir, newConfig->m_rest->m_fileAllowedBaseDir);
			if (HAS_JSON_FIELD(rest, JSON_KEY_RestListenPort))
				SET_COMPARE(this->m_rest->m_restListenPort, newConfig->m_rest->m_restListenPort);
			if (HAS_JSON_FIELD(rest, JSON_KEY_PrometheusExporterListenPort))
				SET_COMPARE(this->m_rest->m_promListenPort, newConfig->m_rest->m_promListenPort);
			if (HAS_JSON_FIELD(rest, JSON_KEY_TcpApiPort))
				SET_COMPARE(this->m_rest->m_tcpApiPort, newConfig->m_rest->m_tcpApiPort);
			if (HAS_JSON_FIELD(rest, JSON_KEY_WebSocketPort))
				SET_COMPARE(this->m_rest->m_webSocketPort, newConfig->m_rest->m_webSocketPort);
			if (HAS_JSON_FIELD(rest, JSON_KEY_RestListenAddress))
				SET_COMPARE(this->m_rest->m_restListenAddress, newConfig->m_rest->m_restListenAddress);
			// Pool sizes are read once at startup; warn so an operator does not assume
			// the new value is live without a restart.
			if (HAS_JSON_FIELD(rest, JSON_KEY_WorkerThreads))
			{
				const auto previousWorkerThreads = this->m_rest->m_workerThreads;
				SET_COMPARE(this->m_rest->m_workerThreads, newConfig->m_rest->m_workerThreads);
				if (this->m_rest->m_workerThreads != previousWorkerThreads)
					LOG_WAR << fname << "WorkerThreads applies only after a daemon restart";
			}
			if (HAS_JSON_FIELD(rest, JSON_KEY_TransportIoThreads))
			{
				const auto previousIoThreads = this->m_rest->m_transportIoThreads;
				SET_COMPARE(this->m_rest->m_transportIoThreads, newConfig->m_rest->m_transportIoThreads);
				if (this->m_rest->m_transportIoThreads != previousIoThreads)
					LOG_WAR << fname << "TransportIoThreads applies only after a daemon restart";
			}
			// SSL
			if (HAS_JSON_FIELD(rest, JSON_KEY_SSL))
			{
				auto ssl = rest.at(JSON_KEY_SSL);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLCertificateFile))
					SET_COMPARE(this->m_rest->m_ssl->m_certFile, newConfig->m_rest->m_ssl->m_certFile);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLCertificateKeyFile))
					SET_COMPARE(this->m_rest->m_ssl->m_certKeyFile, newConfig->m_rest->m_ssl->m_certKeyFile);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLClientCertificateFile))
					SET_COMPARE(this->m_rest->m_ssl->m_clientCertFile, newConfig->m_rest->m_ssl->m_clientCertFile);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLClientCertificateKeyFile))
					SET_COMPARE(this->m_rest->m_ssl->m_clientCertKeyFile, newConfig->m_rest->m_ssl->m_clientCertKeyFile);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLCaPath))
					SET_COMPARE(this->m_rest->m_ssl->m_sslCaPath, newConfig->m_rest->m_ssl->m_sslCaPath);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLVerifyServer))
					SET_COMPARE(this->m_rest->m_ssl->m_sslVerifyServer, newConfig->m_rest->m_ssl->m_sslVerifyServer);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLVerifyClient))
					SET_COMPARE(this->m_rest->m_ssl->m_sslVerifyClient, newConfig->m_rest->m_ssl->m_sslVerifyClient);
				if (HAS_JSON_FIELD(ssl, JSON_KEY_SSLEnabled) &&
					newConfig->m_rest->m_ssl->m_sslEnabled != this->m_rest->m_ssl->m_sslEnabled)
				{
					LOG_WAR << fname << "REST.SSL.SSLEnabled is startup-only: the reload from <"
							<< (newConfig->m_rest->m_ssl->m_sslEnabled ? "true" : "false") << "> is ignored, restart the "
							<< "daemon to rebind the listeners";
				}
			}

		}

		// Labels
		if (HAS_JSON_FIELD(jsonValue, JSON_KEY_Labels))
			SET_COMPARE(this->m_label, newConfig->m_label);
	}

	this->dump();
}

bool Configuration::overrideConfigWithEnv(nlohmann::json &jsonConfig, bool reportIgnored)
{
	const static char fname[] = "Configuration::overrideConfigWithEnv() ";
	LOG_INF << fname << "Applying environment variable overrides to configuration";
	// environment "APPMESH_LogLevel=INFO" can override main configuration
	// Nested keys in config.yaml can be overridden with APPMESH_<section>_<key>.
	bool applyConfig = false;
	for (char **var = environ; *var != nullptr; var++)
	{
		std::string env = *var;
		auto pos = env.find('=');
		if (Utility::startWith(env, ENV_APPMESH_PREFIX) && (pos != std::string::npos))
		{
			auto envKey = env.substr(0, pos);
			auto envVal = env.substr(pos + 1);
			auto keys = Utility::splitString(envKey, "_");
			// Namespaces consumed directly through getenv or service units — auth, Vault,
			// replication, secrets, POSIX/daemon tuning — are not config.yaml sections.
			static const std::set<std::string> nonConfigNamespaces = {"AUTH", "VAULT", "REPLICATION", "SECRET", "POSIX", "SSL", "DAEMON", "CORE"};
			if (keys.size() > 1 && nonConfigNamespaces.count(keys[1]))
				continue;
			// A created leaf has no declared type to coerce against; take the
			// shape of the environment value itself (int, bool, else string).
			const auto envLeafValue = [&envVal]() {
				if (!envVal.empty() && envVal.find_first_not_of("0123456789") == std::string::npos)
				{
					try
					{
						return nlohmann::json(std::stoi(envVal));
					}
					catch (const std::exception &)
					{
						// out-of-range integers stay strings
					}
				}
				if (envVal == "true" || envVal == "false")
					return nlohmann::json(envVal == "true");
				return nlohmann::json(envVal);
			};
			const auto dottedPath = [&keys](size_t upto) {
				std::string path;
				for (size_t i = 1; i <= upto; i++)
					path += (path.empty() ? "" : ".") + keys[i];
				return path;
			};
			nlohmann::json *json = &jsonConfig;
			for (size_t i = 1; i < keys.size(); i++)
			{
				const auto jsonKey = keys[i];
				if (jsonKey.empty())
					break;
				// find the last level
				if (i == (keys.size() - 1))
				{
					// Create a missing scalar leaf from the environment; never synthesize objects.
					if (!json->contains(jsonKey))
					{
						(*json)[jsonKey] = envLeafValue();
						LOG_STREAM(reportIgnored ? spdlog::level::warn : spdlog::level::debug)
							<< fname << "Configuration key <" << dottedPath(i) << "> created from environment <"
							<< envKey << ">";
					}
					// override json value
					if (applyEnvConfig(json->at(jsonKey), envVal))
					{
						applyConfig = true;
						LOG_INF << fname << "Configuration <" << envKey << "> overridden with environment value <" << Utility::maskSecret(envVal) << ">";
					}
					else
					{
						LOG_WAR << fname << "Failed to apply environment value for configuration <" << envKey << ">";
					}
				}
				else if (json->contains(jsonKey))
				{
					// switch to next level
					json = &(json->at(jsonKey));
				}
				else
				{
					// A side document shares the environment with the main configuration;
					// only the main pass reports an ignored variable.
					LOG_STREAM(reportIgnored ? spdlog::level::warn : spdlog::level::debug)
						<< fname << "Configuration key <" << dottedPath(i) << "> from environment <" << envKey
						<< "> is ignored: <" << jsonKey << "> is not a section of the configuration";
					break;
				}
			}
		}
	}
	return applyConfig;
}
bool Configuration::applyEnvConfig(nlohmann::json &jsonValue, std::string envValue)
{
	const static char fname[] = "Configuration::applyEnvConfig() ";

	// An empty YAML leaf is an unset string: an environment value always carries text.
	if (jsonValue.is_string() || jsonValue.is_null())
	{
		jsonValue = std::move(envValue);
		return true;
	}
	else if (jsonValue.is_number())
	{
		jsonValue = (std::stoi(envValue));
		return true;
	}
	else if (jsonValue.is_boolean())
	{
		if (Utility::isNumber(envValue))
		{
			jsonValue = (std::stoi(envValue) > 0);
			return true;
		}
		else
		{
			jsonValue = (envValue == "true");
			return true;
		}
	}
	else if (jsonValue.is_array())
	{
		// Comma-separated env value maps to a string array (e.g. APPMESH_REST_CsrfAllowedOrigins="a,b").
		auto arr = nlohmann::json::array();
		for (const auto &item : Utility::splitString(envValue, ","))
			arr.push_back(item);
		jsonValue = std::move(arr);
		return true;
	}
	else
	{
		LOG_WAR << fname << "JSON value type not supported: " << jsonValue.type_name();
	}
	return false;
}

void Configuration::registerPrometheus()
{
	auto allApp = getApps();
	for (const auto &app : allApp)
		app->initMetrics();
}

bool Configuration::prometheusEnabled() const
{
	return m_runtimePrometheusEnabled;
}

std::shared_ptr<Application> Configuration::parseApp(const nlohmann::json &jsonApp)
{
	auto app = std::make_shared<Application>();
	Application::FromJson(app, jsonApp);
	const auto &namespaceName = app->getNamespace();
	const bool recovering = GET_JSON_BOOL_VALUE(jsonApp, JSON_KEY_APP_from_recover);
	if (namespaceName != "default" && namespaceName != "system")
	{
		const bool exists = TenancyStore::instance().namespaceExists(namespaceName);
		const bool allowed = TenancyStore::instance().namespaceWorkloadsAllowed(namespaceName);
		if (!exists || !allowed)
		{
			if (recovering)
			{
				LOG_ERR << "Configuration::parseApp() quarantining application <" << app->getName()
						<< ">: its namespace is absent or waiting for the first owner sync: " << namespaceName;
				return nullptr;
			}
			if (!exists)
				throw std::invalid_argument("namespace does not exist: " + namespaceName);
			throw AuthorizationException("namespace workloads are waiting for the first owner sync");
		}
		const auto namespaceDef = TenancyStore::instance().namespaceJson(namespaceName);
		const auto currentUid = namespaceDef.value("uid", std::string());
		const auto legacyUid =
			Utility::sha256Hex(namespaceName + '\0' + namespaceDef.value("created_at", std::string())).substr(0, 16);
		if (recovering && app->getNamespaceUid().empty() && currentUid != legacyUid)
		{
			LOG_ERR << "Configuration::parseApp() quarantining legacy application <" << app->getName()
					<< ">: namespace generation is unknown";
			return nullptr;
		}
		if (recovering && !app->getNamespaceUid().empty() && app->getNamespaceUid() != currentUid)
		{
			LOG_ERR << "Configuration::parseApp() quarantining application <" << app->getName()
					<< ">: namespace was deleted and recreated";
			return nullptr;
		}
		app->setNamespaceUid(currentUid);
	}
	return app;
}

void Configuration::reconcileTenancyNamespaces()
{
	const static char fname[] = "Configuration::reconcileTenancyNamespaces() ";
	for (const auto &app : getApps())
	{
		if (!app || app->getNamespace() == "default" || app->getNamespace() == "system")
			continue;
		bool remove = !TenancyStore::instance().namespaceExists(app->getNamespace());
		if (!remove)
		{
			const auto currentUid = TenancyStore::instance().namespaceJson(app->getNamespace()).value("uid", std::string());
			remove = !app->getNamespaceUid().empty() && app->getNamespaceUid() != currentUid;
		}
		if (!remove)
			continue;
		LOG_WAR << fname << "removing application <" << app->getName() << "> from deleted or recreated namespace <"
				<< app->getNamespace() << ">";
		removeApp(app->getName(), app.get());
	}
}

std::shared_ptr<Application> Configuration::getApp(const std::string &appName, bool throwOnNotFound) const
{
	const static char fname[] = "Configuration::getApp() ";
	std::shared_ptr<Application> app;
	if (m_apps.find(appName, app) == 0 && app)
		return app;

	if (throwOnNotFound)
	{
		LOG_WAR << fname << "No such application <" << appName << ">";
		throw NotFoundException("No such application");
	}
	return nullptr;
}

std::shared_ptr<Application> Configuration::getAppInNamespace(const std::string &appName,
															  const std::string &namespaceName,
															  bool throwOnNotFound) const
{
	const auto requestedNamespace = namespaceName.empty() ? std::string("default") : namespaceName;
	const auto app = getApp(appName, false);
	if (app && app->getNamespace() == requestedNamespace)
		return app;
	if (throwOnNotFound)
	{
		LOG_WAR << "Configuration::getApp() No such application <" << appName << "> in namespace <" << requestedNamespace
				<< ">";
		throw NotFoundException("No such application");
	}
	return nullptr;
}

std::shared_ptr<Application> Configuration::getApp(const void *app) const
{
	ACE_Guard<ACE_Recursive_Thread_Mutex> guard(m_apps.mutex());
	for (const auto &entry : m_apps)
	{
		if (app == entry.int_id_.get())
			return entry.int_id_;
	}
	return nullptr;
}

bool Configuration::isAppExist(const std::string &appName)
{
	return (m_apps.find(appName) == 0);
}

std::string Configuration::generateRunAppName(const std::string &provideAppName)
{
	if (provideAppName.empty())
	{
		return Utility::shortID();
	}
	else
	{
		int appIndex = 1;
		ACE_Guard<ACE_Recursive_Thread_Mutex> guard(m_appNameIndexMap.mutex());
		if (m_appNameIndexMap.find(provideAppName, appIndex) == 0)
		{
			appIndex++;
		}
		while (true)
		{
			auto newName = provideAppName + "_" + std::to_string(appIndex);
			if (isAppExist(newName))
				appIndex++;
			else
				break;
		}
		m_appNameIndexMap.rebind(provideAppName, appIndex);
		return provideAppName + "_" + std::to_string(appIndex);
	}
}

int Configuration::removeRunInstances(const std::string &baseName)
{
	const static char fname[] = "Configuration::removeRunInstances() ";
	// Identified by the engine-injected run_base marker, never by parsing the
	// `<base>_N` name (ambiguous once base names contain '_'). Each removal is
	// race-safe against a same-name re-registration via the expected pointer,
	// so rescan until none is left (bounded: a client looping registrations
	// must not spin forever; -1 tells the caller the bound was hit).
	static constexpr int MAX_RESWEEPS = 8;
	int removed = 0;
	bool gaveUp = false;
	for (int sweep = 0;; ++sweep)
	{
		std::vector<std::shared_ptr<Application>> instances;
		for (const auto &app : getApps())
		{
			if (app && app->isOneShot() && app->runBaseApp() == baseName)
				instances.push_back(app);
		}
		if (instances.empty())
			break;
		for (const auto &app : instances)
		{
			if (removeApp(app->getName(), app.get()))
				++removed;
		}
		if (sweep >= MAX_RESWEEPS)
		{
			LOG_WAR << fname << "Run instances of <" << baseName << "> keep re-registering; giving up after "
					<< MAX_RESWEEPS << " resweeps";
			gaveUp = true;
			break;
		}
	}
	LOG_INF << fname << "Removed <" << removed << "> run instance(s) of base application <" << baseName << ">";
	return gaveUp ? -1 : removed;
}

void Configuration::sweepOrphanStdoutFiles()
{
	const static char fname[] = "Configuration::sweepOrphanStdoutFiles() ";
	const auto stdoutDir = (fs::path(getRuntimeDir()) / "stdout").string();
	boost::system::error_code dirError;
	if (!fs::is_directory(stdoutDir, dirError))
		return;
	// Run-instance definitions never persist, so a restart inside the exit-grace
	// window leaves their stdout files unowned. Everything the API can still name
	// (recovered definitions, the agent app) must already be registered here, and
	// the mutation lock closes the registration-vs-sweep window.
	const auto mutationLock = lockAppMutation();
	std::set<std::string> ownedBaseFiles;
	for (const auto &app : getApps())
		if (app)
			ownedBaseFiles.insert(
				(fs::path(stdoutDir) / Utility::stringFormat("appmesh.%s.out", app->getName().c_str())).string());
	for (const auto &entry : fs::directory_iterator(stdoutDir, dirError))
	{
		if (dirError || !fs::is_regular_file(entry, dirError))
			continue;
		const auto file = entry.path().string();
		if (!Utility::startWith(entry.path().filename().string(), "appmesh."))
			continue;
		// Strip the rotation suffixes (.bak, .<n>) before matching the owner's base name.
		auto stem = entry.path().filename().string();
		for (bool stripped = true; stripped;)
		{
			stripped = false;
			if (Utility::endWith(stem, STDOUT_BAK_POSTFIX))
			{
				stem.resize(stem.size() - strlen(STDOUT_BAK_POSTFIX));
				stripped = true;
			}
			else
			{
				const auto pos = stem.rfind('.');
				if (pos != std::string::npos && pos + 1 < stem.size() &&
					std::all_of(stem.begin() + pos + 1, stem.end(),
								[](unsigned char c) { return std::isdigit(c); }))
				{
					stem.resize(pos);
					stripped = true;
				}
			}
		}
		if (ownedBaseFiles.count((fs::path(stdoutDir) / stem).string()) != 0)
			continue;
		Utility::removeFile(file);
		LOG_INF << fname << "Removed orphan stdout file <" << file << "> of an application that is no longer registered";
	}
}

const nlohmann::json Configuration::getAgentAppJson() const
{
	const static char fname[] = "Configuration::getAgentAppJson() ";

	auto cmd = (fs::path(Utility::getBinDir()) / SEPARATE_AGENT_APP_NAME).string();

	LOG_INF << fname << "Agent start command <" << cmd << ">";

	nlohmann::json restApp;
	restApp[JSON_KEY_APP_name] = std::string(SEPARATE_AGENT_APP_NAME);
	restApp[JSON_KEY_APP_command] = std::move(cmd);
	restApp[JSON_KEY_APP_description] = std::string("REST agent for App Mesh");
	restApp[JSON_KEY_APP_permission] = (11);
	restApp[JSON_KEY_APP_owner_principal_id] = AuthorizationStore::systemPrincipalId();
	restApp[JSON_KEY_APP_stdout_backup_count] = (3);

	auto objBehavior = nlohmann::json::object();
	objBehavior[JSON_KEY_APP_behavior_exit] = std::string(AppBehavior::action2str(AppBehavior::Action::RESTART));
	restApp[JSON_KEY_APP_behavior] = std::move(objBehavior);

	return restApp;
}

std::shared_ptr<Configuration::JsonRest> Configuration::JsonRest::FromJson(const nlohmann::json &jsonValue,
																		   const JsonRest *previous)
{
	const static char fname[] = "Configuration::JsonRest::FromJson() ";

	auto rest = std::make_shared<JsonRest>();
	// An invalid value on reload keeps the previous mode instead of the boot default.
	if (previous)
	{
		rest->m_requestReplayProtection = previous->m_requestReplayProtection;
		rest->m_requestSignature = previous->m_requestSignature;
	}
	rest->m_restListenPort = GET_JSON_INT_VALUE(jsonValue, JSON_KEY_RestListenPort);
	// Absent key keeps the shipped default: an empty bind address cannot resolve.
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_RestListenAddress))
		rest->m_restListenAddress = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_RestListenAddress);
	rest->m_tcpApiPort = GET_JSON_INT_VALUE(jsonValue, JSON_KEY_TcpApiPort);
	rest->m_webSocketPort = GET_JSON_INT_VALUE(jsonValue, JSON_KEY_WebSocketPort);
	SET_JSON_BOOL_VALUE(jsonValue, JSON_KEY_RestEnabled, rest->m_restEnabled);
	SET_JSON_BOOL_VALUE(jsonValue, JSON_KEY_CorsDisabled, rest->m_corsDisabled);
	// Absent key keeps the secure default (auth required).
	SET_JSON_BOOL_VALUE(jsonValue, JSON_KEY_MetricsRequireAuth, rest->m_metricsRequireAuth);
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_CorsAllowOrigins) && jsonValue.at(JSON_KEY_CorsAllowOrigins).is_array())
	{
		for (const auto &origin : jsonValue.at(JSON_KEY_CorsAllowOrigins))
		{
			if (origin.is_string() && !origin.get<std::string>().empty())
				rest->m_corsAllowOrigins.insert(origin.get<std::string>());
		}
	}
	// Request hardening modes: unknown values keep the seeded (previous) mode so
	// a typo cannot silently enable enforcement or reset a running setting.
	const std::string fnameCopy(fname);
	const auto normalizeMode = [&jsonValue, &fnameCopy](const char *key, std::string &field) {
		auto mode = GET_JSON_STR_VALUE(jsonValue, key);
		std::transform(mode.begin(), mode.end(), mode.begin(), [](unsigned char c) { return std::tolower(c); });
		if (mode == "off" || mode == "audit" || mode == "enforce")
			field = mode;
		else if (!mode.empty())
			LOG_WAR << fnameCopy << "ignored invalid <" << key << "> value <" << mode
					<< ">, expected off | audit | enforce";
	};
	normalizeMode(JSON_KEY_RequestReplayProtection, rest->m_requestReplayProtection);
	normalizeMode(JSON_KEY_RequestSignature, rest->m_requestSignature);
	rest->m_requestReplayWindowSeconds = GET_JSON_INT_VALUE(jsonValue, JSON_KEY_RequestReplayWindowSeconds);
	if (!HAS_JSON_FIELD(jsonValue, JSON_KEY_RequestReplayWindowSeconds))
		rest->m_requestReplayWindowSeconds = DEFAULT_REQUEST_REPLAY_WINDOW_SECONDS;
	else if (rest->m_requestReplayWindowSeconds < 10 || rest->m_requestReplayWindowSeconds > 3600)
	{
		// Clamp instead of dropping the operator's tuning to the default.
		const auto clamped = rest->m_requestReplayWindowSeconds < 10 ? 10 : 3600;
		LOG_WAR << fname << JSON_KEY_RequestReplayWindowSeconds << " value <" << rest->m_requestReplayWindowSeconds
				<< "> is outside [10, 3600]; clamped to <" << clamped << ">";
		rest->m_requestReplayWindowSeconds = clamped;
	}
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_CsrfAllowedOrigins) && jsonValue.at(JSON_KEY_CsrfAllowedOrigins).is_array())
	{
		for (const auto &origin : jsonValue.at(JSON_KEY_CsrfAllowedOrigins))
		{
			if (origin.is_string() && !origin.get<std::string>().empty())
				rest->m_csrfAllowedOrigins.insert(origin.get<std::string>());
		}
	}
	rest->m_fileAllowedBaseDir = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_FileAllowedBaseDir);
	SET_JSON_INT_VALUE(jsonValue, JSON_KEY_PrometheusExporterListenPort, rest->m_promListenPort);
	// Rejecting a value keeps the previous one instead of failing the whole load.
	auto workerThreads = GET_JSON_INT_VALUE(jsonValue, JSON_KEY_WorkerThreads);
	if (workerThreads >= 0 && workerThreads < 100)
	{
		rest->m_workerThreads = workerThreads;
	}
	auto transportIoThreads = GET_JSON_INT_VALUE(jsonValue, JSON_KEY_TransportIoThreads);
	if (transportIoThreads >= 0 && transportIoThreads < 100)
	{
		rest->m_transportIoThreads = transportIoThreads;
	}
	if (rest->m_restListenPort < 1000 || rest->m_restListenPort > 65534)
	{
		rest->m_restListenPort = DEFAULT_REST_LISTEN_PORT;
		LOG_DBG << fname << "Default value <" << rest->m_restListenPort << "> will be used for RestListenPort";
	}
	if (!Utility::isFileExist("/var/run/docker.sock"))
	{
		LOG_INF << fname << "Docker not installed or not running, will not start docker agent";
	}
	// SSL
	if (HAS_JSON_FIELD(jsonValue, JSON_KEY_SSL))
	{
		rest->m_ssl = JsonSsl::FromJson(jsonValue.at(JSON_KEY_SSL));
	}
	return rest;
}

Configuration::BaseConfig::BaseConfig()
	: m_scheduleInterval(DEFAULT_SCHEDULE_INTERVAL), m_disableExecUser(false)
{
}

std::shared_ptr<Configuration::BaseConfig> Configuration::BaseConfig::FromJson(const nlohmann::json &jsonValue)
{
	auto config = std::make_shared<BaseConfig>();
	config->m_defaultExecUser = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_DefaultExecUser);
	config->m_disableExecUser = GET_JSON_BOOL_VALUE(jsonValue, JSON_KEY_DisableExecUser);
	config->m_defaultWorkDir = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_WorkingDirectory);
	config->m_scheduleInterval = GET_JSON_INT_VALUE(jsonValue, JSON_KEY_ScheduleIntervalSeconds);
	config->m_logLevel = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_LogLevel);
	config->m_posixTimezone = GET_JSON_STR_INT_TEXT(jsonValue, JSON_KEY_PosixTimezone);

	if (!config->m_disableExecUser && os::get_uid() == 0 && !config->m_defaultExecUser.empty())
	{
		unsigned int gid, uid;
		if (!os::getUidByName(config->m_defaultExecUser, uid, gid))
		{
			LOG_ERR << "No such OS user <" << config->m_defaultExecUser << ">";
			throw std::invalid_argument("No such OS user for default execution");
		}
	}
	if (!config->m_disableExecUser && os::get_uid() != 0)
	{
		LOG_WAR << "Daemon is not running as root, user switching (exec_user/DefaultExecUser) is disabled at runtime";
	}
	if (config->m_scheduleInterval < 1 || config->m_scheduleInterval > 100)
	{
		// Use default value instead
		config->m_scheduleInterval = DEFAULT_SCHEDULE_INTERVAL;
		LOG_INF << "Default value <" << config->m_scheduleInterval << "> will be used for ScheduleIntervalSeconds";
	}
	return config;
}

nlohmann::json Configuration::BaseConfig::AsJson() const
{
	auto result = nlohmann::json::object();
	result[JSON_KEY_DefaultExecUser] = std::string(m_defaultExecUser);
	result[JSON_KEY_DisableExecUser] = (m_disableExecUser);
	result[JSON_KEY_WorkingDirectory] = std::string(m_defaultWorkDir);
	result[JSON_KEY_ScheduleIntervalSeconds] = (m_scheduleInterval);
	result[JSON_KEY_LogLevel] = std::string(m_logLevel);
	result[JSON_KEY_PosixTimezone] = std::string(m_posixTimezone);
	return result;
}

nlohmann::json Configuration::JsonRest::AsJson() const
{
	auto result = nlohmann::json::object();
	result[JSON_KEY_RestEnabled] = (m_restEnabled);
	result[JSON_KEY_WorkerThreads] = ((uint32_t)m_workerThreads);
	result[JSON_KEY_TransportIoThreads] = ((uint32_t)m_transportIoThreads);
	result[JSON_KEY_RestListenPort] = (m_restListenPort);
	result[JSON_KEY_PrometheusExporterListenPort] = (m_promListenPort);
	result[JSON_KEY_RestListenAddress] = std::string(m_restListenAddress);
	result[JSON_KEY_TcpApiPort] = (m_tcpApiPort);
	result[JSON_KEY_WebSocketPort] = (m_webSocketPort);
	result[JSON_KEY_CorsDisabled] = (m_corsDisabled);
	result[JSON_KEY_MetricsRequireAuth] = (m_metricsRequireAuth);
	result[JSON_KEY_CorsAllowOrigins] = m_corsAllowOrigins;
	result[JSON_KEY_CsrfAllowedOrigins] = m_csrfAllowedOrigins;
	result[JSON_KEY_RequestReplayProtection] = std::string(m_requestReplayProtection);
	result[JSON_KEY_RequestSignature] = std::string(m_requestSignature);
	result[JSON_KEY_RequestReplayWindowSeconds] = (m_requestReplayWindowSeconds);
	result[JSON_KEY_FileAllowedBaseDir] = std::string(m_fileAllowedBaseDir);
	// SSL
	result[JSON_KEY_SSL] = m_ssl->AsJson();

	return result;
}

Configuration::JsonRest::JsonRest()
	// Every REST default mirrors the shipped config.yaml: a minimal config that
	// only tunes ports must still serve, not come up silently listener-less.
	: m_restEnabled(true), m_corsDisabled(false), m_metricsRequireAuth(true),
	  m_requestReplayProtection("off"), m_requestSignature("off"),
	  m_requestReplayWindowSeconds(DEFAULT_REQUEST_REPLAY_WINDOW_SECONDS),
	  m_workerThreads(DEFAULT_WORKER_THREADS),
	  m_transportIoThreads(DEFAULT_TRANSPORT_IO_THREADS),
	  m_restListenPort(DEFAULT_REST_LISTEN_PORT), m_promListenPort(DEFAULT_PROM_LISTEN_PORT),
	  m_restListenAddress("127.0.0.1"),
	  m_tcpApiPort(DEFAULT_TCP_REST_LISTEN_PORT), m_webSocketPort(0)
{
	m_ssl = std::make_shared<JsonSsl>();
}

std::shared_ptr<Configuration::JsonSsl> Configuration::JsonSsl::FromJson(const nlohmann::json &jsonValue)
{
	auto ssl = std::make_shared<JsonSsl>();
	// Absent key keeps TLS on, so an older config never degrades to plaintext.
	ssl->m_sslEnabled = HAS_JSON_FIELD(jsonValue, JSON_KEY_SSLEnabled) ? jsonValue.at(JSON_KEY_SSLEnabled).get<bool>() : true;
	SET_JSON_BOOL_VALUE(jsonValue, JSON_KEY_SSLVerifyServer, ssl->m_sslVerifyServer);
	SET_JSON_BOOL_VALUE(jsonValue, JSON_KEY_SSLVerifyClient, ssl->m_sslVerifyClient);
	ssl->m_certFile = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_SSLCertificateFile);
	ssl->m_certKeyFile = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_SSLCertificateKeyFile);
	ssl->m_clientCertFile = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_SSLClientCertificateFile);
	ssl->m_clientCertKeyFile = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_SSLClientCertificateKeyFile);
	ssl->m_sslCaPath = GET_JSON_STR_VALUE(jsonValue, JSON_KEY_SSLCaPath);
	return ssl;
}

nlohmann::json Configuration::JsonSsl::AsJson() const
{
	auto result = nlohmann::json::object();
	result[JSON_KEY_SSLEnabled] = (m_sslEnabled);
	result[JSON_KEY_SSLVerifyServer] = (m_sslVerifyServer);
	result[JSON_KEY_SSLVerifyClient] = (m_sslVerifyClient);
	result[JSON_KEY_SSLCertificateFile] = std::string(m_certFile);
	result[JSON_KEY_SSLCertificateKeyFile] = std::string(m_certKeyFile);
	result[JSON_KEY_SSLClientCertificateFile] = std::string(m_clientCertFile);
	result[JSON_KEY_SSLClientCertificateKeyFile] = std::string(m_clientCertKeyFile);
	result[JSON_KEY_SSLCaPath] = std::string(m_sslCaPath);
	return result;
}

Configuration::JsonSsl::JsonSsl()
	: m_sslEnabled(true), m_sslVerifyServer(false), m_sslVerifyClient(false)
{
}

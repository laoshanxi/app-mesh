// src/daemon/main.cpp
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <list>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

#include <ace/Acceptor.h>
#include <ace/Init_ACE.h>
#include <ace/OS.h>
#include <ace/Process_Manager.h>
#include <ace/Reactor.h>
#include <ace/TP_Reactor.h>
#include <spdlog/spdlog.h>

#include <ace/Select_Reactor.h>

#ifdef __has_include
#if __has_include(<ace/SSL/SSL_Context.h>)
#include <ace/SSL/SSL_Context.h>
#include <ace/SSL/SSL_SOCK_Acceptor.h>
#else
#include <ace/SSL_Context.h>
#include <ace/SSL_SOCK_Acceptor.h>
#endif
#else
#include <ace/SSL/SSL_Context.h>
#include <ace/SSL/SSL_SOCK_Acceptor.h>
#endif

#include "../common/QuitHandler.h"
#include "../common/RestClient.h"
#include "../common/TimerHandler.h"
#include "../common/Utility.h"
#include "../common/os/chown.h"
#include "../common/os/pstree.h"
#include "Configuration.h"
#include "HealthCheckTask.h"
#include "security/AuthorizationStore.h"
#include "security/TenancyStore.h"
#include "PersistManager.h"
#include "ResourceCollection.h"
#include "application/Application.h"
#include "process/AppProcess.h"
#include "process/DockerApiProcess.h"
#include "process/LinuxCgroup.h"
#include "rest/EventDispatcher.h"
#include "rest/RestHandler.h"
#include "rest/SSLHelper.h"
#include "rest/SocketServer.h"
#include "rest/SocketStream.h"
#include "rest/Worker.h"
#include "security/Security.h"
#if !defined(NDEBUG)
#include "../common/Valgrind.h"
#endif

#include "../common/lwsservice/WebSocketService.h"

using TcpAcceptor = ACE_Acceptor<SocketServer, ACE_SSL_SOCK_Acceptor>;

// Global state management
class AppMeshDaemon
{
public:
	AppMeshDaemon() = default;
	~AppMeshDaemon() = default;

	// Non-copyable, non-movable
	AppMeshDaemon(const AppMeshDaemon &) = delete;
	AppMeshDaemon &operator=(const AppMeshDaemon &) = delete;
	AppMeshDaemon(AppMeshDaemon &&) = delete;
	AppMeshDaemon &operator=(AppMeshDaemon &&) = delete;

	int run(int argc, char *argv[]);

public:
	// Initialization methods
	void initializeEnvironment();
	void initializeResourceLimits();
	void initializeACE();
	void initializeLogging();
	void logStartupEnvironment();
	void initializeConfiguration();
	void initializeSecurity();
	void initializeDirectories();
	void setupSignalHandlers();
	void recoverApplications();

	// Reactor management
	void startReactorThreads(ACE_Reactor *reactor, size_t threadCount);
	void runReactorEvent(ACE_Reactor *reactor);
	void runProcessReactorLoop();

	// REST service management
	void initializeRestService();
	void startWorkerThreadPool();
	void startAgentApplication();
	void startStartupApplications();
	void prewarmAuthentication();

	// High availability
	void performHighAvailabilityRecovery();

	// Main loop
	void runMainLoop();
	bool checkTcpConnection(int &errorCounter);
	void executeApplications();

	// Shutdown
	void performShutdown();
	void stopManagedApplications();
	void cleanWorkerThreads();
	void cleanupResources();

private:
	std::vector<std::unique_ptr<std::thread>> m_threadPool;
	std::shared_ptr<SocketStreamPtr> m_client;
	std::unique_ptr<TcpAcceptor> m_acceptor;
	std::list<os::Process> m_ptree;
	bool m_ptreeReady = false;
	bool m_ptreeRefreshPending = false;
	uint64_t m_lastPrometheusScrape = 0;
	ACE_Reactor *m_processReactor = nullptr;
};

// Global daemon instance
static std::unique_ptr<AppMeshDaemon> g_daemon;

namespace
{
	void setProcessEnv(const char *name, const std::string &value)
	{
#if defined(_WIN32)
		::_putenv_s(name, value.c_str());
#else
		::setenv(name, value.c_str(), 1);
#endif
	}
}

int main(int argc, char *argv[])
{
	const static char fname[] = "main() ";

	PRINT_VERSION();
	std::cout << fname << "App Mesh server starting." << std::endl;
#if !defined(NDEBUG)
	VALGRIND_ENTRYPOINT_ONE_TIME(argv); // enable valgrind in debug mode
#endif

	try
	{
		g_daemon = std::make_unique<AppMeshDaemon>();
		return g_daemon->run(argc, argv);
	}
	catch (const std::exception &e)
	{
		std::cerr << fname << "Fatal error: " << e.what() << std::endl;
		return 1;
	}
	catch (...)
	{
		std::cerr << fname << "Unknown fatal exception occurred" << std::endl;
		return 1;
	}
}

// Startup visibility: the locale variables decide how child applications encode their output.
void AppMeshDaemon::logStartupEnvironment()
{
	const static char fname[] = "AppMeshDaemon::logStartupEnvironment() ";
	LOG_INF << fname << "LANG=<" << (ACE_OS::getenv("LANG") ? ACE_OS::getenv("LANG") : "") << "> LC_ALL=<"
			<< (ACE_OS::getenv("LC_ALL") ? ACE_OS::getenv("LC_ALL") : "") << "> APPMESH_AUTH_MODE=<"
			<< (ACE_OS::getenv(AUTH_MODE_ENV) ? ACE_OS::getenv(AUTH_MODE_ENV) : "") << ">";
}

int AppMeshDaemon::run(int argc, char *argv[])
{
	const static char fname[] = "AppMeshDaemon::run() ";
	int result = 0;

	try
	{
		initializeEnvironment();
		initializeResourceLimits();
		initializeLogging();
		logStartupEnvironment();
		initializeConfiguration();
		// Publish the resolved install/work roots so child processes and the
		// ${APPMESH_HOME}/${APPMESH_WORK_DIR} token expansion agree with the
		// daemon regardless of how it was launched.
		Utility::setWorkDir(Configuration::instance()->getWorkDir());
		setProcessEnv("APPMESH_HOME", Utility::getHomeDir());
		setProcessEnv("APPMESH_WORK_DIR", Utility::getWorkDir());
		LinuxCgroup::initializeApplicationCgroups();
		initializeACE();
		initializeSecurity();
		initializeDirectories();
		setupSignalHandlers();
		recoverApplications();

		performHighAvailabilityRecovery();
		startStartupApplications();
		prewarmAuthentication();
		initializeRestService();
		// Reconcile App Mesh labeled containers against the restored registry:
		// leftovers of removed applications are logged (and deleted with
		// APPMESH_DOCKER_ORPHAN_SWEEP=delete).
		DockerApiProcess::sweepOrphanContainers();
		// Registered apps include the agent re-added above: run-instance stdout
		// orphaned by a restart inside the exit-grace window is reclaimed here.
		Configuration::instance()->sweepOrphanStdoutFiles();
		runMainLoop();
	}
	catch (const std::exception &e)
	{
		LOG_ERR << fname << "Fatal exception during daemon startup or execution: " << e.what();
		result = 1;
	}

	performShutdown();
	return result;
}

void AppMeshDaemon::initializeEnvironment()
{
	// logging not available yet
	ACE::init();
	fs::current_path(Utility::getHomeDir());
	Utility::createPidFile();
}

void AppMeshDaemon::initializeResourceLimits()
{
	// Launch services start daemons with a low soft fd limit, while every
	// concurrent run opens an output file, a stdin handle and a stdout pipe.
	// Raise the soft limit to the hard cap before any listener or app runs.
	struct rlimit limits;
	if (::getrlimit(RLIMIT_NOFILE, &limits) == 0 && limits.rlim_cur < limits.rlim_max)
	{
		const rlim_t previous = limits.rlim_cur;
		limits.rlim_cur = limits.rlim_max;
		if (::setrlimit(RLIMIT_NOFILE, &limits) == 0)
			std::cerr << "AppMeshDaemon: RLIMIT_NOFILE raised from " << previous << " to " << limits.rlim_max << std::endl;
	}
}

void AppMeshDaemon::initializeACE()
{
	const static char fname[] = "AppMeshDaemon::initializeACE() ";

	// Construct ACE_Null_Mutex singletons on the main thread before reactors or
	// workers can race their first use. TimerManager starts its own io thread.
	TIMER_MANAGER::instance();
	EventDispatcher::instance();
	QuitHandler::instance();
	WORKER::instance();

	LOG_INF << fname << "Initializing ACE TP_Reactor";
	ACE_Reactor::instance(new ACE_Reactor(new ACE_TP_Reactor(), true));
	if (ACE_Reactor::instance()->open(ACE::max_handles()) == -1)
	{
		LOG_WAR << fname << "Failed to open ACE TP_Reactor, using default max handles";
	}

	// Reactor thread for (process exit event) / (acceptor handling)
	startReactorThreads(ACE_Reactor::instance(), Configuration::instance()->getTransportIoThreads());

	LOG_INF << fname << "ACE Reactor initialized";
}

void AppMeshDaemon::initializeLogging()
{
	const static char fname[] = "AppMeshDaemon::initializeLogging() ";

	fs::create_directories(fs::path(Utility::getHomeDir()) / APPMESH_WORK_DIR);
	Utility::initLogging("server");

	LOG_INF << fname << "Build: " << __MICRO_VAR__(BUILD_TAG);
	LOG_INF << fname << "Entered working directory: " << fs::current_path().string();
}

void AppMeshDaemon::initializeConfiguration()
{
	const static char fname[] = "AppMeshDaemon::initializeConfiguration() ";

	Configuration::handleSignal();

	LOG_INF << fname << "Initializing host resource collection";
	const auto hostResources = ResourceCollection::instance()->getHostResource();
	ResourceCollection::instance()->dump(hostResources);

	auto configJson = Utility::yamlToJson(YAML::Load(Configuration::readConfiguration()));
	auto config = Configuration::FromJson(configJson, true);
	Configuration::instance(config);

	Utility::initDateTimeZone(Configuration::instance()->getPosixTimezone(), true);
	Utility::setLogLevel(config->getLogLevel());

	LOG_INF << fname << "Configuration initialized";
}

void AppMeshDaemon::initializeSecurity()
{
	const static char fname[] = "AppMeshDaemon::initializeSecurity() ";

	Security::init();
	TenancyStore::instance().initialize();

	LOG_INF << fname << "Security initialized";
}

// One-shot upgrade from the pre-split layout (work/{tmp,stdout,stdin,shell}).
// The throwing renames abort startup: dropping user data silently is worse.
static void migrateLegacyDirectories(const std::string &workDir, const std::string &runtimeDir,
									 const std::string &stdoutDir, const std::string &shareDir)
{
	const static char fname[] = "migrateLegacyDirectories() ";
	const auto moveEntry = [](const fs::path &from, const fs::path &to) {
		boost::system::error_code ec;
		if (!fs::exists(from, ec))
			return;
		// Win32 rename cannot replace a directory; drop the freshly created
		// empty target so both platforms take the same path.
		if (fs::is_directory(to, ec) && fs::is_empty(to, ec))
			fs::remove_all(to, ec);
		fs::rename(from, to);
		LOG_INF << fname << "Migrated <" << from.string() << "> to <" << to.string() << ">";
	};

	const fs::path legacyTmp = fs::path(workDir) / "tmp";
	if (fs::exists(legacyTmp))
	{
		// Daemon-private residue moves under runtime/; the rest is app data for share/.
		moveEntry(legacyTmp / SNAPSHOT_FILE_NAME, fs::path(runtimeDir) / SNAPSHOT_FILE_NAME);
		// rename keeps the legacy modes; re-pin the daemon-private one.
		boost::system::error_code permsEc;
		fs::permissions(fs::path(runtimeDir) / SNAPSHOT_FILE_NAME,
						fs::perms::owner_read | fs::perms::owner_write, permsEc);
		for (const auto &entry : fs::directory_iterator(legacyTmp))
			moveEntry(entry.path(), fs::path(shareDir) / entry.path().filename());
		fs::remove(legacyTmp); // fails loudly on anything left behind
	}

	// Stdout history is kept; a same-named file (only possible on a re-run) keeps both.
	const fs::path legacyStdout = fs::path(workDir) / "stdout";
	boost::system::error_code ec;
	if (fs::exists(legacyStdout, ec))
	{
		for (const auto &entry : fs::directory_iterator(legacyStdout))
		{
			auto target = fs::path(stdoutDir) / entry.path().filename();
			if (fs::exists(target, ec))
				target = fs::path(stdoutDir) / (entry.path().filename().string() + ".legacy");
			fs::rename(entry.path(), target);
			LOG_INF << fname << "Migrated <" << entry.path().string() << "> to <" << target.string() << ">";
		}
		fs::remove(legacyStdout);
	}

	// Transient residue: stdin temp files, scripts rebuilt every startup.
	Utility::removeDir((fs::path(workDir) / "stdin").string());
	Utility::removeDir((fs::path(workDir) / "shell").string());
}

void AppMeshDaemon::initializeDirectories()
{
	const static char fname[] = "AppMeshDaemon::initializeDirectories() ";

	auto config = Configuration::instance();

	// Create working directories. runtime/ holds daemon-private state, share/
	// is a sticky world-writable exchange area.
	Utility::createDirectory(config->getWorkDir());
	// An externally broken work/ mode would hide share/ from the execution users;
	// createDirectory only chmods on first create, so re-apply the traverse bits.
	boost::system::error_code workPermsEc;
	fs::permissions(fs::path(config->getWorkDir()),
					fs::perms::owner_all | fs::perms::group_exe | fs::perms::others_exe, workPermsEc);

	const auto runtimeDir = config->getRuntimeDir();
	const auto stdoutDir = (fs::path(runtimeDir) / "stdout").string();
	const auto stdinDir = (fs::path(runtimeDir) / "stdin").string();
	const auto shellDir = (fs::path(runtimeDir) / "shell").string();
	const auto shareDir = config->getWorkShareDir();

	// Stale scripts and stdin temp files from an unclean shutdown must not linger.
	Utility::removeDir(shellDir);
	Utility::removeDir(stdinDir);

	// No chown to the default exec user: runtime/ stays daemon-private and
	// share/'s sticky-bit owner must stay the daemon user.
	const fs::perms traverseOnly = fs::perms::owner_all | fs::perms::group_exe | fs::perms::others_exe;
	Utility::createDirectory(runtimeDir, traverseOnly);
	Utility::createDirectory(stdoutDir, fs::perms::owner_all);
	Utility::createDirectory(stdinDir, fs::perms::owner_all);
	// The exec user only reads the generated scripts through the traverse bit.
	Utility::createDirectory(shellDir, traverseOnly);
	Utility::createDirectory(shareDir,
							 fs::perms::owner_all | fs::perms::group_all | fs::perms::others_all | fs::perms::sticky_bit);
	// createDirectory only chmods on first create; re-apply in case the agent
	// pre-created share/ with a private mode before the daemon ever ran.
	boost::system::error_code sharePermsEc;
	fs::permissions(fs::path(shareDir),
					fs::perms::owner_all | fs::perms::group_all | fs::perms::others_all | fs::perms::sticky_bit,
					sharePermsEc);

	migrateLegacyDirectories(config->getWorkDir(), runtimeDir, stdoutDir, shareDir);

	LOG_INF << fname << "Directories initialized";
}

void AppMeshDaemon::setupSignalHandlers()
{
	const static char fname[] = "AppMeshDaemon::setupSignalHandlers() ";

	setupQuitHandler(ACE_Reactor::instance());

	// Dedicated reactor for Process_Manager: sharing the main TP_Reactor causes
	// SIGCHLD deadlock on the notification queue mutex during Token contention.
	m_processReactor = new ACE_Reactor(new ACE_Select_Reactor(), 1);
	m_processReactor->restart(1);
	m_threadPool.emplace_back(std::make_unique<std::thread>(
		[this]()
		{ runProcessReactorLoop(); }));
	Process_Manager::instance()->open(ACE_Process_Manager::DEFAULT_SIZE, m_processReactor);

	LOG_INF << fname << "Signal handlers configured";
}

void AppMeshDaemon::recoverApplications()
{
	const static char fname[] = "AppMeshDaemon::recoverApplications() ";

	LOG_INF << fname << "Starting application recovery process";

	auto config = Configuration::instance();
	// Persisted definitions first: a registered app must keep winning over its
	// pre-loaded twin after a restart.
	config->loadApps(fs::path(Utility::getHomeDir()) / APPMESH_WORK_DIR / APPMESH_APPLICATION_DIR);
	config->loadApps(fs::path(Utility::getHomeDir()) / APPMESH_APPLICATION_DIR);
	// Validate the dependency graph once after both directories are loaded.
	config->validateRecoveredDependencies();

	LOG_INF << fname << "Applications recovered";
}

void AppMeshDaemon::startReactorThreads(ACE_Reactor *reactor, size_t threadCount)
{
	const static char fname[] = "AppMeshDaemon::startReactorThreads() ";

	if (!reactor)
	{
		throw std::invalid_argument("Null reactor provided");
	}

	for (size_t i = 0; i < threadCount; ++i)
	{
		m_threadPool.emplace_back(std::make_unique<std::thread>(
			[this, reactor]()
			{ runReactorEvent(reactor); }));
	}

	LOG_INF << fname << "Started " << threadCount << " reactor threads";
}

void AppMeshDaemon::runReactorEvent(ACE_Reactor *reactor)
{
	const static char fname[] = "AppMeshDaemon::runReactorEvent() ";

	Utility::setThreadName("appmesh-reactor");
	LOG_INF << fname << "Reactor event thread started";

	while (!QuitHandler::instance()->shouldExit() && !reactor->reactor_event_loop_done())
	{
		reactor->run_reactor_event_loop();
	}

	LOG_INF << fname << "Reactor event thread exiting";
}

void AppMeshDaemon::runProcessReactorLoop()
{
	const static char fname[] = "AppMeshDaemon::runProcessReactorLoop() ";
	Utility::setThreadName("appmesh-procmgr");
	LOG_INF << fname << "Process reactor thread started";
	m_processReactor->owner(ACE_OS::thr_self());

	// handle_events() instead of run_reactor_event_loop(): the latter exits on
	// handle_events returning -1 (SIGCHLD), causing a busy loop.
	// On error, fall back to timeout-based polling to prevent busy-looping.
	ACE_Time_Value fallbackTimeout(1);
	ACE_Time_Value *timeout = nullptr;
	while (!QuitHandler::instance()->shouldExit() && !m_processReactor->reactor_event_loop_done())
	{
		if (m_processReactor->handle_events(timeout) >= 0)
		{
			timeout = nullptr;
		}
		else if (timeout == nullptr)
		{
			LOG_WAR << fname << "handle_events returned -1, switching to timeout mode";
			fallbackTimeout = ACE_Time_Value(1);
			timeout = &fallbackTimeout;
		}
	}

	LOG_INF << fname << "Process reactor thread exiting";
}

void AppMeshDaemon::initializeRestService()
{
	const static char fname[] = "AppMeshDaemon::initializeRestService() ";

	auto config = Configuration::instance();

	if (!config->getRestEnabled())
	{
		LOG_INF << fname << "REST service is disabled, skipping initialization";
		return;
	}
	// TLS-at-gateway shape: an upstream LB/gateway/sidecar terminates TLS and
	// forwards plaintext on a trusted network. Plaintext is always explicit.
	const bool sslEnabled = config->getSslEnabled();
	if (!sslEnabled)
	{
		LOG_WAR << fname << "SSL is disabled: the REST/WebSocket listener accepts PLAINTEXT. This is only "
						 "for deployments where TLS terminates at an upstream gateway on a trusted network; keep "
						 "the listener bound to a private interface.";
	}
	const std::string homeDir = Utility::getHomeDir();
	const bool verifyClient = sslEnabled && Configuration::instance()->getSslVerifyClient();
	const auto cert = sslEnabled ? ClientSSLConfig::ResolveAbsolutePath(homeDir, Configuration::instance()->getSSLCertificateFile()) : std::string();  // Server certificate (PEM, include intermediates)
	const auto key = sslEnabled ? ClientSSLConfig::ResolveAbsolutePath(homeDir, Configuration::instance()->getSSLCertificateKeyFile()) : std::string(); // Private key
	const auto ca = verifyClient ? ClientSSLConfig::ResolveAbsolutePath(homeDir, Configuration::instance()->getSSLCaPath()) : std::string(); // CA file or directory

	if (sslEnabled)
	{
		// Initialize SSL for TCP server and client
		SSLHelper::initServerSSL(ACE_SSL_Context::instance(), cert, key, ca);
	}

	// Client SSL context for forwarding requests to other App Mesh nodes.
	const bool verifyServer = Configuration::instance()->getSslVerifyServer();
	const auto clientCA = verifyServer ? ClientSSLConfig::ResolveAbsolutePath(homeDir, Configuration::instance()->getSSLCaPath()) : std::string();
	if (!SSLHelper::initClientSSL(Global::getClientSSL(), "", "", clientCA, verifyServer))
	{
		LOG_WAR << fname << "Client SSL initialization failed";
	}

	// Start REST thread pool
	startWorkerThreadPool();

	// Setup acceptor. Port 0 means the TCP tier is disabled: an ephemeral
	// port would be bound instead (a random port nobody asked for).
	if (config->getTcpApiPort() > 0)
	{
		if (!sslEnabled)
		{
			// The custom TCP frame acceptor is ACE_SSL-based; this line has no
			// plaintext transport for it. Fail loud instead of silently serving
			// TLS while the REST listener went plaintext.
			throw std::runtime_error("REST.SSL.SSLEnabled=false does not support the custom TCP frame listener on this "
									 "platform tier; set TcpApiPort to 0 or re-enable SSL");
		}
		ACE_INET_Addr tcpAddr(config->getTcpApiPort(), config->getRestListenAddress().c_str());
		LOG_INF << fname << "Initializing TCP service on <" << tcpAddr.get_host_addr() << ":" << tcpAddr.get_port_number() << ">";

		m_acceptor = std::make_unique<TcpAcceptor>();

		constexpr int FLAG_ACE_NONBLOCK = 1; // None-blocking mode
		constexpr int FLAG_SO_REUSEADDR = 1;
		if (m_acceptor->open(tcpAddr, ACE_Reactor::instance(), FLAG_ACE_NONBLOCK, 1, FLAG_SO_REUSEADDR) == -1)
		{
			throw std::runtime_error("Failed to listen on port " + std::to_string(config->getTcpApiPort()) + " with error: " + last_error_msg());
		}

		// Avoid bash children inheriting the listen fd via fork(). Not every platform
		// implements the ACE flag path, so fall back to a plain fcntl before giving up.
		if (m_acceptor->acceptor().enable(ACE_CLOEXEC) == -1 &&
			::fcntl(m_acceptor->acceptor().get_handle(), F_SETFD, FD_CLOEXEC) == -1)
			LOG_WAR << fname << "Failed to set FD_CLOEXEC on listen socket: " << last_error_msg();

		// Setup client connection
		m_client = std::make_shared<SocketStreamPtr>(SocketStream::createConnection(tcpAddr));
		if (m_client->stream() && m_client->stream()->connected())
			LOG_INF << fname << "Test local TCP client connected successfully";
		else
			LOG_WAR << fname << "Test local TCP client connection to <" << tcpAddr.get_host_addr() << ":" << tcpAddr.get_port_number() << "> failed";
	}
	else
	{
		LOG_INF << fname << "TCP service is disabled (TcpApiPort is 0), skipping listener";
	}

	// Websocket service
	if (config->getWebSocketPort())
	{
		ACE_INET_Addr addr(config->getWebSocketPort(), config->getRestListenAddress().c_str());
		// 1 <IO> thread + shared <WORKER> threads
		constexpr int workerThreadNumber = 0; // Use shared thread pool
		if (sslEnabled)
			WebSocketService::instance()->initialize(addr, cert, key, ca);
		else
			WebSocketService::instance()->initializePlain(addr);
		WebSocketService::instance()->start(workerThreadNumber);
		LOG_INF << fname << "WebSocket service initialized on <" << addr.get_host_addr() << ":" << addr.get_port_number() << ">";
	}

	startAgentApplication();
	config->registerPrometheus();

	LOG_INF << fname << "REST service initialized";
}

void AppMeshDaemon::startWorkerThreadPool()
{
	const static char fname[] = "AppMeshDaemon::startWorkerThreadPool() ";

	auto config = Configuration::instance();
	const auto workerNum = config->getWorkerThreads();

	WORKER::instance()->activate(THR_NEW_LWP | THR_JOINABLE, workerNum);

	LOG_INF << fname << "Started " << workerNum << " threads for REST thread pool";
}

void AppMeshDaemon::startAgentApplication()
{
	const static char fname[] = "AppMeshDaemon::startAgentApplication() ";

	auto config = Configuration::instance();

	if (!config->isAppExist(SEPARATE_AGENT_APP_NAME))
	{
		LOG_INF << fname << "Starting agent application";

		// startRun hands the agent its pre-shared key through shared memory;
		// block until the agent has read it so startup fails fast on a broken handshake.
		const auto agent = config->addApp(config->getAgentAppJson(), false);
		agent->execute();
		if (!agent->waitProcessProofRead())
		{
			throw std::runtime_error("Failed to wait for PSK read from agent process");
		}
	}
	// Docker applications dial back through the agent's container service; surface a
	// broken channel at boot instead of the first container start's 407. Runs
	// for a freshly created agent and for one restored from the registry alike.
	DockerApiProcess::selfCheckDockerAgent();
}

void AppMeshDaemon::performHighAvailabilityRecovery()
{
	const static char fname[] = "AppMeshDaemon::performHighAvailabilityRecovery() ";

	LOG_INF << fname << "Starting high availability process recovery";

	auto config = Configuration::instance();
	auto snap = std::make_shared<Snapshot>();

	// Load snapshot
	try
	{
		if (!Utility::isFileExist(Snapshot::filePath()))
		{
			LOG_INF << fname << "No snapshot file, starting with an empty snapshot";
		}
		else
		{
			auto snapfile = Utility::readFileCpp(Snapshot::filePath());
			auto jsonData = snapfile.empty() ? std::string("{}") : std::move(snapfile);
			snap = Snapshot::FromJson(nlohmann::json::parse(jsonData));
			LOG_INF << fname << "Successfully loaded snapshot file";
		}
	}
	catch (const std::exception &ex)
	{
		LOG_ERR << fname << "Failed to recover from snapshot: " << ex.what();
		snap = std::make_shared<Snapshot>();
	}

	// Recover application processes
	LOG_INF << fname << "Recovering application processes";
	auto apps = config->getApps();

	for (const auto &app : apps)
	{
		if (snap && snap->m_apps.count(app->getName()))
		{
			const auto &appSnapshot = snap->m_apps.find(app->getName())->second;
			auto stat = os::status(appSnapshot.m_pid);

			if (stat && appSnapshot.m_startTime == std::chrono::system_clock::to_time_t(stat->get_starttime()))
			{
				LOG_INF << fname << "Attaching application <" << app->getName() << "> to existing process PID <" << appSnapshot.m_pid << ">";
				app->attach(appSnapshot.m_pid);
			}
		}
	}

	LOG_INF << fname << "High availability recovery completed";
}

void AppMeshDaemon::runMainLoop()
{
	const static char fname[] = "AppMeshDaemon::runMainLoop() ";

	// The runtime directory is the daemon's working directory.
	auto config = Configuration::instance();
	fs::current_path(config->getRuntimeDir());
	LOG_INF << fname << "Entered working directory: " << fs::current_path().string();

	int tcpErrorCounter = 0;
	// Health checks run on a resident worker that sleeps a fixed time between
	// rounds; each check spawns a process and must stay off this loop.
	HealthCheckTask::instance()->start();
	LOG_INF << fname << "Entering main application monitoring loop";

	while (!QuitHandler::instance()->shouldExit())
	{
		try
		{
			executeApplications();

			std::this_thread::sleep_for(std::chrono::seconds(config->getScheduleInterval()));

			// Exit if TCP connection fails too many times
			if (config->getRestEnabled() && !checkTcpConnection(tcpErrorCounter))
				break;

			// Deferred from the signal handler: the reload must run off it.
			Configuration::reloadOnSignal();

			PersistManager::instance()->persistSnapshot();

			// Refresh all process metrics once per completed scrape.
			if (config->prometheusEnabled())
			{
				const auto scrapeGeneration = RESTHANDLER::instance()->prometheusScrapeGeneration();
				if (scrapeGeneration != m_lastPrometheusScrape)
				{
					std::vector<pid_t> roots = {ACE_OS::getpid()};
					for (const auto &app : Configuration::instance()->getApps())
					{
						const auto pid = app->getpid();
						if (pid > 1)
							roots.push_back(pid);
					}
					m_ptree = os::processes(roots);
					m_ptreeReady = !m_ptree.empty();
					m_ptreeRefreshPending = true;
					RESTHANDLER::instance()->refreshPrometheusProcessMetrics(
						m_ptreeReady ? static_cast<void *>(&m_ptree) : nullptr);
					m_lastPrometheusScrape = scrapeGeneration;
				}
				else
				{
					m_ptreeReady = false;
					m_ptreeRefreshPending = false;
				}
			}
			else
			{
				m_ptreeReady = false;
				m_ptreeRefreshPending = false;
			}
		}
		catch (const std::exception &ex)
		{
			LOG_ERR << fname << "Exception in main loop: " << ex.what();
		}
	}

	LOG_INF << fname << "Exiting main monitoring loop";
}

void AppMeshDaemon::startStartupApplications()
{
	const static char fname[] = "AppMeshDaemon::startStartupApplications() ";
	const auto startupTimeout = std::chrono::seconds(120);
	const auto retryInterval = std::chrono::seconds(1);

	auto config = Configuration::instance();
	// Managed app commands use ../../script-style paths; runtime/ sits two
	// levels below the install root. Match the main scheduler's cwd.
	fs::current_path(config->getRuntimeDir());
	LOG_INF << fname << "Entered working directory: " << fs::current_path().string();

	auto apps = config->getApps();
	std::stable_sort(apps.begin(), apps.end(), [](const std::shared_ptr<Application> &left,
		const std::shared_ptr<Application> &right)
		{
			if (left->startupPhase() != right->startupPhase())
				return left->startupPhase() < right->startupPhase();
			return left->getName() < right->getName();
		});

	std::vector<int> startupPhases;
	for (const auto &app : apps)
	{
		if (!app || !app->isManaged() || !app->isEnabled() ||
			app->startupPhase() >= Application::DEFAULT_STARTUP_PHASE)
			continue;
		if (startupPhases.empty() || startupPhases.back() != app->startupPhase())
			startupPhases.push_back(app->startupPhase());
	}

	for (const int phase : startupPhases)
	{
		LOG_INF << fname << "Starting readiness phase <" << phase << ">";
		const auto deadline = std::chrono::steady_clock::now() + startupTimeout;
		while (!QuitHandler::instance()->shouldExit())
		{
			for (const auto &app : apps)
			{
				if (!app || !app->isManaged() || app->startupPhase() > phase)
					continue;
				try
				{
					app->execute(nullptr, false);
				}
				catch (const std::exception &ex)
				{
					LOG_ERR << fname << "Startup application <" << app->getName()
							<< "> execute failed: " << ex.what();
				}
			}

			HealthCheckTask::instance()->doHealthCheck();
			bool ready = true;
			std::string pending;
			for (const auto &app : apps)
			{
				if (!app || !app->isManaged() || !app->isEnabled() || app->startupPhase() > phase)
					continue;
				if (app->getpid() <= 1 || app->health() != 0)
				{
					ready = false;
					if (!pending.empty())
						pending += ", ";
					pending += app->getName();
				}
			}
			if (ready)
			{
				LOG_INF << fname << "Readiness phase <" << phase << "> completed";
				break;
			}
			if (std::chrono::steady_clock::now() >= deadline)
				throw std::runtime_error("startup readiness timed out for applications: " + pending);
			std::this_thread::sleep_for(retryInterval);
		}
		if (QuitHandler::instance()->shouldExit())
			throw std::runtime_error("shutdown requested during startup readiness");
	}
}

void AppMeshDaemon::prewarmAuthentication()
{
	const static char fname[] = "AppMeshDaemon::prewarmAuthentication() ";
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
	std::string lastError;
	while (!QuitHandler::instance()->shouldExit())
	{
		try
		{
			Security::instance()->prewarmAuthentication();
			LOG_INF << fname << "OIDC discovery and JWKS are ready";
			return;
		}
		catch (const std::exception &ex)
		{
			lastError = ex.what();
			if (std::chrono::steady_clock::now() >= deadline)
				break;
			LOG_WAR << fname << "OIDC discovery/JWKS not ready: " << lastError;
			std::this_thread::sleep_for(std::chrono::seconds(1));
		}
	}
	throw std::runtime_error("OIDC discovery/JWKS readiness failed: " + lastError);
}

bool AppMeshDaemon::checkTcpConnection(int &errorCounter)
{
	const static char fname[] = "AppMeshDaemon::checkTcpConnection() ";

	if (m_client && m_client->stream() && !m_client->stream()->connected())
	{
		LOG_WAR << fname << "Self-loopback TCP client reports disconnected (passive)";
	}
	(void)errorCounter;
	return true;
}

void AppMeshDaemon::executeApplications()
{
	const static char fname[] = "AppMeshDaemon::executeApplications() ";

	auto config = Configuration::instance();
	auto allApps = config->getApps();
	std::stable_sort(allApps.begin(), allApps.end(), [](const std::shared_ptr<Application> &left,
		const std::shared_ptr<Application> &right)
		{
			if (left->startupPhase() != right->startupPhase())
				return left->startupPhase() < right->startupPhase();
			return left->getName() < right->getName();
		});
	void *const processSnapshot = m_ptreeReady ? static_cast<void *>(&m_ptree) : nullptr;
	m_ptreeReady = false;
	const bool refreshMetrics = m_ptreeRefreshPending;
	m_ptreeRefreshPending = false;

	for (const auto &app : allApps)
	{
		if (!app->isManaged())
		{
			continue;
		}
		try
		{
			app->execute(processSnapshot, refreshMetrics);
		}
		catch (const std::exception &ex)
		{
			LOG_ERR << fname << "Application <" << app->getName() << "> execute failed: " << ex.what();
		}
		catch (...)
		{
			LOG_ERR << fname << "Application <" << app->getName() << "> execute failed with unknown error";
		}
	}
}

void AppMeshDaemon::performShutdown()
{
	const static char fname[] = "AppMeshDaemon::performShutdown() ";

	LOG_INF << fname << "Beginning shutdown sequence";

	QuitHandler::instance()->requestExit();
	stopManagedApplications();
	if (m_processReactor)
		m_processReactor->end_reactor_event_loop();

	// Drain the workers before the transports: a queued reply still holds a
	// session whose transport must stay alive until the reply is sent.
	cleanWorkerThreads();

	WebSocketService::instance()->stop();

	cleanupResources();

	LOG_INF << fname << "AppMesh daemon exited";

	spdlog::shutdown();
	ACE_OS::_exit(0);
	ACE::fini();
}

void AppMeshDaemon::stopManagedApplications()
{
	const static char fname[] = "AppMeshDaemon::stopManagedApplications() ";

	auto apps = Configuration::instance()->getApps();
	std::stable_sort(apps.begin(), apps.end(), [](const std::shared_ptr<Application> &left,
		const std::shared_ptr<Application> &right)
		{
			if (left->startupPhase() != right->startupPhase())
				return left->startupPhase() > right->startupPhase();
			return left->getName() > right->getName();
		});
	for (const auto &app : apps)
	{
		if (!app || !app->isManaged())
			continue;
		try
		{
			// destroy() is intentionally non-persistent here: package removal and
			// ordinary service restarts must not rewrite each App's enabled state.
			app->destroy();
			LOG_INF << fname << "Stopped application <" << app->getName() << ">";
		}
		catch (const std::exception &ex)
		{
			LOG_WAR << fname << "Failed to stop application <" << app->getName() << ">: " << ex.what();
		}
		catch (...)
		{
			LOG_WAR << fname << "Failed to stop application <" << app->getName() << ">";
		}
	}
}

void AppMeshDaemon::cleanWorkerThreads()
{
	const static char fname[] = "AppMeshDaemon::cleanWorkerThreads() ";

	WORKER::instance()->shutdown();
	WORKER::instance()->wait();
	LOG_INF << fname << "All threads joined";
}

void AppMeshDaemon::cleanupResources()
{
	const static char fname[] = "AppMeshDaemon::cleanupResources() ";

	try
	{
		// A refused unlink (root-owned install directory) is harmless: the lock, not the
		// file, decides whether a daemon runs.
		boost::system::error_code ignored;
		fs::remove(fs::path(Utility::getHomeDir()) / PID_FILE, ignored);
		LOG_INF << fname << "Resources cleaned up";
	}
	catch (const std::exception &ex)
	{
		LOG_WAR << fname << "Error during cleanup: " << ex.what();
	}
}

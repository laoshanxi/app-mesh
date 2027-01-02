#include "Application.h"

#include <algorithm>
#include <cctype>
#include <limits>
#include <list>
#include <optional>
#include <prometheus/counter.h>
#include <prometheus/gauge.h>
#include <sys/stat.h>
#include <utility>

#include "../../common/DateTime.h"
#include "../../common/DurationParse.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "../../common/os/chown.h"
#include "../../common/os/filesystem.h"
#include "../../common/os/linux.h"
#include "../../common/os/proc.h"
#include "../../common/os/user.h"
#include "../Configuration.h"
#include "../DailyLimitation.h"
#include "../ResourceLimitation.h"
#include "../process/AppProcess.h"
#include "../process/LandlockPolicy.h"
#include "../process/LinuxCgroup.h"
#if !defined(_WIN32)
#include "../process/DockerApiProcess.h"
#endif
#include "../DaemonContext.h"
#include "../rest/RestHandler.h"
#include "../rest/event/EventDispatcher.h"
#include "../security/HMACVerifier.h"
#include "../security/SecretProtector.h"
#include "../security/Security.h"
#include "AppTimer.h"

namespace
{
	constexpr int INVALID_RETURN_CODE = AppProcess::UNKNOWN_RETURN_CODE;
	// The current run already started this second; arm from the next one to avoid a same-second double computation.
	constexpr std::chrono::seconds PERIODIC_RESPAWN_GAP{1};

	// A removed workspace takes its Principal directory along when that is left empty.
	void removeWorkspaceTree(const std::string &path)
	{
		Utility::removeDir(path);
		std::error_code ec;
		fs::remove(fs::path(path).parent_path(), ec);
	}

	SandboxMode principalSandboxMode(const std::string &principalId, SandboxMode nodeDefault, bool &explicitMode)
	{
		explicitMode = false;
		try
		{
			if (const auto principal = Security::instance()->principal(principalId); !principal->sandboxMode().empty())
			{
				explicitMode = true;
				return parseSandboxMode(principal->sandboxMode(), nodeDefault);
			}
		}
		catch (const std::exception &)
		{
		}
		return nodeDefault;
	}

#if !defined(_WIN32)
	bool ownedBy(const std::string &path, uid_t uid)
	{
		struct stat st;
		return ::stat(path.c_str(), &st) == 0 && st.st_uid == uid;
	}

	// Quote one command-line token so it stays a single argv element through Utility::str2argv.
	std::string quoteShellToken(const std::string &value)
	{
		std::string out = "'";
		for (char c : value)
		{
			if (c == '\'')
				out += "'\\''";
			else
				out.push_back(c);
		}
		out.push_back('\'');
		return out;
	}
#endif

	struct DockerPortSpec
	{
		std::string hostIp;
		std::string hostPort;
		std::string containerPort;
	};

	DockerPortSpec parseDockerPortSpec(const std::string &spec)
	{
		const auto parts = Utility::splitString(spec, ":");
		if (parts.size() < 2 || parts.size() > 3)
			throw std::invalid_argument("docker_ports entry <" + spec +
										"> must be [hostIp:]hostPort:containerPort[/protocol]");
		DockerPortSpec parsed;
		if (parts.size() == 3)
			parsed.hostIp = parts[0];
		parsed.hostPort = parts[parts.size() - 2];
		parsed.containerPort = parts[parts.size() - 1];
		return parsed;
	}

	void validateDockerPortSpec(const std::string &spec)
	{
		const auto parsed = parseDockerPortSpec(spec);
		auto containerPort = parsed.containerPort;
		if (const auto slash = containerPort.find('/'); slash != std::string::npos)
		{
			const auto proto = containerPort.substr(slash + 1);
			containerPort.resize(slash);
			if (proto != "tcp" && proto != "udp" && proto != "sctp")
				throw std::invalid_argument("docker_ports entry <" + spec + "> has an unknown protocol <" + proto + ">");
		}
		if (!Utility::parsePort(parsed.hostPort) || !Utility::parsePort(containerPort))
			throw std::invalid_argument("docker_ports entry <" + spec + "> must carry numeric ports between 1 and 65535");
	}
}

	// Out-of-class definition: C++11 requires it when this static constexpr member is ODR-used below.
constexpr int Application::DEFAULT_STARTUP_PHASE;

struct Application::Runtime
{
	struct CompletionSubscription
	{
		RunCompletionSubscription id;
		std::string runId;
		RunCompletionCallback callback;
	};

	struct Run
	{
		enum class Phase
		{
			Starting,
			Running,
			StopRequested,
			Finalizing,
			Completed
		};
		enum class ScheduleIntent
		{
			Dormant,
			NeedsPlan,
			Armed
		};

		std::string id;
		Phase phase = Phase::Completed;
		pid_t pid = INVALID_PID;
		int returnCode = INVALID_RETURN_CODE;
		std::optional<std::chrono::system_clock::time_point> startTime;
		std::optional<std::chrono::system_clock::time_point> exitTime;
		std::optional<std::chrono::system_clock::time_point> nextLaunch;
		bool restartEvaluationPending = false;
		std::optional<std::string> startRejectedError;
		std::uint64_t lifecycleGeneration = 0;
		ScheduleIntent scheduleIntent = ScheduleIntent::NeedsPlan;
		// The mode this run was started with; the policy may change while it runs.
		SandboxMode sandbox = SandboxMode::Off;
	};

	template <typename Fn> void update(Fn &&fn)
	{
		std::lock_guard guard(runMutex);
		std::forward<Fn>(fn)(run);
	}

	Run load() const
	{
		std::lock_guard guard(runMutex);
		return run;
	}

	void requireSchedulePlan()
	{
		update(
			[](Run &state)
			{
				state.nextLaunch.reset();
				state.scheduleIntent = Run::ScheduleIntent::NeedsPlan;
			});
	}

	void suspendSchedule()
	{
		update(
			[](Run &state)
			{
				state.nextLaunch.reset();
				state.restartEvaluationPending = false;
				state.scheduleIntent = Run::ScheduleIntent::Dormant;
			});
	}

	bool needsSchedulePlan() const { return load().scheduleIntent == Run::ScheduleIntent::NeedsPlan; }

	void clearStartRejection()
	{
		update(
			[](Run &state)
			{
				state.startRejectedError.reset();
			});
	}

	bool consumeRestartEvaluation()
	{
		bool consumed = false;
		update(
			[&](Run &state)
			{
				if (state.restartEvaluationPending)
				{
					state.restartEvaluationPending = false;
					consumed = true;
				}
			});
		return consumed;
	}

	// Lock order: Application::m_process -> runMutex -> Application::m_task; lifecycleMutex precedes all of them.
	// Completion callbacks run after every lock is released.
	mutable std::mutex runMutex;
	Run run;
	RunCompletionSubscription nextCompletionSubscription{1};
	std::list<CompletionSubscription> completionCallbacks;
	std::mutex lifecycleMutex;
	std::uint64_t lifecycleGeneration = 1;
	RestartBackoff restartBackoff;
};

Application::Application(bool startHeld)
	: m_kind(Kind::Managed), m_namespace("default"), m_startupPhase(DEFAULT_STARTUP_PHASE), m_ownerPermission(0),
	  m_metadata(EMPTY_STR_JSON), m_shellApp(false), m_sessionLogin(false), m_stdoutCacheNum(0),
	  m_startTime(AppTimer::TIME_UNSET), m_endTime(std::chrono::system_clock::time_point::max()), m_startInterval(0),
	  m_bufferTime(0), m_scheduleKind(ScheduleKind::Continuous), m_regTime(std::chrono::system_clock::now()),
	  m_appId(Utility::shortID()), m_timerRemoveId(INVALID_TIMER_ID), m_health(false), m_status(STATUS::ENABLED),
	  m_runtime(std::make_unique<Runtime>()), m_metrics(std::make_shared<MetricsState>())
{
	const static char fname[] = "Application::Application() ";
	m_metrics->owner = this;
	LOG_DBG << fname << "Entered.";
	if (startHeld)
		m_runtime->suspendSchedule();
}

Application::~Application()
{
	const static char fname[] = "Application::~Application() ";
	LOG_DBG << fname << "Entered. Application: " << m_name;
	Utility::removeFile(m_stdoutFile);
}

const std::string &Application::getName() const { return m_name; }

pid_t Application::getpid() const { return m_runtime->load().pid; }

int Application::health() const { return 1 - m_health.load(); }

const std::string &Application::healthCheckCmd() const { return m_healthCheckCmd; }

const std::string &Application::getNamespace() const { return m_namespace; }

const std::string &Application::getNamespaceUid() const { return m_namespaceUid; }

void Application::setNamespaceUid(const std::string &uid) { m_namespaceUid = uid; }

const std::string &Application::getOwnerPrincipalId() const { return m_ownerPrincipalId; }

int Application::getOwnerPermission() const { return m_ownerPermission; }

SandboxMode Application::effectiveSandboxMode() const
{
	const auto config = Configuration::instance();
	if (!config || !config->sandboxEnabled() || !sandboxApplies())
		return SandboxMode::Off;
	const auto nodeDefault = parseSandboxMode(config->getSandboxMode(), SandboxMode::Off);
	bool explicitMode = false;
	auto mode = principalSandboxMode(m_ownerPrincipalId, nodeDefault, explicitMode);
	// An on-demand run executes the base application's definition: the stricter owner policy wins.
	if (!m_runBaseApp.empty())
	{
		if (const auto base = config->getApp(m_runBaseApp, false))
		{
			bool baseExplicit = false;
			mode = stricterSandboxMode(mode, principalSandboxMode(base->getOwnerPrincipalId(), nodeDefault, baseExplicit));
			explicitMode = explicitMode || baseExplicit;
		}
	}
	if (mode != SandboxMode::Off && !explicitMode)
	{
		// The node default degrades to off where the sandbox cannot apply (no Landlock, or a root
		// daemon without a non-root execution user); an explicit Principal mode still fails closed.
		const bool landlockMissing = LandlockPolicy::detectAbi() <= 0;
		bool execUserBlocksSandbox = false;
#if !defined(_WIN32)
		if (!landlockMissing && os::getUid() == 0)
		{
			const auto execUser = getExecUser();
			execUserBlocksSandbox = execUser.empty() || execUser == "root";
		}
#endif
		if (landlockMissing || execUserBlocksSandbox)
		{
			if (!m_sandboxDegradeWarned.exchange(true))
				LOG_WAR << "Application::effectiveSandboxMode() application <" << m_name << "> sandbox mode <"
						<< sandboxModeName(mode) << "> degrades to off: "
						<< (landlockMissing ? "Landlock is not available" : "root daemon has no non-root execution_user");
			return SandboxMode::Off;
		}
	}
	return mode;
}

bool Application::isPersistAble() const { return m_kind == Kind::Managed; }

bool Application::isManaged() const { return m_kind != Kind::OneShot; }

bool Application::isOneShot() const { return m_kind == Kind::OneShot; }

bool Application::isRecurring() const { return m_scheduleKind != ScheduleKind::Continuous; }

std::string Application::sandboxWorkdir() const
{
	// Run instances of one base application share a workspace named after the base.
	const auto &key = m_runBaseApp.empty() ? m_name : m_runBaseApp;
	return (fs::path(principalWorkspaceDir(m_ownerPrincipalId)) / key).string();
}

std::optional<int> Application::probeContainerHealth()
{
	const static char fname[] = "Application::probeContainerHealth() ";
	if (m_dockerImage.empty())
		return std::nullopt;
	std::shared_ptr<AppProcess> process;
	{
		auto lock = m_process.synchronize();
		process = *lock;
	}
	if (!process)
	{
		// No live run: a containerized app without one is not healthy, like the per-tick phase check for native apps.
		return 1;
	}
	// Pull in flight or a recovered run without its container: nothing to probe yet.
	if (process->containerId().empty())
		return std::nullopt;

	// An image HEALTHCHECK runs on Docker's own schedule: read the maintained verdict, never probe twice.
	if (auto verdict = process->containerHealthVerdict())
	{
		if (!m_healthCheckCmd.empty())
			LOG_INF << fname << "Application <" << m_name
					<< ">: image HEALTHCHECK takes precedence, health_check_cmd is not executed";
		return verdict;
	}
	// Nothing probes this container; leave health untouched.
	if (m_healthCheckCmd.empty())
		return std::nullopt;
	return process->execHealthProbe(m_healthCheckCmd);
}

std::shared_ptr<AppProcess> Application::startHealthCheck()
{
	// The health probe runs as the application's execution identity (exec user + working dir), sandboxed or not.
	auto proc = std::make_shared<AppProcess>(std::weak_ptr<Application>());
	SandboxSpec sandbox;
	sandbox.mode = effectiveSandboxMode();
	std::string user = getExecUser(), workDir = Utility::expandPathTokens(m_workdir), reason;
	std::map<std::string, std::string> envMap;
	if (sandbox.mode != SandboxMode::Off)
	{
		workDir = sandboxWorkdir();
		reason = createSandboxWorkspace(workDir);
		if (reason.empty())
			reason = prepareSandboxRun(sandbox, workDir, envMap);
	}
#if !defined(_WIN32)
	// Shell-interpreted probe (Docker HEALTHCHECK CMD-SHELL): the quoted raw string lands as one /bin/sh -c argument.
	const std::string probeCmd = "/bin/sh -c " + quoteShellToken(m_healthCheckCmd);
#else
	const std::string &probeCmd = m_healthCheckCmd;
#endif
	if (reason.empty())
	{
		proc->start(probeCmd, user, workDir, std::move(envMap), nullptr, "", EMPTY_STR_JSON, 0, false, sandbox);
	}
	else
	{
		LOG_WAR << "Application::startHealthCheck() probe of application <" << m_name << "> refused: " << reason;
		proc->setStartError(reason);
	}
	return proc;
}

bool Application::isEnabled() const { return (m_status.load() == STATUS::ENABLED); }

std::string Application::startRejectionError() const
{
	const auto run = m_runtime->load();
	return run.startRejectedError.value_or(std::string());
}

bool Application::isSystemProtected() const { return m_kind == Kind::System || m_kind == Kind::SystemAgent; }

int Application::startupPhase() const { return m_startupPhase; }

const std::vector<std::string> &Application::dependsOn() const { return m_dependsOn; }

void Application::health(bool newHealth)
{
	bool oldHealth = m_health.exchange(newHealth);
	if (oldHealth != newHealth)
	{
		Json::Value payload;
		payload["health"] = newHealth ? 0 : 1;
		payload["previous_health"] = oldHealth ? 0 : 1;
		if (auto *context = DaemonContext::instance())
			context->eventDispatcher().dispatch(m_name, AppEventType::HEALTH_CHANGE, payload, m_namespace,
												m_ownerPrincipalId, getOwnerPermission(), true);
	}
	syncStateMetrics();
}

void Application::setUnPersistable()
{
	m_kind = (m_name == SEPARATE_AGENT_APP_NAME) ? Kind::SystemAgent : Kind::OneShot;
	if (m_kind == Kind::OneShot)
		m_runtime->suspendSchedule();
}

void Application::FromJson(const std::shared_ptr<Application> &app, const Json::Value &jsonObj)
{
	const static char fname[] = "Application::FromJson() ";
	app->m_name = normalizeAppName(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_name));
	const bool fromRecover = HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_from_recover);
	const bool systemProtected = GET_JSON_BOOL_VALUE(jsonObj, JSON_KEY_APP_system) || app->m_name == SEPARATE_AGENT_APP_NAME;
	std::string requestedNamespace = "default";
	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_namespace))
	{
		const auto &namespaceValue = jsonObj[JSON_KEY_APP_namespace];
		if (!namespaceValue.isString())
			throw std::invalid_argument("application namespace must be a string");
		requestedNamespace = Utility::stdStringTrim(namespaceValue.asString());
	}
	if (systemProtected)
	{
		if (requestedNamespace.empty() || requestedNamespace == "default" || requestedNamespace == "system")
			app->m_namespace = "system";
		else
			throw std::invalid_argument("system application must use namespace system");
	}
	else
	{
		if (!isValidNamespaceName(requestedNamespace))
			throw std::invalid_argument("invalid application namespace: " + requestedNamespace);
		if (requestedNamespace == "system")
			throw std::invalid_argument("namespace system is reserved for system applications");
		app->m_namespace = std::move(requestedNamespace);
	}

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_owner))
		throw std::invalid_argument("legacy application owner cannot be mapped safely to an immutable OIDC Principal; "
									"provision the corresponding principal and replace owner with owner_principal_id");
	app->m_namespaceUid = GET_JSON_STR_VALUE(jsonObj, "namespace_uid");
	app->m_ownerPrincipalId = Utility::stdStringTrim(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_owner_principal_id));
	if (app->m_ownerPrincipalId.empty())
		throw std::invalid_argument("application owner_principal_id is required");
	// Engine-injected marker for on-demand run instances; REST validation (unknownApplicationFields) keeps clients from setting it.
	app->m_runBaseApp = GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_run_base);
	app->m_executionUser = Utility::stdStringTrim(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_execution_user));
#if !defined(_WIN32)
	// REST-supplied "root" skips AppProcess's uid resolution and runs as the daemon; the daemon-internal
	// osUser fallback inside getExecUser() is a different path and must keep working.
	if (!fromRecover && app->m_executionUser == "root")
		throw std::invalid_argument("exec_user <root> resolves to root (uid=0), which is not permitted");
#endif
	if (GET_JSON_BOOL_VALUE(jsonObj, JSON_KEY_APP_system))
	{
		app->m_kind = Kind::System;
		if (app->m_ownerPrincipalId != AuthorizationStore::systemPrincipalId())
			throw std::invalid_argument("system application must be owned by system:appmesh");
	}
	const auto startupPhase = GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_startup_phase);
	if (!startupPhase.empty())
	{
		static const std::map<std::string, int> phases = {
			{"auth-issuer", 20}, {"ingress", 30}, {"normal", DEFAULT_STARTUP_PHASE}};
		auto phase = phases.find(startupPhase);
		if (phase == phases.end())
			throw std::invalid_argument("invalid application startup_phase");
		app->m_startupPhase = phase->second;
	}
	// Share bits <other><group>: absent defaults to owner-only (11); 0 (everyone full access) must be requested explicitly.
	app->m_ownerPermissionExplicit = HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_permission);
	app->m_ownerPermission = app->m_ownerPermissionExplicit ? GET_JSON_INT_VALUE(jsonObj, JSON_KEY_APP_permission) : 11;
	if (app->m_ownerPermission < 0 || app->m_ownerPermission > 39 ||
		(app->m_ownerPermission != 0 && app->m_ownerPermission / 10 < 1))
	{
		// Out-of-range persisted values predate range checking; refusing them would block recovery,
		// and checkOwnerPermission() already denies non-owner access for them.
		if (!fromRecover)
		{
			throw std::invalid_argument("permission must be 0 or a two-digit value whose first digit is 1, 2 or 3");
		}
		LOG_WAR << fname << "Application <" << app->m_name << "> keeps legacy out-of-range permission <"
				<< app->m_ownerPermission << ">; non-owner access is denied until it is updated";
	}
	app->m_shellApp = GET_JSON_BOOL_VALUE(jsonObj, JSON_KEY_APP_shell);
	app->m_sessionLogin = GET_JSON_BOOL_VALUE(jsonObj, JSON_KEY_APP_session_login);

	if (jsonObj.isMember(JSON_KEY_APP_metadata))
	{
		app->m_metadata = jsonObj[JSON_KEY_APP_metadata];
		if (jsonObj[JSON_KEY_APP_metadata].isString())
		{
			try
			{
				auto metadataStr = jsonObj[JSON_KEY_APP_metadata].asString();
				app->m_metadata = JSON::parse(metadataStr);
			}
			catch (...)
			{
				// Not JSON: keep the raw string as metadata.
			}
		}
	}

	// stdin "pipe" keeps the daemon-side write end open for the input API; it replaces
	// launch-time metadata stdin and is unsupported for containers and on Windows.
	if (jsonObj.isMember(JSON_KEY_APP_stdin))
	{
		const auto stdinMode = GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_stdin);
		if (stdinMode.empty() || stdinMode == "none")
			app->m_stdinPipe = false;
		else if (stdinMode == JSON_KEY_APP_stdin_pipe)
		{
#if defined(_WIN32)
			throw std::invalid_argument("stdin pipe is not supported on this platform");
#else
			app->m_stdinPipe = true;
#endif
		}
		else
			throw std::invalid_argument("stdin must be \"none\" or \"pipe\"");
	}
	if (app->m_stdinPipe && app->m_metadata != EMPTY_STR_JSON)
		throw std::invalid_argument("stdin pipe cannot be combined with launch metadata (metadata feeds process stdin)");

	app->m_commandLine = Utility::stdStringTrim(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_command));
	app->m_description = Utility::stdStringTrim(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_description));

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_behavior))
	{
		app->behaviorInit(jsonObj[JSON_KEY_APP_behavior]);
	}

	if (app->m_commandLine.length() >= MAX_COMMAND_LINE_LENGTH)
	{
		throw std::invalid_argument("command line length should less than 2048");
	}

	app->m_healthCheckCmd = Utility::stdStringTrim(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_health_check_cmd));
	if (app->m_healthCheckCmd.length() >= MAX_COMMAND_LINE_LENGTH)
	{
		throw std::invalid_argument("health check length should less than 2048");
	}

	app->m_workdir = Utility::stdStringTrim(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_working_dir));

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_depends_on))
	{
		const auto &dependsOn = jsonObj[JSON_KEY_APP_depends_on];
		if (!dependsOn.isArray())
			throw std::invalid_argument("depends_on must be an array of application names");
		for (const auto &dep : dependsOn)
		{
			if (!dep.isString())
				throw std::invalid_argument("depends_on must be an array of application names");
			const auto depName = Utility::stdStringTrim(dep.asString());
			if (depName.empty())
				continue;
			if (depName == app->m_name)
				throw std::invalid_argument("depends_on must not reference the application itself");
			if (std::find(app->m_dependsOn.begin(), app->m_dependsOn.end(), depName) == app->m_dependsOn.end())
				app->m_dependsOn.push_back(depName);
		}
	}

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_enabled))
	{
		// Boolean is the documented wire form; numeric 1/0 stays accepted for persisted YAML and internal registrations.
		const auto &statusValue = jsonObj[JSON_KEY_APP_enabled];
		const int status = statusValue.isBool() ? (statusValue.asBool() ? 1 : 0) : statusValue.asInt();
		app->m_status.store(static_cast<STATUS>(status));
	}

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_resource_limit))
	{
		app->m_resourceLimit = ResourceLimitation::FromJson(jsonObj[JSON_KEY_APP_resource_limit], app->m_name);
	}

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_env))
	{
		auto envs = jsonObj[JSON_KEY_APP_env];
		for (const auto &envName : envs.getMemberNames())
		{
			if (!envs[envName].isString())
				throw std::invalid_argument(Utility::stringFormat(
					"env %s must be a string (quote bool/number-like values in YAML)", envName.c_str()));
			app->m_envMap[envName] = envs[envName].asString();
		}
	}

	const Json::Value *secretEnvs = nullptr;
	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_secret_env))
	{
		secretEnvs = &jsonObj[JSON_KEY_APP_secret_env];
	}
	if (secretEnvs)
	{
		for (const auto &envName : secretEnvs->getMemberNames())
		{
			const auto &envValue = (*secretEnvs)[envName];
			if (fromRecover)
			{
				if (!envValue.isString() || !Utility::startWith(envValue.asString(), "sp1:"))
				{
					throw std::invalid_argument(
						"persisted secret_env uses legacy per-user encryption and cannot be migrated safely "
						"without the former credential material; re-register the secured value through "
						"an authenticated application update");
				}
				const std::string context = app->m_name + '\0' + envName;
				try
				{
					app->m_secEnvMap[envName] = SecretProtector::instance().unprotect(envValue.asString(), context);
				}
				catch (const std::exception &)
				{
					throw std::invalid_argument("persisted secret_env could not be authenticated; restore the original "
												"SecretProtector master key before starting App Mesh");
				}
			}
			else
			{
				// Registration (UI/REST) sends plaintext; only recovered files carry encrypted values.
				app->m_secEnvMap[envName] = envValue.asString();
			}
		}
	}

	app->m_dockerImage = GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_docker_image);
	if (app->m_stdinPipe && !app->m_dockerImage.empty())
		throw std::invalid_argument("stdin pipe is not supported for container applications");

	// First-class container wiring, compiled into the Docker create request at launch
	// (compileDockerContainerFields); metadata stays the full Docker API passthrough.
	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_docker_ports))
	{
		const auto &ports = jsonObj[JSON_KEY_APP_docker_ports];
		if (!ports.isArray())
			throw std::invalid_argument(std::string(JSON_KEY_APP_docker_ports) +
										" must be an array of \"[hostIp:]hostPort:containerPort[/protocol]\" entries");
		for (const auto &spec : ports)
		{
			if (!spec.isString())
				throw std::invalid_argument(std::string(JSON_KEY_APP_docker_ports) + " entries must be strings");
			validateDockerPortSpec(spec.asString());
			app->m_dockerPorts.push_back(spec.asString());
		}
	}
	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_docker_volumes))
	{
		const auto &volumes = jsonObj[JSON_KEY_APP_docker_volumes];
		if (!volumes.isArray())
			throw std::invalid_argument(std::string(JSON_KEY_APP_docker_volumes) + " must be an array of bind strings");
		app->m_dockerVolumes = JSON::readStringArray<std::vector<std::string>>(volumes, JSON_KEY_APP_docker_volumes);
	}
	app->m_dockerNetwork = Utility::stdStringTrim(GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_docker_network));
	// Docker network name: alnum lead-in, then [alnum._-]; recovery skips the check for legacy persisted values.
	if (!fromRecover && !app->m_dockerNetwork.empty() &&
		(app->m_dockerNetwork.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") !=
			 std::string::npos ||
		 !std::isalnum(static_cast<unsigned char>(app->m_dockerNetwork[0]))))
	{
		throw std::invalid_argument("docker_network " + app->m_dockerNetwork + " is not a valid network name");
	}
	// The container wiring fields only take effect with docker_image and were silently dropped without it;
	// legacy persisted definitions may still carry them, so only registration rejects.
	if (!fromRecover && app->m_dockerImage.empty())
	{
		const char *dockerOnlyField = nullptr;
		if (!app->m_dockerPorts.empty())
			dockerOnlyField = JSON_KEY_APP_docker_ports;
		else if (!app->m_dockerVolumes.empty())
			dockerOnlyField = JSON_KEY_APP_docker_volumes;
		else if (!app->m_dockerNetwork.empty())
			dockerOnlyField = JSON_KEY_APP_docker_network;
		if (dockerOnlyField != nullptr)
			throw std::invalid_argument(std::string(dockerOnlyField) + " requires docker_image");
	}

	if (app->m_dockerImage.empty() && app->m_commandLine.empty())
	{
		throw std::invalid_argument("command is required unless docker_image is set");
	}

	if (!app->m_dockerImage.empty())
	{
		if (app->m_name.empty() || !std::isalnum(static_cast<unsigned char>(app->m_name[0])))
			throw std::invalid_argument("a Docker application name must start with a letter or digit "
										"(Docker container name rules)");
		// Refuse at registration on a node that cannot run containers, instead of an endless
		// retry backoff; recovery keeps retrying because the endpoint may appear after a restart.
		if (!fromRecover)
		{
#if !defined(_WIN32)
			if (const auto unavailable = dockerUnavailableReason(); !unavailable.empty())
				throw std::invalid_argument(unavailable);
#else
			throw std::invalid_argument("Docker applications are not supported on Windows");
#endif
		}
	}
	// Local process limits need cgroup delegation or they would silently run unlimited; Docker apps
	// enforce limits through the engine and are exempt.
	else if (!fromRecover && app->m_resourceLimit && !LinuxCgroup::isApplicationLimitEnforceable() &&
			 (app->m_resourceLimit->m_memoryMb > 0 || app->m_resourceLimit->m_memoryVirtSpecified ||
			  app->m_resourceLimit->m_cpuShares > 0 || app->m_resourceLimit->m_cpuCores > 0))
	{
		throw std::invalid_argument("resource_limit requires cgroup delegation, which is unavailable on this daemon "
									"(see the startup log); register the application without memory/cpu limits");
	}

	// Epoch fields reject non-integer input with a message naming the field; raw jsoncpp errors do not.
	const auto epochSeconds = [&jsonObj](const char *key) -> int64_t
	{
		try
		{
			return GET_JSON_INT64_VALUE(jsonObj, key);
		}
		catch (const std::exception &)
		{
			throw std::invalid_argument(std::string(key) + " must be an epoch timestamp in seconds");
		}
	};

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_start_time))
	{
		// 0 means "no window start": clients like the web UI always send the field, and epoch 1970 would look expired.
		const auto startTime = epochSeconds(JSON_KEY_APP_start_time);
		if (startTime > 0)
			app->m_startTime = std::chrono::system_clock::from_time_t(startTime);
	}
	else if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_interval) || HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_cron_schedule))
	{
		app->m_startTime = std::chrono::system_clock::now() + std::chrono::seconds(1);
	}

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_end_time))
	{
		const auto endTime = epochSeconds(JSON_KEY_APP_end_time);
		if (endTime > 0)
			app->m_endTime = std::chrono::system_clock::from_time_t(endTime);
	}

	if (app->m_endTime.time_since_epoch().count())
	{
		if (app->m_startTime >= app->m_endTime)
		{
			throw std::invalid_argument("end_time should greater than the start_time");
		}
		// A window that already closed would leave the app enabled but forever unscheduled with no explanation.
		if (!fromRecover && app->m_endTime <= std::chrono::system_clock::now())
		{
			throw std::invalid_argument(
				Utility::stringFormat("end_time has passed (%s)", DateTime::formatLocalTime(app->m_endTime).c_str()));
		}
	}

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_daily_limitation))
	{
		app->m_dailyLimit = DailyLimitation::FromJson(jsonObj[JSON_KEY_APP_daily_limitation]);
	}

	// register_time is server-owned: consumed only from recovery, never from REST input.
	if (fromRecover && HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_register_time))
	{
		app->m_regTime = std::chrono::system_clock::from_time_t(GET_JSON_INT64_VALUE(jsonObj, JSON_KEY_APP_register_time));
	}

	DurationParse duration;
	app->m_bufferTimeValue = GET_JSON_STR_INT_TEXT(jsonObj, JSON_KEY_APP_stop_grace_period);
	app->m_bufferTime = duration.parse(app->m_bufferTimeValue);
	if (app->m_bufferTime < 0)
	{
		// Legacy releases persisted negative grace periods: clamp on recovery, reject on registration.
		if (!fromRecover)
			throw std::invalid_argument("stop_grace_period must not be negative: " + app->m_bufferTimeValue);
		LOG_WAR << fname << "Negative stop_grace_period <" << app->m_bufferTimeValue << "> for application <" << app->m_name
				<< ">, clamped to 0";
		app->m_bufferTime = 0;
	}

	const bool hasInterval = HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_interval);
	const bool hasCronSchedule = HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_cron_schedule);
	std::string intervalValue = hasInterval ? GET_JSON_STR_INT_TEXT(jsonObj, JSON_KEY_APP_interval) : std::string();
	std::string cronScheduleValue =
		hasCronSchedule ? GET_JSON_STR_INT_TEXT(jsonObj, JSON_KEY_APP_cron_schedule) : std::string();
	if (hasInterval && hasCronSchedule)
	{
		throw std::invalid_argument("interval and cron_schedule are mutually exclusive");
	}

	if (!cronScheduleValue.empty())
	{
		app->m_scheduleKind = ScheduleKind::Cron;
		app->m_startIntervalValue = std::move(cronScheduleValue);
		app->m_timer = std::make_shared<AppTimerCron>(app->m_startTime, app->m_endTime, app->m_dailyLimit,
													  app->m_startIntervalValue, app->m_startInterval);
		// Result discarded: this call only validates the cron expression.
		app->m_timer->nextTime();
	}
	else if (!intervalValue.empty())
	{
		app->m_scheduleKind = ScheduleKind::Interval;
		app->m_startIntervalValue = std::move(intervalValue);
		app->m_startInterval = duration.parse(app->m_startIntervalValue);
		if (app->m_startInterval <= 0)
		{
			// A non-positive interval silently re-schedules far in the future; reject it at registration.
			if (!fromRecover)
			{
				throw std::invalid_argument("interval must be a positive duration: " + app->m_startIntervalValue);
			}
			LOG_WAR << fname << "Invalid start interval <" << app->m_startIntervalValue << "> for application <"
					<< app->m_name << ">, falling back to default";
			app->m_startInterval = DEFAULT_START_INTERVAL_SECONDS;
		}
		app->m_timer =
			std::make_shared<AppTimerPeriod>(app->m_startTime, app->m_endTime, app->m_dailyLimit, app->m_startInterval);
	}
	else
	{
		app->m_scheduleKind = ScheduleKind::Continuous;
		app->m_timer = std::make_shared<AppTimer>(app->m_startTime, app->m_endTime, app->m_dailyLimit);
	}

	if (!fromRecover && !app->m_workdir.empty() && app->effectiveSandboxMode() != SandboxMode::Off)
		throw std::invalid_argument(
			"working_dir must be empty for a sandboxed application; drop working_dir or set the sandbox "
			"mode of its owner to off");
	// A missing directory would otherwise start the process in the default share directory.
	if (!fromRecover && !app->m_workdir.empty() && app->effectiveSandboxMode() == SandboxMode::Off &&
		GET_JSON_STR_VALUE(jsonObj, JSON_KEY_APP_docker_image).empty())
	{
		const auto resolvedWorkDir = Utility::expandPathTokens(app->m_workdir);
		std::error_code directoryError;
		const auto isDirectory = fs::is_directory(resolvedWorkDir, directoryError);
		// A path the daemon cannot inspect may belong to another execution user: only certain-missing paths reject.
		const auto knownMissing = !directoryError || directoryError == std::errc::no_such_file_or_directory ||
								  directoryError == std::errc::not_a_directory;
		if (!isDirectory && knownMissing)
			throw std::invalid_argument("working_dir is not an existing directory: " + app->m_workdir);
	}
	// A non-shell command is tokenized only at start; reject an unparsable one before it is persisted.
	if (!fromRecover && !app->m_shellApp)
		Utility::str2argv(app->m_commandLine);

	// Own the stdout files only after every validation passed: a rejected candidate's destructor
	// would otherwise sweep the live application's output history.
	int stdoutCacheNum = GET_JSON_INT_VALUE(jsonObj, JSON_KEY_APP_stdout_backup_count);
	if (stdoutCacheNum < 0)
	{
		// Legacy releases persisted negative backup counts: clamp on recovery, reject on registration.
		if (!fromRecover)
			throw std::invalid_argument("stdout_backup_count must not be negative");
		LOG_WAR << fname << "Negative stdout_backup_count <" << stdoutCacheNum << "> for application <" << app->m_name
				<< ">, clamped to 0";
		stdoutCacheNum = 0;
	}
	// A containerized app's cold image pull is its own run (starts=2): two slots keep the pull progress readable at stdout[1].
	if (!app->m_dockerImage.empty() && stdoutCacheNum < 2)
		stdoutCacheNum = 2;
	const auto restartsOnAnyExit =
		app->m_exitEvent == AppBehavior::Action::RESTART ||
		std::any_of(
			app->m_exitCodeEvent.begin(), app->m_exitCodeEvent.end(),
			[](const std::pair<const int, AppBehavior::Action> &action)
			{ return action.second == AppBehavior::Action::RESTART || action.second == AppBehavior::Action::KEEPALIVE; });
	const auto startsAgain = restartsOnAnyExit || app->m_exitEvent == AppBehavior::Action::KEEPALIVE ||
							 app->m_scheduleKind != ScheduleKind::Continuous;
	// Anything that starts again after an exit needs one backup slot so the next
	// spawn's truncating open leaves the previous run's output readable.
	if (startsAgain && stdoutCacheNum < 1)
		stdoutCacheNum = 1;
	const static auto outputDir = (fs::path(Configuration::instance()->getRuntimeDir()) / "stdout");
	app->m_stdoutFile = (outputDir / Utility::stringFormat("appmesh.%s.out", app->m_name.c_str())).string();
	app->m_stdoutCacheNum = stdoutCacheNum;
	app->m_stdoutFileQueue = std::make_shared<LogFileQueue>(app->m_stdoutFile, app->m_stdoutCacheNum);

	if (HAS_JSON_FIELD(jsonObj, JSON_KEY_APP_pid))
	{
		app->attach(GET_JSON_INT_VALUE(jsonObj, JSON_KEY_APP_pid));
	}
}

Json::Value Application::AsJson(bool returnRuntimeInfo, void *ptree)
{
	const static char fname[] = "Application::AsJson() ";

	Json::Value result = Json::Value(Json::objectValue);

	LOG_DBG << fname << "Application: " << m_name;
	result[JSON_KEY_APP_name] = std::string(m_name);
	result[JSON_KEY_APP_namespace] = m_namespace.empty() ? std::string("default") : m_namespace;
	if (!m_namespaceUid.empty())
		result["namespace_uid"] = m_namespaceUid;
	if (!m_ownerPrincipalId.empty())
	{
		result[JSON_KEY_APP_owner_principal_id] = m_ownerPrincipalId;
	}
	if (!m_executionUser.empty())
	{
		result[JSON_KEY_APP_execution_user] = m_executionUser;
	}
	if (m_kind == Kind::System)
		result[JSON_KEY_APP_system] = true;
	static const std::map<int, std::string> phaseNames = {
		{20, "auth-issuer"}, {30, "ingress"}, {DEFAULT_STARTUP_PHASE, "normal"}};
	if (auto phaseName = phaseNames.find(m_startupPhase);
		phaseName != phaseNames.end() && m_startupPhase != DEFAULT_STARTUP_PHASE)
		result[JSON_KEY_APP_startup_phase] = phaseName->second;
	if (m_ownerPermissionExplicit || m_ownerPermission != 0)
	{
		result[JSON_KEY_APP_permission] = (m_ownerPermission);
	}
	if (m_shellApp)
	{
		result[JSON_KEY_APP_shell] = (m_shellApp);
	}
	if (m_sessionLogin)
	{
		result[JSON_KEY_APP_session_login] = (m_sessionLogin);
	}
	if (m_metadata != EMPTY_STR_JSON)
	{
		result[JSON_KEY_APP_metadata] = m_metadata;
	}
	if (m_stdinPipe)
	{
		result[JSON_KEY_APP_stdin] = JSON_KEY_APP_stdin_pipe;
	}
	if (!m_commandLine.empty())
	{
		result[(JSON_KEY_APP_command)] = std::string(m_commandLine);
	}
	if (!m_description.empty())
	{
		result[(JSON_KEY_APP_description)] = std::string(m_description);
	}
	if (m_stdoutCacheNum)
	{
		result[JSON_KEY_APP_stdout_backup_count] = (m_stdoutCacheNum);
	}
	if (!m_healthCheckCmd.empty())
	{
		result[(JSON_KEY_APP_health_check_cmd)] = std::string(m_healthCheckCmd);
	}
	if (!m_workdir.empty())
	{
		result[JSON_KEY_APP_working_dir] = std::string(m_workdir);
	}
	if (!m_dependsOn.empty())
	{
		Json::Value dependencies(Json::arrayValue);
		for (const auto &dependency : m_dependsOn)
			dependencies.append(dependency);
		result[JSON_KEY_APP_depends_on] = dependencies;
	}
	result[JSON_KEY_APP_enabled] = isEnabled();
	if (m_resourceLimit)
	{
		result[JSON_KEY_APP_resource_limit] = m_resourceLimit->AsJson();
	}
	if (m_envMap.size())
	{
		Json::Value envs = Json::Value(Json::objectValue);
		for (const auto &[name, value] : m_envMap)
		{
			envs[name] = std::string(value);
		}
		result[JSON_KEY_APP_env] = std::move(envs);
	}
	if (m_secEnvMap.size() && !returnRuntimeInfo)
	{
		Json::Value envs = Json::Value(Json::objectValue);
		for (const auto &[name, value] : m_secEnvMap)
		{
			const std::string context = m_name + '\0' + name;
			envs[name] = SecretProtector::instance().protect(value, context);
		}
		result[JSON_KEY_APP_secret_env] = std::move(envs);
	}
	if (!m_dockerImage.empty())
	{
		result[JSON_KEY_APP_docker_image] = std::string(m_dockerImage);
		if (!m_dockerPorts.empty())
		{
			auto ports = Json::Value(Json::arrayValue);
			for (const auto &spec : m_dockerPorts)
				ports.append(spec);
			result[JSON_KEY_APP_docker_ports] = std::move(ports);
		}
		if (!m_dockerVolumes.empty())
		{
			auto volumes = Json::Value(Json::arrayValue);
			for (const auto &bind : m_dockerVolumes)
				volumes.append(bind);
			result[JSON_KEY_APP_docker_volumes] = std::move(volumes);
		}
		if (!m_dockerNetwork.empty())
			result[JSON_KEY_APP_docker_network] = std::string(m_dockerNetwork);
	}
	if (m_startTime.time_since_epoch().count() && m_startTime != std::chrono::system_clock::time_point::min())
	{
		result[JSON_KEY_APP_start_time] =
			(std::chrono::duration_cast<std::chrono::seconds>(m_startTime.time_since_epoch()).count());
	}
	if (m_endTime.time_since_epoch().count() && m_endTime != std::chrono::system_clock::time_point::max())
	{
		result[JSON_KEY_APP_end_time] =
			(std::chrono::duration_cast<std::chrono::seconds>(m_endTime.time_since_epoch()).count());
	}
	if (m_dailyLimit)
	{
		result[JSON_KEY_APP_daily_limitation] = m_dailyLimit->AsJson();
	}
	result[JSON_KEY_APP_register_time] =
		(std::chrono::duration_cast<std::chrono::seconds>(m_regTime.time_since_epoch()).count());
	result[JSON_KEY_APP_behavior] = this->behaviorAsJson();
	if (m_bufferTime)
	{
		result[JSON_KEY_APP_stop_grace_period] = std::string(m_bufferTimeValue);
	}
	if (!m_startIntervalValue.empty())
	{
		if (m_scheduleKind == ScheduleKind::Cron)
		{
			result[JSON_KEY_APP_cron_schedule] = std::string(m_startIntervalValue);
		}
		else
		{
			result[JSON_KEY_APP_interval] = std::string(m_startIntervalValue);
		}
	}

	if (returnRuntimeInfo)
	{
		// Sample starts first so a response cannot combine a new count with the previous run's PID.
		unsigned long long starts = 0;
		{
			const auto metrics = m_metrics;
			std::lock_guard guard(metrics->mutex);
			starts = metrics->starts;
		}
		auto run = m_runtime->load();
		auto process = m_process.get();
		if (run.returnCode != INVALID_RETURN_CODE)
		{
			result[JSON_KEY_APP_return_code] = run.returnCode;
		}
		if (process && process->running())
		{
			auto status = m_task.taskStatus();
			result[JSON_KEY_APP_task_id] = std::get<0>(status);
			result[JSON_KEY_APP_task_status] = std::get<1>(status);
			// Spawn races the run-state store: the process can run before r.pid is
			// published (still INVALID_PID from the previous exit). Omit pid until valid.
			if (run.pid != INVALID_PID)
			{
				result[JSON_KEY_APP_pid] = run.pid;
				result[JSON_KEY_APP_pid_user] =
					os::getUsernameByUid(os::getProcessUid(run.pid).value_or(static_cast<uid_t>(-1)));
			}

			auto usage = process->getProcessDetails(ptree);
			if (std::get<0>(usage))
			{
				result[JSON_KEY_APP_memory] = (std::get<1>(usage));
				result[JSON_KEY_APP_cpu] = (std::get<2>(usage));
				result[JSON_KEY_APP_fd] = (std::get<3>(usage));
				result[JSON_KEY_APP_pstree] = std::string(std::get<4>(usage));
				if (m_shellAppFile)
				{
					auto leafProcessUser =
						os::getUsernameByUid(os::getProcessUid(std::get<5>(usage)).value_or(static_cast<uid_t>(-1)));
					if (!leafProcessUser.empty())
					{
						result[JSON_KEY_APP_pid_user] = leafProcessUser;
					}
				}
			}
		}
		auto startTime = run.startTime;
		if (startTime && std::chrono::time_point_cast<std::chrono::hours>(*startTime).time_since_epoch().count() > 24)
		{
			result[JSON_KEY_APP_last_start] =
				std::chrono::duration_cast<std::chrono::seconds>((*startTime).time_since_epoch()).count();
		}
		auto exitTime = run.exitTime;
		if (exitTime && std::chrono::time_point_cast<std::chrono::hours>(*exitTime).time_since_epoch().count() > 24)
		{
			result[JSON_KEY_APP_last_exit] =
				std::chrono::duration_cast<std::chrono::seconds>((*exitTime).time_since_epoch()).count();
		}
		const auto containerId = process ? process->containerId() : std::string();
		if (!containerId.empty())
		{
			result[JSON_KEY_APP_container_id] = containerId;
		}
		if (sandboxApplies())
		{
			// A running run reports the mode it started with; the policy may have changed meanwhile.
			const auto sandboxMode = process && process->running() ? run.sandbox : effectiveSandboxMode();
			result[JSON_KEY_APP_sandbox_mode] = sandboxModeName(sandboxMode);
			if (sandboxMode != SandboxMode::Off)
			{
				result[JSON_KEY_APP_sandbox_workdir] = sandboxWorkdir();
			}
		}
		else if (containerWorkspaceApplies())
		{
			result[JSON_KEY_APP_sandbox_workdir] = sandboxWorkdir();
		}
		result[JSON_KEY_APP_health] = (this->health());
		if (m_stdoutFileQueue->size())
		{
			result[JSON_KEY_APP_stdout_file_count] = (m_stdoutFileQueue->size());
		}
		// Diagnoses silently-empty output: 0 pumped bytes means the child's stdout never reached
		// the daemon; >0 with an empty output file means disk loss.
		const auto dispatched = m_lastStdoutDispatchedBytes.load(std::memory_order_acquire);
		if (dispatched >= 0)
		{
			result[JSON_KEY_APP_stdout_dispatched_bytes] = static_cast<Json::Int64>(dispatched);
		}
		auto err = getLastError();
		if (!err.empty())
		{
			result[JSON_KEY_APP_last_error] = std::move(err);
		}
		const auto waitingFor = this->waitingFor();
		if (!waitingFor.empty())
			result[JSON_KEY_APP_waiting_for] = JSON::toJsonArray(waitingFor);
		result[JSON_KEY_APP_starts] = static_cast<Json::Int64>(starts);
		auto nextLaunch = run.nextLaunch;
		if (nextLaunch)
		{
			result[JSON_KEY_APP_next_start_time] =
				std::chrono::duration_cast<std::chrono::seconds>((*nextLaunch).time_since_epoch()).count();
		}
	}

	Utility::addExtraAppTimeReferStr(result);
	return result;
}

void Application::save()
{
	const static char fname[] = "Application::save() ";

	if (!this->isPersistAble())
		return;

	std::lock_guard guard(m_saveMutex);
	const auto appPath = getYamlPath();
	uint16_t mode = 0644;
#if !defined(_WIN32)
	if (Utility::isFileExist(appPath))
	{
		if (auto fileInfo = os::fileStat(appPath); fileInfo && std::get<0>(*fileInfo) >= 0)
			mode = static_cast<uint16_t>(std::get<0>(*fileInfo));
	}
#endif
	const auto content = Utility::jsonToYaml(AsJson(false)) + "\n";
	const auto tempPath = os::createTmpFile(appPath, content, mode);
	if (tempPath.empty())
	{
		LOG_ERR << fname << "Failed to create a temporary file for application <" << m_name << ">";
		throw std::invalid_argument("failed to save application, please check your app name or folder permission");
	}
	std::error_code renameError;
	fs::rename(tempPath, appPath, renameError);
	if (renameError)
	{
		const auto error = renameError.message();
		Utility::removeFile(tempPath);
		LOG_ERR << fname << "Failed to save application <" << m_name << "> to file <" << appPath << ">, error: " << error;
		throw std::invalid_argument("failed to save application, please check your app name or folder permission");
	}
	LOG_INF << fname << "Saved application <" << m_name << "> to file <" << appPath << ">";
}

void Application::remove() { removeOwnedYamlFile(getYamlPath()); }

void Application::releaseStdoutFiles()
{
	m_stdoutFileQueue->detachFiles();
	m_stdoutFile.clear();
}

void Application::removeScratchWorkspace()
{
	// The scratch workspace of an anonymous run goes with the run; a run instance's
	// shared workspace (named after its base app) stays.
	if (isOneShot() && m_runBaseApp.empty() && m_sandboxWorkspaceCreated.load())
		removeWorkspaceTree(sandboxWorkdir());
}

void Application::removeDefinitionWorkspaces()
{
	// A deleted definition takes every workspace named after it, including those of its on-demand
	// run instances, which live under the calling Principals.
	if (!isPersistAble() || !m_runBaseApp.empty())
		return;
	const auto workspaces = fs::path(Configuration::instance()->getWorkDir()) / APPMESH_WORKSPACES_DIR;
	std::error_code ec;
	for (fs::directory_iterator it(workspaces, fs::directory_options::skip_permission_denied, ec), end; !ec && it != end;
		 it.increment(ec))
	{
		removeWorkspaceTree((it->path() / m_name).string());
	}
}

void Application::removePrincipalWorkspaces(const std::string &principalId)
{
	Utility::removeDir(principalWorkspaceDir(principalId));
}

void Application::dump()
{
	const static char fname[] = "Application::dump() ";

	LOG_DBG << fname << "m_name:" << m_name;
	LOG_DBG << fname << "m_commandLine:" << m_commandLine;
	LOG_DBG << fname << "m_description:" << m_description;
	LOG_DBG << fname << "m_metadata:" << m_metadata;
	LOG_DBG << fname << "m_shellApp:" << m_shellApp;
	LOG_DBG << fname << "m_sessionLogin:" << m_sessionLogin;
	LOG_DBG << fname << "behavior:" << JSON::dump(behaviorAsJson());
	LOG_DBG << fname << "m_workdir:" << m_workdir;
	LOG_DBG << fname << "m_ownerPrincipalId:" << m_ownerPrincipalId;
	LOG_DBG << fname << "m_executionUser:" << m_executionUser;
	LOG_DBG << fname << "m_permission:" << m_ownerPermission;
	LOG_DBG << fname << "m_status:" << (int)m_status.load();
	const auto dumpPid = m_runtime->load().pid;
	if (dumpPid != INVALID_PID)
	{
		LOG_DBG << fname << "m_pid:" << dumpPid;
	}
	LOG_DBG << fname << "m_startTimeValue:" << DateTime::formatLocalTime(m_startTime);
	LOG_DBG << fname << "m_endTimeValue:" << DateTime::formatLocalTime(m_endTime);
	LOG_DBG << fname << "m_regTime:" << DateTime::formatLocalTime(m_regTime);
	LOG_DBG << fname << "m_dockerImage:" << m_dockerImage;
	LOG_DBG << fname << "m_stdoutFile:" << m_stdoutFile;
	{
		const auto metrics = m_metrics;
		std::lock_guard guard(metrics->mutex);
		LOG_DBG << fname << "m_starts:" << metrics->starts;
	}
	LOG_DBG << fname << "m_lastError:" << getLastError();
	LOG_DBG << fname << "m_startInterval:" << m_startInterval;
	LOG_DBG << fname << "m_bufferTime:" << m_bufferTime;

	auto nextLaunchTime = m_runtime->load().nextLaunch;
	if (nextLaunchTime)
	{
		LOG_DBG << fname << "nextLaunch:" << DateTime::formatLocalTime(*nextLaunchTime);
	}
	if (m_dailyLimit)
	{
		m_dailyLimit->dump();
	}
	if (m_resourceLimit)
	{
		m_resourceLimit->dump();
	}
}

bool Application::available(const std::chrono::system_clock::time_point &now)
{
	if (m_endTime != AppTimer::TIME_UNSET && m_endTime != std::chrono::system_clock::time_point::max() && now >= m_endTime)
	{
		return false;
	}
	return isEnabled();
}

bool Application::attach(int pid)
{
	const static char fname[] = "Application::attach() ";

	if (pid <= 1)
	{
		return false;
	}

	const auto attachWorkdir = effectiveWorkdir();
	std::shared_ptr<AppProcess> attached;
	std::shared_ptr<AppProcess> previous;
	{
		auto processLock = m_process.synchronize();
		// Idempotent: re-attaching the pid we already hold alive must not kill it.
		if ((*processLock) && (*processLock)->getpid() == pid && (*processLock)->running())
		{
			return true;
		}
		previous = std::move(*processLock);
		(*processLock) = createProcess(m_dockerImage, m_name, attachWorkdir);
		// An attached process keeps writing the head stdout file: register it without rotating.
		m_stdoutFileQueue->ensureHead();
		// An attached process never received a key hand-over.
		m_processProof.reset();
		(*processLock)->attach(pid, m_stdoutFile);
		// Not our child: maintainRuntime(now) detects its exit.
		(*processLock)->markRecovered();
		attached = (*processLock);
	}
	terminate(std::move(previous));

	// A recovered container run must re-bind to its container: without the ID a stop degrades to a
	// host SIGKILL, the exit code fakes to 0, and the health probe loses its target.
	attached->adoptRecoveredContainer();

	const pid_t attachedPid = attached->getpid();
	auto procStartTime = std::chrono::system_clock::now();
	bool live = false;
#if !defined(_WIN32)
	if (auto stat = os::status(attachedPid))
	{
		live = attached->running();
		if (live)
			procStartTime = stat->getStartTime();
	}
#endif
	if (live)
	{
		TaskRequest::SupersededRequests supersededRequests;
		{
			auto processLock = m_process.synchronize();
			if (*processLock && (*processLock)->getUuid() == attached->getUuid())
				supersededRequests = m_task.activate(attached->getKey());
		}
		for (const auto &request : supersededRequests)
			if (request)
				request->interrupt();
		// A recovered process with a custom probe is not ready merely because its PID
		// exists: keep dependents blocked until HealthCheckTask succeeds.
		health(m_healthCheckCmd.empty());
	}
	else
	{
		health(false);
	}

	const auto attachedSandboxMode = effectiveSandboxMode();
	// Publish the recovered run-state and schedule intent before opening the AppProcess start gate:
	// a concurrent exit stays pending until this state and the task endpoint are ready.
	{
		std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
		m_runtime->update(
			[&](Runtime::Run &r)
			{
				r.id = attached->getUuid();
				r.phase = live ? Runtime::Run::Phase::Running : Runtime::Run::Phase::Completed;
				r.pid = live ? attachedPid : INVALID_PID;
				r.startTime = procStartTime;
				r.returnCode = INVALID_RETURN_CODE;
				r.exitTime.reset();
				r.nextLaunch.reset();
				r.restartEvaluationPending = false;
				r.startRejectedError.reset();
				r.lifecycleGeneration = m_runtime->lifecycleGeneration;
				r.scheduleIntent = live ? Runtime::Run::ScheduleIntent::Dormant : Runtime::Run::ScheduleIntent::NeedsPlan;
				r.sandbox = attachedSandboxMode;
			});
	}

	// A dead/reused recovery pid must not leave a pending process that blocks the scheduler
	// forever; resolve only after identity and state publication.
	attached->resolveStart(live, live ? attachedPid : INVALID_PID);
	if (!live)
		attached->detach();

	LOG_INF << fname << "Attached pid <" << pid << "> to application <" << m_name << ">, last start on <"
			<< DateTime::formatLocalTime(procStartTime) << ">";

	// Stdout follow-up, outside the m_process lock.
	if (live && attached->running())
	{
		attached->startStdoutMonitoring();
	}
	return live;
}

void Application::execute(void *ptree, bool refreshMetrics)
{
	maintainRuntime(std::chrono::system_clock::now());
	// All applications in this scheduler pass reuse the same process snapshot (ptree).
	collectMetrics(ptree, refreshMetrics);
}

void Application::enable()
{
	bool changed = false;
	{
		std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
		auto disabled = STATUS::DISABLED;
		if (m_status.compare_exchange_strong(disabled, STATUS::ENABLED))
		{
			++m_runtime->lifecycleGeneration;
			m_runtime->requireSchedulePlan();
			m_runtime->clearStartRejection();
			changed = true;
		}
		else if (m_status.load() == STATUS::ENABLED)
		{
			const auto run = m_runtime->load();
			const bool active = run.phase == Runtime::Run::Phase::Starting ||
								run.phase == Runtime::Run::Phase::Running ||
								run.phase == Runtime::Run::Phase::StopRequested;
			if (active)
				return;
			m_runtime->requireSchedulePlan();
			m_runtime->clearStartRejection();
		}
		else
		{
			return;
		}
	}
	setLastError({});
	if (!changed)
		return;
	Json::Value statusPayload;
	statusPayload["enabled"] = true;
	statusPayload["previous_enabled"] = false;
	if (auto *context = DaemonContext::instance())
		context->eventDispatcher().dispatch(m_name, AppEventType::STATUS_CHANGE, statusPayload, m_namespace,
											m_ownerPrincipalId, getOwnerPermission(), true);
	syncStateMetrics();
}

void Application::releaseStart()
{
	std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
	if (isEnabled())
		m_runtime->requireSchedulePlan();
}

void Application::disable()
{
	const static char fname[] = "Application::disable() ";

	{
		// Status and schedule intent form one lifecycle decision: one lock prevents a concurrent
		// enable from being overwritten by a late suspendSchedule(). Termination stays outside.
		std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
		auto enabled = STATUS::ENABLED;
		if (!m_status.compare_exchange_strong(enabled, STATUS::DISABLED))
			return;
		++m_runtime->lifecycleGeneration;
		m_runtime->suspendSchedule();
		m_runtime->clearStartRejection();
	}

	LOG_INF << fname << "Application <" << m_name << "> disabled.";
	Json::Value statusPayload;
	statusPayload["enabled"] = false;
	statusPayload["previous_enabled"] = true;
	if (auto *context = DaemonContext::instance())
		context->eventDispatcher().dispatch(m_name, AppEventType::STATUS_CHANGE, statusPayload, m_namespace,
											m_ownerPrincipalId, getOwnerPermission(), true);
	syncStateMetrics();
}

void Application::stopAllProcesses()
{
	std::shared_ptr<AppProcess> process;
	std::shared_ptr<AppProcess> bufferProcess;
	{
		auto processLock = m_process.synchronize();
		process = std::move(*processLock);
		bufferProcess = std::move(m_bufferProcess);
	}
	terminate(std::move(process));
	terminate(std::move(bufferProcess));
}

void Application::destroy()
{
	const static char fname[] = "Application::destroy() ";

	LOG_DBG << fname << "suicide timer ID: " << m_timerRemoveId.load();
	// disable() clears nextLaunch and sets DISABLED so the scheduler tick will not start it again.
	this->disable();
	{
		std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
		this->m_status.store(STATUS::NOTAVAILABLE);
		++m_runtime->lifecycleGeneration;
		m_runtime->suspendSchedule();
	}
	// disable() is a no-op when the app was already disabled; removal still stops every run.
	// A destroyed registration never reports an exit: answer run waiters before the kill, or the
	// exit flow's completeRun can win the race and answer them with a normal completion instead.
	this->abandonPendingRunCompletions();
	this->stopAllProcesses();
	this->cancelTimer(m_timerRemoveId);
}

void Application::scheduleRemoval(int timeoutSeconds)
{
	const static char fname[] = "Application::scheduleRemoval() ";

	// The removal hold never shortens: the run request's lifecycle stays in charge,
	// and the exit grace / reply retention only extend it.
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
	if (deadline <= m_removeDeadline)
		return;
	m_removeDeadline = deadline;

	LOG_DBG << fname << "Application <" << getName() << "> will be removed after <" << timeoutSeconds << "> seconds";
	this->registerTimer(m_timerRemoveId, 1000L * timeoutSeconds, 0, fname, std::bind(&Application::onTimerRemoval, this));
}

std::string Application::runAsync(int timeoutSeconds)
{
	const static char fname[] = "Application::runAsync() ";
	LOG_DBG << fname << "Entered.";

	return startRun(true, timeoutSeconds);
}

std::string Application::runSync(int timeoutSeconds, std::shared_ptr<HttpRequest> asyncHttpRequest)
{
	const static char fname[] = "Application::runSync() ";
	LOG_DBG << fname << "Entered.";

	return startRun(true, timeoutSeconds, asyncHttpRequest);
}

std::tuple<std::string, bool, int> Application::getOutput(long &position, long maxSize, const std::string &processUuid,
														  int index, size_t timeout)
{
	const static char fname[] = "Application::getOutput() ";

	auto process = m_process.get();
	const bool matchesRun = process && (processUuid.empty() || process->getUuid() == processUuid);
	if (matchesRun && index == 0 && !process->isFinalized() && timeout > 0)
	{
		process->wait(std::chrono::seconds(timeout));
	}

	bool finished = false;
	int exitCode = 0;

	if (process && index == 0)
	{
		if (!matchesRun)
		{
			throw NotFoundException("No corresponding process running or the given process uuid is wrong");
		}
		if (process->isFinalized())
		{
			exitCode = process->returnValue();
			finished = true;
			LOG_DBG << fname << "Process <" << process->getUuid() << "> finished with exit code <" << exitCode << ">";
		}
		auto output = process->getOutputMsg(&position, maxSize);
		return std::make_tuple(output, finished, exitCode);
	}

	// Fail fast when a caller targets a specific run while no run object is hosted: polling the
	// stdout file would otherwise never yield an exit status, so clients cannot tell gone from pending.
	if (!processUuid.empty() && index == 0)
	{
		throw NotFoundException("No corresponding process running or the given process uuid is wrong");
	}

	auto file = m_stdoutFileQueue->getFileName(index);
	// readFilePage spans the in-run ".bak" rotation prefix so a reader's cursor survives rotation.
	try
	{
		return std::make_tuple(Utility::readFilePage(file, &position, maxSize), finished, exitCode);
	}
	catch (const std::invalid_argument &)
	{
		// With the process slot empty a container cursor is an ns stamp meeting a byte-offset
		// file: restart the read (the same rule the live backend applies to its archive).
		if (m_dockerImage.empty())
			throw;
		position = 0;
		return std::make_tuple(Utility::readFilePage(file, &position, maxSize), finished, exitCode);
	}
}

void Application::sendTask(std::shared_ptr<HttpRequest> asyncHttpRequest)
{
	auto taskRequest = std::static_pointer_cast<HttpRequestWithTimeout>(asyncHttpRequest);
	m_task.sendTask(taskRequest);
}

bool Application::deleteTask() { return m_task.deleteTask(); }

bool Application::deleteTask(const std::string &sseStreamId) { return m_task.deleteTask(sseStreamId); }

void Application::fetchTask(const std::string &processKey, std::shared_ptr<HttpRequest> asyncHttpRequest)
{
	// TaskRequest takes shared_ptr<void>&.
	std::shared_ptr<void> req = asyncHttpRequest;
	m_task.fetchTask(processKey, req);
}

void Application::replyTask(const std::string &processKey, std::shared_ptr<HttpRequest> asyncHttpRequest)
{
	// TaskRequest takes shared_ptr<void>&.
	std::shared_ptr<void> req = asyncHttpRequest;
	m_task.replyTask(processKey, req);
}

void Application::partialTask(const std::string &processKey, std::string_view payload, bool &delivered)
{
	m_task.partialReply(processKey, payload, delivered);
}

std::tuple<int, std::string> Application::taskStatus() { return m_task.taskStatus(); }

long Application::writeStdin(const std::vector<std::uint8_t> &data, bool closePipe, const std::string &processUuid)
{
	if (!m_stdinPipe)
		throw ConflictException("stdin is not piped for this application");
	auto processLock = m_process.synchronize();
	const auto &process = *processLock;
	if (!process || process->isFinalized())
	{
		// Closing an interaction whose process is gone is an idempotent EOF, not an error.
		if (closePipe && data.empty())
			return 0;
		throw ConflictException("no running process to receive stdin");
	}
	if (!processUuid.empty() && process->getUuid() != processUuid)
		throw ConflictException("process uuid mismatch");
	return process->writeStdin(data, closePipe);
}

bool Application::isCurrentProcessUuid(const std::string &processUuid)
{
	if (processUuid.empty())
		return false;
	auto processLock = m_process.synchronize();
	if (!(*processLock) || !Utility::secureCompare((*processLock)->getUuid(), processUuid))
		return false;
	const auto run = m_runtime->load();
	return run.id == processUuid &&
		   (run.phase == Runtime::Run::Phase::Starting || run.phase == Runtime::Run::Phase::Running);
}

bool Application::hasLiveRun()
{
	auto processLock = m_process.synchronize();
	return *processLock && !(*processLock)->isFinalized();
}

std::string Application::currentProcessUuid()
{
	auto processLock = m_process.synchronize();
	return (*processLock) ? (*processLock)->getUuid() : std::string();
}

std::string Application::currentProcessUuidForProof(const std::string &message, const std::string &hmacSignature)
{
	if (!verifyProcessProof(message, hmacSignature))
		return {};
	auto processLock = m_process.synchronize();
	return (*processLock) ? (*processLock)->getUuid() : std::string();
}

bool Application::verifyProcessProof(const std::string &message, const std::string &hmacSignature)
{
	if (message.empty() || hmacSignature.empty())
		return false;
	auto processLock = m_process.synchronize();
	if (!(*processLock) || !m_processProof || !m_processProof->verifyHMAC(message, hmacSignature))
		return false;
	const auto run = m_runtime->load();
	return run.id == (*processLock)->getUuid() &&
		   (run.phase == Runtime::Run::Phase::Starting || run.phase == Runtime::Run::Phase::Running);
}

std::string Application::signProcessProof(const std::string &message)
{
	auto processLock = m_process.synchronize();
	if (!(*processLock) || !m_processProof)
		return {};
	return m_processProof->generateHMAC(message);
}

void Application::reportContainerEvent(const std::string &containerId)
{
	std::shared_ptr<AppProcess> process;
	{
		auto lock = m_process.synchronize();
		process = *lock;
	}
	// A stale event (previous run, or the id is not set yet) has no owner to report for.
	if (!process || process->containerId().empty() || process->containerId() != containerId)
		return;
	process->reportPolledExitAsync();
}

bool Application::waitProcessProofRead()
{
	std::shared_ptr<HMACVerifier> proof;
	{
		auto processLock = m_process.synchronize();
		proof = m_processProof;
	}
	if (!proof)
		return false;
	return proof->waitPSKRead();
}

void Application::initMetrics()
{
	{
		const auto metrics = m_metrics;
		std::lock_guard guard(metrics->mutex);
		if (metrics->startCount)
			return;
		resetMetricHandles(*metrics);
		metrics->owner = this;

		if (Configuration::instance()->prometheusEnabled() && DaemonContext::instance())
		{
			// One-off run-instance names are unbounded: do not create Prometheus series for them.
			if (!isManaged())
				return;
			const std::map<std::string, std::string> labels = {{"application", getName()}};
			metrics->startCount = DaemonContext::instance()->restHandler().createPromCounter(
				PROM_METRIC_NAME_appmesh_application_process_starts_total,
				PROM_METRIC_HELP_appmesh_application_process_starts_total, labels);
			metrics->startCount->metric().Increment(static_cast<double>(metrics->starts));
			metrics->collectionError = DaemonContext::instance()->restHandler().createPromCounter(
				PROM_METRIC_NAME_appmesh_application_metrics_collection_errors_total,
				PROM_METRIC_HELP_appmesh_application_metrics_collection_errors_total, labels);
			metrics->appPid = DaemonContext::instance()->restHandler().createPromGauge(
				PROM_METRIC_NAME_appmesh_application_process_id, PROM_METRIC_HELP_appmesh_application_process_id, labels);
			metrics->memory = DaemonContext::instance()->restHandler().createPromGauge(
				PROM_METRIC_NAME_appmesh_application_process_resident_memory_bytes,
				PROM_METRIC_HELP_appmesh_application_process_resident_memory_bytes, labels);
			metrics->cpu = DaemonContext::instance()->restHandler().createPromGauge(
				PROM_METRIC_NAME_appmesh_application_process_cpu_usage_cores,
				PROM_METRIC_HELP_appmesh_application_process_cpu_usage_cores, labels);
			metrics->fileDesc = DaemonContext::instance()->restHandler().createPromGauge(
				PROM_METRIC_NAME_appmesh_application_process_open_fds, PROM_METRIC_HELP_appmesh_application_process_open_fds,
				labels);
			metrics->enabled = DaemonContext::instance()->restHandler().createPromGauge(
				PROM_METRIC_NAME_appmesh_application_enabled, PROM_METRIC_HELP_appmesh_application_enabled, labels);
			metrics->running = DaemonContext::instance()->restHandler().createPromGauge(
				PROM_METRIC_NAME_appmesh_application_running, PROM_METRIC_HELP_appmesh_application_running, labels);
			metrics->healthy = DaemonContext::instance()->restHandler().createPromGauge(
				PROM_METRIC_NAME_appmesh_application_healthy, PROM_METRIC_HELP_appmesh_application_healthy, labels);
		}
	}
	syncStateMetrics();
}

void Application::initMetrics(std::shared_ptr<Application> fromApp)
{
	if (!fromApp)
	{
		clearMetrics();
		return;
	}
	const auto registersApplicationMetrics = [](const Application &app) { return app.isManaged(); };
	if (registersApplicationMetrics(*this) != registersApplicationMetrics(*fromApp))
	{
		fromApp->clearMetrics();
		initMetrics();
		return;
	}

	{
		const auto inherited = fromApp->m_metrics;
		std::lock_guard guard(inherited->mutex);
		inherited->owner = this;
		m_metrics = inherited;
	}
	syncStateMetrics();
}

void Application::clearMetrics()
{
	const auto metrics = m_metrics;
	std::lock_guard guard(metrics->mutex);
	if (metrics->owner != this)
		return;
	metrics->owner = nullptr;
	resetMetricHandles(*metrics);
}

STATUS Application::getStatus() const { return m_status.load(); }

std::string Application::getYamlPath()
{
	return (fs::path(Configuration::instance()->getWorkDir()) / APPMESH_APPLICATION_DIR / (getName() + ".yaml")).string();
}

void Application::removeOwnedYamlFile(const std::string &path)
{
	const static char fname[] = "Application::removeOwnedYamlFile() ";
	if (!Utility::isFileExist(path))
		return;
	// On case-insensitive filesystems this name-based path can resolve to another application's
	// file: only a file carrying this exact application name may be deleted.
	try
	{
		const auto root = YAML::LoadFile(path);
		if (!root[JSON_KEY_APP_name] || !root[JSON_KEY_APP_name].IsScalar() ||
			root[JSON_KEY_APP_name].as<std::string>() != m_name)
		{
			LOG_WAR << fname << "Keeping file <" << path << ">: it belongs to another application";
			return;
		}
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "Keeping file <" << path << ">: unreadable (" << e.what() << ")";
		return;
	}
	Utility::removeFile(path);
}

void Application::maintainRuntime(const std::chrono::system_clock::time_point &now)
{
	const auto needsPolledExitReport = [](const std::shared_ptr<AppProcess> &process)
	{
		if (!process || !process->canReportExit() || process->getpid() <= 1)
			return false;
		// Recovered processes and attached Docker containers have no child-process exit callback;
		// image pulls do, and their empty container ID keeps that callback authoritative.
		const bool lacksReactorExitCallback = process->isRecovered() || !process->containerId().empty();
		// While the agent's container event pushes are fresh the poll stands down (die events carry
		// the exit); the backoff poll keeps one inspect flowing per interval.
#if defined(_WIN32)
		// DockerApiProcess is not built on Windows: there the poll always runs.
		const bool containerEventsFresh = false;
#else
		const bool containerEventsFresh = DockerApiProcess::containerEventsFresh();
#endif
		return lacksReactorExitCallback &&
			   (!process->running() ||
				(process->needsAlwaysExitPoll() && (!containerEventsFresh || process->backendLivenessPollDue())));
	};

	std::shared_ptr<AppProcess> process;
	std::shared_ptr<AppProcess> bufferProcess;
	{
		auto lock = m_process.synchronize();
		if (m_bufferProcess)
		{
			if (m_bufferProcess->isFinalized())
				m_bufferProcess.reset();
			else
				bufferProcess = m_bufferProcess;
		}
		process = *lock;
	}

	// A container run's exit code needs a docker inspect that can block for its full request
	// timeout: reportPolledExitAsync fetches it off the scheduler thread.
	if (needsPolledExitReport(bufferProcess))
	{
		bufferProcess->reportPolledExitAsync();
	}

	if (needsPolledExitReport(process))
	{
		process->reportPolledExitAsync();
	}

	// Inspection/termination call Docker/OS backends that own their own synchronization;
	// they must never run while the scheduling decision below is locked.
	stopUnavailableRun(now);
	healthCheck();
	const auto currentProcess = m_process.get();
	const bool processRunning = currentProcess && currentProcess->running();

	// Dependency gate, outside lifecycleMutex: unmet dependencies hold the plan and armed starts; the next tick retries.
	const bool dependenciesReady = refreshDependencyGate();

	std::uint64_t lifecycleGeneration = 0;
	{
		// Serializes only schedule/restart decisions.
		std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
		if (m_runtime->needsSchedulePlan())
		{
			if (!this->available(now))
				m_runtime->suspendSchedule();
			else if (dependenciesReady)
				scheduleNext(now);
		}
		if (isEnabled() && !processRunning && m_runtime->consumeRestartEvaluation())
			applyExitPolicy();
		// An armed start stays armed and fires once the gate opens.
		lifecycleGeneration = dependenciesReady ? consumeScheduledStart(now) : 0;
	}
	if (lifecycleGeneration != 0)
		startRun(false, 0, nullptr, lifecycleGeneration);
}

bool Application::unmetDependencies(std::vector<std::string> &unmet) const
{
	// Dependency gating is defined only for one-shot runs; recurring schedules have none.
	if (m_dependsOn.empty() || isRecurring())
		return true;
	for (const auto &depName : m_dependsOn)
	{
		// Resolve within the tenant, with the same default-to-system exception used by registration validation.
		auto dep = Configuration::instance()->getAppInNamespace(depName, m_namespace, false);
		if (!dep && m_namespace == "default")
		{
			dep = Configuration::instance()->getAppInNamespace(depName, "system", false);
			if (dep && !dep->isSystemProtected())
				dep.reset();
		}
		// An unregistered name (deleted dependency) does not gate.
		if (!dep)
			continue;
		if (dep->isEnabled() && dep->getpid() > 1 && dep->health() == 0)
			continue;
		unmet.push_back(depName);
	}
	return unmet.empty();
}

bool Application::refreshDependencyGate()
{
	const static char fname[] = "Application::refreshDependencyGate() ";

	std::vector<std::string> unmet;
	const bool satisfied = unmetDependencies(unmet);
	{
		auto locked = m_waitingFor.synchronize();
		if (*locked == unmet)
			return satisfied;
		*locked = unmet;
	}
	if (satisfied)
		LOG_INF << fname << "Dependencies of application <" << m_name << "> are satisfied";
	else
	{
		std::string pending;
		for (const auto &depName : unmet)
		{
			if (!pending.empty())
				pending += ", ";
			pending += depName;
		}
		LOG_INF << fname << "Application <" << m_name << "> waits for dependencies: <" << pending << ">";
	}
	return satisfied;
}

const std::vector<std::string> Application::waitingFor() const { return *m_waitingFor.synchronize(); }

void Application::stopUnavailableRun(const std::chrono::system_clock::time_point &now)
{
	const static char fname[] = "Application::stopUnavailableRun() ";

	const auto status = getStatus();
	if (status == STATUS::NOTAVAILABLE || (status == STATUS::ENABLED && m_timer->isInDailyTimeRange(now)))
		return;
	if (!stopCurrentRun())
		return;

	LOG_INF << fname << "Application <" << m_name
			<< "> stopped: " << (status == STATUS::ENABLED ? "outside its valid time range" : "disabled") << ", startTime <"
			<< DateTime::formatLocalTime(m_startTime) << ">, endTime <" << DateTime::formatLocalTime(m_endTime) << ">, now <"
			<< DateTime::formatLocalTime(now) << ">";
}

bool Application::stopCurrentRun()
{
	std::shared_ptr<AppProcess> process;
	{
		auto processLock = m_process.synchronize();
		if (!(*processLock) || !(*processLock)->running())
			return false;
		process = std::move(*processLock);
	}
	terminate(std::move(process));
	setUnavailableError();
	m_runtime->requireSchedulePlan();
	return true;
}

bool Application::onTimerRemoval()
{
	const static char fname[] = "Application::onTimerRemoval() ";

	try
	{
		Configuration::instance()->removeApp(m_name, this);
	}
	catch (...)
	{
		LOG_CRT << fname << "FATAL: failed to remove application <" << m_name << ">";
	}
	return false;
}

void Application::collectMetrics(void *ptree, bool refreshMetrics)
{
	if (!refreshMetrics || !Configuration::instance()->prometheusEnabled())
	{
		return;
	}

	const auto process = m_process.get();
	const auto metrics = m_metrics;
	std::lock_guard metricsGuard(metrics->mutex);
	if (metrics->owner != this)
		return;

	const bool processRunning = process && process->running();
	if (processRunning && ptree != nullptr && (metrics->memory || metrics->cpu || metrics->fileDesc))
	{
		auto usage = process->getProcessDetails(ptree, false, true);
		if (std::get<0>(usage))
		{
			if (metrics->memory)
				metrics->memory->metric().Set(std::get<1>(usage));
			// Usage arrives as percent; the gauge is in CPU cores.
			if (metrics->cpu)
				metrics->cpu->metric().Set(std::get<2>(usage) / 100.0);
			if (metrics->fileDesc)
				metrics->fileDesc->metric().Set(std::get<3>(usage));
		}
		else
		{
			if (metrics->memory)
				metrics->memory->metric().Set(0);
			if (metrics->cpu)
				metrics->cpu->metric().Set(0);
			if (metrics->fileDesc)
				metrics->fileDesc->metric().Set(0);
			if (metrics->collectionError)
				metrics->collectionError->metric().Increment();
		}
	}
	else if (!processRunning || ptree == nullptr)
	{
		if (metrics->memory)
			metrics->memory->metric().Set(0);
		if (metrics->cpu)
			metrics->cpu->metric().Set(0);
		if (metrics->fileDesc)
			metrics->fileDesc->metric().Set(0);
		if (processRunning && ptree == nullptr && metrics->collectionError)
			metrics->collectionError->metric().Increment();
	}
	const auto run = m_runtime->load();
	if (metrics->appPid)
	{
		metrics->appPid->metric().Set(processRunning && run.pid != INVALID_PID ? run.pid : 0);
	}
	if (metrics->enabled)
		metrics->enabled->metric().Set(getStatus() == STATUS::ENABLED ? 1 : 0);
	if (metrics->running)
		metrics->running->metric().Set(processRunning ? 1 : 0);
	if (metrics->healthy)
		metrics->healthy->metric().Set(processRunning && health() == 0 ? 1 : 0);
}

void Application::healthCheck()
{
	// Container health is owned by the container verdict (image HEALTHCHECK or the in-container
	// probe); a per-tick phase-based write here would overwrite it between rounds.
	if (m_healthCheckCmd.empty() && !isContainerized())
	{
		this->health(m_runtime->load().phase == Runtime::Run::Phase::Running);
	}
}

void Application::applyExitPolicy()
{
	const static char fname[] = "Application::applyExitPolicy() ";

	switch (this->exitAction(m_runtime->load().returnCode))
	{
	case AppBehavior::Action::STANDBY:
		break;
	case AppBehavior::Action::RESTART:
		// Restart after the crash-loop backoff delay (0 for a healthy run).
		this->scheduleNext(std::chrono::system_clock::now() + restartDelay());
		LOG_DBG << fname << "Next action for <" << m_name << "> is RESTART";
		break;
	case AppBehavior::Action::KEEPALIVE:
		// Restart unconditionally (bypasses m_timer), still throttled by the crash-loop backoff.
		scheduleStartAt(std::chrono::system_clock::now() + restartDelay(true));
		LOG_DBG << fname << "Next action for <" << m_name << "> is KEEPALIVE";
		break;
	case AppBehavior::Action::REMOVE:
		m_runtime->suspendSchedule();
		this->scheduleRemoval(m_bufferTime);
		LOG_DBG << fname << "Next action for <" << m_name << "> is REMOVE";
		break;
	default:
		break;
	}
}

std::string Application::startRun(bool onDemand, int timeoutSeconds, const std::shared_ptr<HttpRequest> &completionRequest,
								  std::uint64_t lifecycleGeneration)
{
	const static char fname[] = "Application::startRun() ";
	if (onDemand && !isOneShot())
		throw std::invalid_argument("runApp is only for on-demand run apps");
	if (!onDemand && !isEnabled())
		return {};

	// Manual runs may start before start_time (scheduler-only semantics); only expiry blocks them.
	if (onDemand && std::chrono::system_clock::now() >= m_endTime)
		throw std::invalid_argument(
			Utility::stringFormat("end_time has passed; the application may no longer run (end_time: %s)",
								  DateTime::formatLocalTime(m_endTime).c_str()));

	SandboxSpec sandbox;
	sandbox.mode = effectiveSandboxMode();
	auto workDir = Utility::expandPathTokens(m_workdir);
	std::string workspaceError;
	const bool containerWorkspace = containerWorkspaceApplies();
	if (sandbox.mode != SandboxMode::Off)
	{
		workDir = sandboxWorkdir();
		workspaceError = createSandboxWorkspace(workDir);
	}
	else if (containerWorkspace)
	{
		workspaceError = createSandboxWorkspace(sandboxWorkdir());
	}

	std::shared_ptr<AppProcess> process;
	std::shared_ptr<AppProcess> previous;
	std::shared_ptr<AppProcess> previousBuffer;
	bool bufferPrevious = false;
	RunCompletionSubscription completionSubscription = INVALID_RUN_COMPLETION_SUBSCRIPTION;
	std::string runId;
	std::unique_lock<std::mutex> lifecycleGuard;
	if (!onDemand)
	{
		lifecycleGuard = std::unique_lock<std::mutex>(m_runtime->lifecycleMutex);
		if (!isEnabled() || lifecycleGeneration == 0 || lifecycleGeneration != m_runtime->lifecycleGeneration)
			return {};
	}
	{
		auto processLock = m_process.synchronize();
		const auto currentRun = m_runtime->load();
		if (*processLock && currentRun.id == (*processLock)->getUuid() && currentRun.phase == Runtime::Run::Phase::Starting)
		{
			if (onDemand)
				throw std::invalid_argument("application start is already in progress");
			return {};
		}
		// The previous run's teardown still owns the deterministic container name; a start racing it
		// hits docker create conflicts. Hold one respawn gap and let the scheduler retry.
		if (!*processLock && currentRun.phase == Runtime::Run::Phase::StopRequested)
		{
			if (onDemand)
				throw std::invalid_argument("application is still stopping; retry once the previous run finished");
			scheduleStartAt(std::chrono::system_clock::now() + PERIODIC_RESPAWN_GAP);
			return {};
		}

		process = createProcess(m_dockerImage, m_name, workDir);
		// The spawn below truncates the head stdout file: rotate the previous run out first.
		m_stdoutFileQueue->enqueue();
		previous = std::move(*processLock);
		bufferPrevious = !onDemand && isRecurring() && m_bufferTime > 0 && previous && previous->running();
		if (bufferPrevious)
		{
			previousBuffer = std::move(m_bufferProcess);
			m_bufferProcess = previous;
		}
		*processLock = process;
		m_processProof.reset();
		runId = process->getUuid();
		m_runtime->update(
			[&](Runtime::Run &run)
			{
				run.id = runId;
				run.phase = Runtime::Run::Phase::Starting;
				run.pid = INVALID_PID;
				run.startTime = std::chrono::system_clock::now();
				run.returnCode = INVALID_RETURN_CODE;
				run.exitTime.reset();
				run.restartEvaluationPending = false;
				run.startRejectedError.reset();
				run.lifecycleGeneration = onDemand ? 0 : lifecycleGeneration;
				run.sandbox = sandbox.mode;
			});
	}
	if (lifecycleGuard.owns_lock())
		lifecycleGuard.unlock();

	// The new PID has not passed readiness yet: close the interval before onStartAccepted() so a
	// dependent app cannot observe health left over from the previous run.
	health(false);

	if (previousBuffer)
		terminate(std::move(previousBuffer));
	if (bufferPrevious)
		previous->scheduleTermination(m_bufferTime, fname);
	else
		terminate(std::move(previous));

	if (completionRequest)
	{
		auto weakProcess = std::weak_ptr<AppProcess>(process);
		completionSubscription =
			subscribeRunCompletion(runId,
								   [weakProcess, completionRequest, name = m_name](bool abandoned)
								   {
									   const auto diedAtNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
										   std::chrono::system_clock::now().time_since_epoch()).count();
									   if (abandoned)
									   {
										   // The registration was deleted mid-run: say so instead of
										   // letting the caller hang on to the timeout timer.
										   completionRequest->reply(
											   web::http::status_codes::Conflict,
											   Utility::text2json("run instance was deleted before completion"));
										   return;
									   }
										   if (auto completed = weakProcess.lock())
										   {
											   long position = 0;
											   std::map<std::string, std::string> headers;
											   const int exitCode = completed->returnValue();
											   if (exitCode != INVALID_RETURN_CODE)
												   headers[HTTP_HEADER_KEY_exit_code] = std::to_string(exitCode);
											   // Container backends can report the exit before the engine drained stdout
											   // into its log; a one-shot reply must reflect the whole output.
											   completed->waitOutputDrained(diedAtNs);
											   bool moreAfter = false;
											   const auto body = completed->getOutputMsg(&position, APP_STD_OUT_VIEW_DEFAULT_SIZE,
																						 false, &moreAfter);
											   headers[HTTP_HEADER_KEY_output_pos] = std::to_string(position);
											   // A raw-capped log page can hold fewer payload bytes than the page size, so
											   // the agent's cap-hit flag counts as truncation even below the size threshold.
											   if (body.size() >= APP_STD_OUT_VIEW_DEFAULT_SIZE || moreAfter)
										   {
											   headers[HTTP_HEADER_KEY_output_truncated] = "1";
											   headers[HTTP_HEADER_KEY_X_App_Name] = name;
											   completionRequest->setRunRetention(SYNC_RUN_TRUNCATED_RETENTION_SECONDS);
										   }
										   completionRequest->reply(web::http::status_codes::OK, body, headers);
									   }
								   });
	}

	const auto execUser = getExecUser();
	// sudo performs the user switch itself, so the spawn must not setuid; the proof segment
	// is still handed to the final exec user so the child can read it.
	auto spawnUser = (!onDemand && m_shellAppFile && m_shellAppFile->isUsingSudo()) ? std::string() : execUser;

	// Managed system processes (Agent, Workflow) prove themselves with a per-spawn
	// pre-shared key handed over through shared memory.
	std::shared_ptr<HMACVerifier> processProof;
	auto envMap = getMergedEnvMap();
	if (sandbox.mode != SandboxMode::Off || containerWorkspace)
	{
		std::string reason;
		if (sandbox.mode != SandboxMode::Off)
		{
			if (m_shellAppFile && sandbox.mode == SandboxMode::Strict)
				sandbox.readOnlyPaths.push_back(m_shellAppFile->getShellFileName());
			reason = workspaceError.empty() ? prepareSandboxRun(sandbox, workDir, envMap) : workspaceError;
		}
		else
		{
			reason = workspaceError;
			if (reason.empty() && !execUser.empty())
				reason = ensureWorkspaceOwner(sandboxWorkdir(), execUser);
		}
		if (!reason.empty())
		{
			unsubscribeRunCompletion(completionSubscription);
			// Finalize the never-started process: an unfinalized one blocks the next start.
			process->resolveStart(false, INVALID_PID);
			recordStartFailure(runId, reason, onDemand);
			if (onDemand)
				throw std::invalid_argument(reason);
			return {};
		}
	}
	if (usesProcessProof())
	{
		processProof = issueProcessProof(execUser, envMap);
		if (!processProof)
		{
			unsubscribeRunCompletion(completionSubscription);
			process->resolveStart(false, INVALID_PID);
			recordStartFailure(runId, "failed to prepare the process proof shared memory", onDemand);
			if (onDemand)
				throw std::invalid_argument("Start process failed");
			return {};
		}
	}

	LOG_INF << fname << "Starting application <" << m_name << "> with user <" << execUser << ">"
			<< (sandbox.mode == SandboxMode::Off ? std::string()
												 : std::string(" in sandbox mode <") + sandboxModeName(sandbox.mode) + ">");
	// Docker fields ride inside this launch-time metadata copy; the definition keeps the user's original metadata.
	auto launchMetadata = m_metadata;
	if (!m_dockerImage.empty())
		compileDockerContainerFields(launchMetadata);
	auto result = process->start(getCmdLine(), std::move(spawnUser), workDir, std::move(envMap), m_resourceLimit,
								 m_stdoutFile, launchMetadata, APP_STD_OUT_MAX_FILE_SIZE, m_stdinPipe, sandbox);

	if (processProof)
		activateProcessProof(runId, processProof, result.accepted);

	if (!result.accepted)
	{
		if (result.error.empty())
			result.error = "failed to start process";
		unsubscribeRunCompletion(completionSubscription);
		recordStartFailure(runId, result.error, onDemand, result.permanent);
	}
	else if (timeoutSeconds > 0)
	{
		process->scheduleTermination(timeoutSeconds, fname);
	}

	if (!result.accepted)
	{
		if (onDemand)
			throw std::invalid_argument(result.error.empty() ? "Start process failed" : result.error);
		return {};
	}
	if (!result.error.empty())
	{
		LOG_WAR << fname << "Application <" << m_name << "> started, but post-start setup reported: " << result.error;
	}

	if (!onDemand && isRecurring())
	{
		std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
		if (isEnabled() && lifecycleGeneration == m_runtime->lifecycleGeneration)
		{
			// The fire time keeps grid math honest (a padded reference consumes the next occurrence,
			// doubling interval=1); the gap floors the respawn spacing so a late fire stays >=1s out.
			const auto fired = std::chrono::system_clock::now();
			scheduleNext(fired, fired + PERIODIC_RESPAWN_GAP);
		}
	}
	process->startStdoutMonitoring();
	return process->getUuid();
}

std::shared_ptr<AppProcess> Application::createProcess(const std::string &dockerImage, const std::string &appName,
													   const std::string &workingDir)
{
	std::shared_ptr<AppProcess> process;
	const auto weakSelf = std::weak_ptr<Application>(std::dynamic_pointer_cast<Application>(shared_from_this()));

	// The generated script embeds its working directory: regenerate it when that changes.
	if ((m_shellApp || m_sessionLogin) && (m_shellAppFile == nullptr || m_shellAppFile->workingDir() != workingDir ||
										   !Utility::isFileExist(m_shellAppFile->getShellFileName())))
	{
		m_shellAppFile.reset();
			m_shellAppFile = std::make_shared<ShellAppFileGen>(appName, m_commandLine, getExecUser(), m_sessionLogin,
															   workingDir, principalWorkspaceDir(m_ownerPrincipalId));
	}

	if (!dockerImage.empty())
	{
#if !defined(_WIN32)
		// The agent's container service is the only Docker backend.
		process = std::make_shared<DockerApiProcess>(weakSelf, appName, dockerImage);
#else
		throw std::invalid_argument("Docker applications are not supported on Windows");
#endif
	}
	else
	{
		process = std::make_shared<AppProcess>(weakSelf);
	}
	return process;
}

void Application::compileDockerContainerFields(Json::Value &createBody) const
{
	// Shell-mode and session apps run a generated script: the container needs that file
	// bind-mounted at the identical path the command line references.
	std::string shellBind;
	if (m_shellAppFile && Utility::isFileExist(m_shellAppFile->getShellFileName()))
	{
		const auto script = m_shellAppFile->getShellFileName();
		shellBind = script + ":" + script + ":ro";
	}

	if (m_dockerPorts.empty() && m_dockerVolumes.empty() && m_dockerNetwork.empty() && shellBind.empty())
		return;
	if (!createBody.isObject())
		createBody = Json::Value(Json::objectValue);
	if (!createBody["HostConfig"].isObject())
		createBody["HostConfig"] = Json::Value(Json::objectValue);
	auto &hostConfig = createBody["HostConfig"];

	if (!shellBind.empty())
	{
		if (!hostConfig["Binds"].isArray())
			hostConfig["Binds"] = Json::Value(Json::arrayValue);
		const auto &binds = hostConfig["Binds"];
		const bool already = std::any_of(binds.begin(), binds.end(), [&shellBind](const Json::Value &bind)
										 { return bind.isString() && Utility::startWith(bind.asString(), shellBind); });
		if (!already)
			hostConfig["Binds"].append(shellBind);
	}

	if (!m_dockerPorts.empty())
	{
		auto bindings = Json::Value(Json::objectValue);
		for (const auto &spec : m_dockerPorts)
		{
			const auto parsed = parseDockerPortSpec(spec);
			auto binding = Json::Value(Json::objectValue);
			binding["HostPort"] = parsed.hostPort;
			if (!parsed.hostIp.empty())
				binding["HostIp"] = parsed.hostIp;
			if (!bindings[parsed.containerPort].isArray())
				bindings[parsed.containerPort] = Json::Value(Json::arrayValue);
			bindings[parsed.containerPort].append(std::move(binding));
		}
		hostConfig["PortBindings"] = std::move(bindings);
	}
	if (!m_dockerVolumes.empty())
	{
		// Append to Binds (the shell script bind above); a wholesale assignment would unmount it.
		if (!hostConfig["Binds"].isArray())
			hostConfig["Binds"] = Json::Value(Json::arrayValue);
		for (const auto &bind : m_dockerVolumes)
			hostConfig["Binds"].append(bind);
	}
	if (!m_dockerNetwork.empty())
		hostConfig["NetworkMode"] = std::string(m_dockerNetwork);
}

void Application::terminate(std::shared_ptr<AppProcess> p)
{
	if (p)
	{
		const auto &runId = p->getUuid();
		m_runtime->update(
			[&](Runtime::Run &run)
			{
				if (run.id == runId &&
					(run.phase == Runtime::Run::Phase::Starting || run.phase == Runtime::Run::Phase::Running))
					run.phase = Runtime::Run::Phase::StopRequested;
			});
		p->terminate();
	}

	m_task.terminate();
}

void Application::onStartAccepted(const std::string &runId, pid_t pid)
{
	bool currentRun = false;
	TaskRequest::SupersededRequests supersededRequests;
	{
		auto processLock = m_process.synchronize();
		if (!(*processLock) || (*processLock)->getUuid() != runId)
			return;

		m_runtime->update(
			[&](Runtime::Run &state)
			{
				if (state.id != runId ||
					(state.phase != Runtime::Run::Phase::Starting && state.phase != Runtime::Run::Phase::StopRequested))
					return;
				// Bind the worker task endpoint before publishing Running, so SDK callers
				// cannot observe a runnable process whose key is not active yet.
				supersededRequests = m_task.activate((*processLock)->getKey());
				state.pid = pid;
				if (state.phase == Runtime::Run::Phase::Starting)
					state.phase = Runtime::Run::Phase::Running;
				currentRun = true;
			});
	}
	if (!currentRun)
		return;
	for (const auto &request : supersededRequests)
		if (request)
			request->interrupt();

	setLastError({});
	{
		const auto metrics = m_metrics;
		std::lock_guard guard(metrics->mutex);
		++metrics->starts;
		if (metrics->owner == this && metrics->startCount)
			metrics->startCount->metric().Increment();
	}
	// A start establishes liveness, not readiness: apps with a custom probe become
	// healthy only after HealthCheckTask observes success.
	health(m_healthCheckCmd.empty());
	Json::Value startPayload;
	startPayload["pid"] = (Json::Int64)pid;
	startPayload[JSON_KEY_process_uuid] = runId;
	if (auto *context = DaemonContext::instance())
		context->eventDispatcher().dispatch(eventAppName(), AppEventType::PROCESS_START, startPayload, m_namespace,
											m_ownerPrincipalId, getOwnerPermission(), true);
}

void Application::recordStartFailure(const std::string &runId, const std::string &error, bool onDemand, bool permanent)
{
	const auto now = std::chrono::system_clock::now();
	bool currentRun = false;
	m_runtime->update(
		[&](Runtime::Run &run)
		{
			if (run.id != runId ||
				(run.phase != Runtime::Run::Phase::Starting && run.phase != Runtime::Run::Phase::StopRequested))
				return;
			run.pid = INVALID_PID;
			run.phase = Runtime::Run::Phase::Completed;
			run.exitTime = now;
			run.restartEvaluationPending = false;
			if (permanent)
				run.startRejectedError = error;
			currentRun = true;
		});
	if (!currentRun)
		return;

	m_task.terminate();
	setLastError(error);
	health(false);
	LOG_WAR << "Application::recordStartFailure() application <" << m_name << "> run <" << runId
			<< "> failed to start: " << error;
	// A start rejection has no process-exit callback: complete observers here.
	completeRun(runId);
	if (onDemand)
	{
		m_runtime->suspendSchedule();
		return;
	}

	std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
	const auto run = m_runtime->load();
	if (!isEnabled() || run.lifecycleGeneration != m_runtime->lifecycleGeneration)
		return;
	const auto retryDelay = isRecurring() ? PERIODIC_RESPAWN_GAP : restartDelay();
	scheduleNext(now, now + retryDelay);
}

void Application::recordProcessExit(int code, bool naturalExit, AppProcess *reporter, long stdoutDispatchedBytes)
{
	const auto &runId = reporter->getUuid();
	const pid_t prevPid = reporter->lastPid();
	m_lastStdoutDispatchedBytes.store(stdoutDispatchedBytes, std::memory_order_release);
	std::string exitError;
	if (code == INVALID_RETURN_CODE)
	{
		// An unobserved exit is neither success nor failure: informational last_error only;
		// restart evaluation still runs so keepalive policies survive daemon restarts.
		if (naturalExit)
			exitError = "exit code unknown (daemon restarted during the run)";
	}
	else if (code != 0 && naturalExit)
	{
		const auto error = reporter->startError();
		exitError = error.empty() ? Utility::stringFormat("exited with return code: %d", code)
								  : Utility::stringFormat("exited with return code: %d, msg: %s", code, error.c_str());
		if (reporter->oomKilled())
			exitError += " (OOM kill)";
	}

	const auto now = std::chrono::system_clock::now();
	const bool dockerImagePull = !m_dockerImage.empty() && reporter->containerId().empty();
	bool currentRun = false;
	{
		// Commit lifecycle state before the best-effort output/event side effects below.
		std::lock_guard lifecycleGuard(m_runtime->lifecycleMutex);
		const bool enabled = isEnabled();
		m_runtime->update(
			[&](Runtime::Run &state)
			{
				if (state.id != runId)
					return;
				const bool currentGeneration = state.lifecycleGeneration == m_runtime->lifecycleGeneration;
				// A successful image pull is an intermediate run: the pull process has no container
				// ID, while an accepted container always publishes one before exiting.
				const bool imagePullCompleted = naturalExit && enabled && currentGeneration && code == 0 && dockerImagePull;
				state.pid = INVALID_PID;
				state.phase = Runtime::Run::Phase::Finalizing;
				state.exitTime = now;
				state.returnCode = code;
				state.restartEvaluationPending = naturalExit && enabled && currentGeneration && !imagePullCompleted;
				if (imagePullCompleted)
				{
					state.nextLaunch = now;
					state.scheduleIntent = Runtime::Run::ScheduleIntent::Armed;
				}
				currentRun = true;
			});
	}
	if (currentRun)
	{
		if (!exitError.empty())
			setLastError(exitError);
		health(false);
		m_task.terminate();
		// Run instances are one-shot: deregister shortly after exit (the grace keeps output
		// readable for late pollers). Managed apps keep their registration by design.
		if (isOneShot())
			scheduleRemoval(RUN_INSTANCE_EXIT_GRACE_SECONDS);
	}

	if (auto *context = DaemonContext::instance())
	{
		context->eventDispatcher().flushStdout(m_name, reporter, stdoutDispatchedBytes);
		Json::Value exitPayload;
		if (code != INVALID_RETURN_CODE)
			exitPayload["exit_code"] = (Json::Int64)code;
		exitPayload["pid"] = (Json::Int64)prevPid;
		exitPayload["last_error"] = currentRun ? getLastError() : std::move(exitError);
		context->eventDispatcher().dispatch(eventAppName(), AppEventType::PROCESS_EXIT, exitPayload, m_namespace,
											m_ownerPrincipalId, getOwnerPermission(), true);
	}
}

void Application::completeRun(const std::string &runId)
{
	std::list<Runtime::CompletionSubscription> callbacks;
	{
		std::lock_guard guard(m_runtime->runMutex);
		auto &run = m_runtime->run;
		if (run.id == runId && run.phase == Runtime::Run::Phase::Finalizing)
			run.phase = Runtime::Run::Phase::Completed;

		for (auto it = m_runtime->completionCallbacks.begin(); it != m_runtime->completionCallbacks.end();)
		{
			if (it->runId == runId)
			{
				auto current = it++;
				callbacks.splice(callbacks.end(), m_runtime->completionCallbacks, current);
			}
			else
			{
				++it;
			}
		}
	}

	for (auto &entry : callbacks)
	{
		try
		{
			entry.callback(false);
		}
		catch (...)
		{
			LOG_CRT << "Application::completeRun() FATAL: completion callback failed for run <" << runId << ">";
		}
	}
}

void Application::abandonPendingRunCompletions()
{
	std::list<Runtime::CompletionSubscription> callbacks;
	{
		std::lock_guard guard(m_runtime->runMutex);
		callbacks.splice(callbacks.end(), m_runtime->completionCallbacks);
	}
	for (auto &entry : callbacks)
	{
		try
		{
			entry.callback(true);
		}
		catch (...)
		{
			LOG_CRT << "Application::abandonPendingRunCompletions() FATAL: callback failed for run <" << entry.runId
					<< ">";
		}
	}
}

bool Application::usesProcessProof() const
{
	return m_kind == Kind::SystemAgent || (m_kind == Kind::System && m_name == WORKFLOW_APP_NAME);
}

std::shared_ptr<HMACVerifier> Application::issueProcessProof(const std::string &execUser,
															 std::map<std::string, std::string> &envMap) const
{
	auto proof = std::make_shared<HMACVerifier>();
	const auto shmPath = proof->writePSKToSHM(execUser);
	if (shmPath.empty())
		return nullptr;
	envMap[ENV_PSK_SHM] = shmPath;
	return proof;
}

void Application::activateProcessProof(const std::string &runId, const std::shared_ptr<HMACVerifier> &proof,
									   bool startAccepted)
{
	if (startAccepted)
	{
		auto processLock = m_process.synchronize();
		if (*processLock && (*processLock)->getUuid() == runId)
			m_processProof = proof;
	}
	// Polled asynchronously: the child reads the key and releases the segment;
	// an unread segment is cleaned up after the timeout.
	proof->waitPSKReadAsync();
}

Application::RunCompletionSubscription Application::subscribeRunCompletion(const std::string &processUuid,
																		   RunCompletionCallback callback)
{
	if (!callback)
		return INVALID_RUN_COMPLETION_SUBSCRIPTION;

	std::lock_guard guard(m_runtime->runMutex);
	const auto &run = m_runtime->run;
	if (run.id.empty() || (!processUuid.empty() && processUuid != run.id) || run.phase == Runtime::Run::Phase::Completed)
	{
		return INVALID_RUN_COMPLETION_SUBSCRIPTION;
	}

	const auto subscription = m_runtime->nextCompletionSubscription++;
	m_runtime->completionCallbacks.push_back({subscription, run.id, std::move(callback)});
	return subscription;
}

void Application::unsubscribeRunCompletion(RunCompletionSubscription subscription)
{
	if (subscription == INVALID_RUN_COMPLETION_SUBSCRIPTION)
		return;
	RunCompletionCallback removedCallback;
	{
		std::lock_guard guard(m_runtime->runMutex);
		for (auto it = m_runtime->completionCallbacks.begin(); it != m_runtime->completionCallbacks.end(); ++it)
		{
			if (it->id == subscription)
			{
				removedCallback = std::move(it->callback);
				m_runtime->completionCallbacks.erase(it);
				break;
			}
		}
	}
	// removedCallback and its captures are destroyed only here, after runMutex is released.
}

std::chrono::seconds Application::restartDelay(bool bypassesSchedule)
{
	// Crash-loop backoff applies only to long-running apps: periodic/cron runs are spaced
	// by their schedule already; a keepalive restart bypasses that and must throttle itself.
	if (isRecurring() && !bypassesSchedule)
	{
		return std::chrono::seconds(0);
	}

	auto run = m_runtime->load();
	const auto ranFor = (run.startTime && run.exitTime)
							? std::chrono::duration_cast<std::chrono::seconds>(*run.exitTime - *run.startTime)
							: std::chrono::seconds(0);
	return m_runtime->restartBackoff.onExit(ranFor);
}

void Application::scheduleNext(std::chrono::system_clock::time_point startFrom,
							   std::chrono::system_clock::time_point minNext)
{
	// startFrom is the grid read point; minNext floors the result (respawn gap, retry backoff).
	const auto next = m_timer->nextTime(startFrom);
	if (next == AppTimer::TIME_UNSET)
	{
		// The immutable start/end/daily schedule has no future occurrence.
		m_runtime->suspendSchedule();
		return;
	}
	scheduleStartAt(std::max(next, minNext));
}

void Application::scheduleStartAt(const std::chrono::system_clock::time_point &when)
{
	const static char fname[] = "Application::scheduleStartAt() ";

	// Record-only: no timer. The scheduler tick claims and starts it when `when` is
	// reached, keeping fork/exec off the shared timer thread.
	m_runtime->update(
		[&](Runtime::Run &run)
		{
			run.nextLaunch = when;
			run.scheduleIntent = Runtime::Run::ScheduleIntent::Armed;
		});
	LOG_DBG << fname << "Next start for <" << m_name << "> scheduled at " << DateTime::formatLocalTime(when);
}

std::uint64_t Application::consumeScheduledStart(const std::chrono::system_clock::time_point &now)
{
	if (!this->isEnabled())
	{
		m_runtime->suspendSchedule();
		return 0;
	}
	const auto next = m_runtime->load().nextLaunch;
	if (!next || now < *next)
		return 0;
	if (!m_timer->isInDailyTimeRange(now))
	{
		scheduleNext(now);
		return 0;
	}
	{
		auto processLock = m_process.synchronize();
		const auto &process = *processLock;
		if (process && !process->isFinalized())
		{
			const bool replaceRecurringRun =
				isRecurring() && process->isStartAccepted() && process->canReportExit() && process->running();
			if (!replaceRecurringRun)
				return 0;
		}
	}
	m_runtime->suspendSchedule();
	return m_runtime->lifecycleGeneration;
}

bool Application::sandboxApplies() const { return !isSystemProtected() && m_dockerImage.empty(); }

bool Application::containerWorkspaceApplies() const { return !isSystemProtected() && !m_dockerImage.empty(); }

std::string Application::effectiveWorkdir() const
{
	return effectiveSandboxMode() == SandboxMode::Off ? Utility::expandPathTokens(m_workdir) : sandboxWorkdir();
}

std::string Application::principalWorkspaceDir(const std::string &principalId)
{
	return Utility::principalWorkspaceDir(principalId);
}

std::string Application::ensureWorkspaceOwner(const std::string &workdir, const std::string &execUser)
{
	// The workspace belongs to the execution user: a changed user takes over the existing files.
	const auto tmpDir = (fs::path(workdir) / "tmp").string();
#if !defined(_WIN32)
	if (const auto ids = os::getUidByName(execUser); ids && (!ownedBy(workdir, ids->first) || !ownedBy(tmpDir, ids->first)))
	{
		if (!os::chown(workdir, execUser, "", true))
			return "failed to change the owner of the sandbox workspace <" + workdir + "> to <" + execUser + ">";
	}
#else
	(void)workdir;
	(void)execUser;
#endif
	return {};
}

std::string Application::createSandboxWorkspace(const std::string &workdir)
{
	// Parents stay daemon-owned and traverse-only; the workspace is private to the execution user.
	const auto traverseOnly = fs::perms::owner_all | fs::perms::group_exec | fs::perms::others_exec;
	// A concurrent first run of the same application may have created a component already.
	const auto ensure = [](const std::string &path, fs::perms perms)
	{
		std::error_code ec;
		return Utility::createDirectory(path, perms) || fs::is_directory(fs::path(path), ec);
	};
	const bool existed = fs::exists(workdir);
	const auto principalDir = fs::path(workdir).parent_path();
	const auto tmpDir = (fs::path(workdir) / "tmp").string();
	std::error_code ec;
	if (!ensure(principalDir.string(), traverseOnly) || !ensure(workdir, fs::perms::owner_all) ||
		!ensure(tmpDir, fs::perms::owner_all))
	{
		return "failed to create the sandbox workspace <" + workdir + ">";
	}
	fs::permissions(principalDir, traverseOnly, ec);
	for (const auto &path : {workdir, tmpDir})
	{
		std::error_code permError;
		fs::permissions(path, fs::perms::owner_all, fs::perm_options::replace, permError);
		if (permError)
			return "failed to set permissions on the sandbox workspace <" + path + ">";
	}
	m_sandboxWorkspaceCreated = !existed;
	return {};
}

std::string Application::prepareSandboxRun(SandboxSpec &sandbox, const std::string &workdir,
										   std::map<std::string, std::string> &envMap)
{
	const auto mode = std::string("sandbox mode <") + sandboxModeName(sandbox.mode) + ">";
	if (!m_workdir.empty())
		return "working_dir must be empty: " + mode + " assigns the workspace <" + workdir + ">";
	const auto execUser = getExecUser();
	if (os::getUid() == 0 && (execUser.empty() || execUser == "root"))
		return mode + " requires a non-root execution_user";
	const auto sudoUser = sudoLoginUser();
	if (!sudoUser.empty() && sandbox.mode == SandboxMode::Strict)
		return mode + " cannot be combined with session_login";
	if (!sudoUser.empty() && os::getUid() != 0)
		return mode + " cannot switch users with session_login: no_new_privs blocks sudo";

	const auto ownerError = ensureWorkspaceOwner(workdir, execUser);
	if (!ownerError.empty())
		return ownerError;
	envMap.emplace("TMPDIR", (fs::path(workdir) / "tmp").string());
	envMap.emplace("HOME", workdir);
	return {};
}

const std::string Application::getExecUser() const
{
	if (m_kind == Kind::SystemAgent)
	{
		return "";
	}

#if defined(_WIN32)
	return "";
#else
	const bool switchingDisabled = Configuration::instance()->getDisableExecUser();
	std::string executeUser = switchingDisabled ? std::string() : m_executionUser;
	// System apps keep the daemon identity unless they select a user.
	if (executeUser.empty() && !switchingDisabled && m_kind != Kind::System)
	{
		executeUser = Configuration::instance()->getDefaultExecUser();
	}

	if (executeUser.empty())
	{
		// A container maps only an explicitly chosen user: a daemon-user fallback would override
		// the image's own USER with a name most images do not define.
		if (m_dockerImage.empty())
		{
			static const auto osUser = os::getUsernameByUid();
			executeUser = osUser;
		}
	}
	return executeUser;
#endif
}

const std::string &Application::getCmdLine() const
{
	if (m_shellAppFile)
	{
		return m_shellAppFile->getShellStartCmd();
	}
	return m_commandLine;
}

std::map<std::string, std::string> Application::getMergedEnvMap() const
{
	std::map<std::string, std::string> envMap;
	for (const auto &[key, value] : m_envMap)
	{
		envMap[key] = Utility::expandPathTokens(value);
	}
	for (const auto &[key, value] : m_secEnvMap)
	{
		envMap[key] = value;
	}
	return envMap;
}

std::string Application::sudoLoginUser() const
{
	if (m_dockerImage.empty() && m_shellAppFile && m_shellAppFile->isUsingSudo())
		return m_shellAppFile->sudoUser();
	return "";
}

void Application::setLastError(const std::string &error)
{
	const static char fname[] = "Application::setLastError() ";

	auto lockedStr = m_lastError.synchronize();
	if (error != *lockedStr)
	{
		if (!error.empty())
		{
			*lockedStr = Utility::stringFormat("%s %s", DateTime::formatLocalTime(std::chrono::system_clock::now()).c_str(),
											   error.c_str());
			LOG_DBG << fname << "Last error for <" << getName() << ">: " << error;
		}
		else
		{
			*lockedStr = "";
		}
	}
}

const std::string Application::getLastError() const
{
	auto lockedStr = m_lastError.synchronize();
	return *lockedStr;
}

void Application::setUnavailableError()
{
	if (!this->isEnabled())
	{
		setLastError("not enabled");
	}
	else
	{
		setLastError("outside valid time range");
	}
}

void Application::syncStateMetrics()
{
	const auto metrics = m_metrics;
	std::lock_guard guard(metrics->mutex);
	if (metrics->owner != this)
		return;
	const auto run = m_runtime->load();
	const bool processRunning = run.pid != INVALID_PID && (run.phase == Runtime::Run::Phase::Running ||
														   run.phase == Runtime::Run::Phase::StopRequested);
	if (metrics->appPid)
		metrics->appPid->metric().Set(processRunning ? run.pid : 0);
	if (metrics->enabled)
		metrics->enabled->metric().Set(getStatus() == STATUS::ENABLED ? 1 : 0);
	if (metrics->running)
		metrics->running->metric().Set(processRunning ? 1 : 0);
	if (metrics->healthy)
		metrics->healthy->metric().Set(processRunning && health() == 0 ? 1 : 0);
}

void Application::resetMetricHandles(MetricsState &metrics)
{
	metrics.startCount.reset();
	metrics.collectionError.reset();
	metrics.appPid.reset();
	metrics.memory.reset();
	metrics.cpu.reset();
	metrics.fileDesc.reset();
	metrics.enabled.reset();
	metrics.running.reset();
	metrics.healthy.reset();
}

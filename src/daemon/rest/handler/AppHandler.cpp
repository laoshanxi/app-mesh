#include "AppHandler.h"

#include "../../DaemonContext.h"

#include <chrono>
#include <set>

#include "../../../common/DurationParse.h"
#include "../../../common/Utility.h"
#include "../../../common/json.h"
#include "../../Configuration.h"
#include "../../application/Application.h"
#include "../../security/AccessTokenStore.h"
#include "../../security/AuthorizationEngine.h"
#include "../../security/SecretProtector.h"
#include "../../security/Security.h"
#include "../../security/TenancyStore.h"
#include "../HandlerUtils.h"
#include "../RestParams.h"
#include "../event/EventTypes.h"
#include "../http/HttpRequest.h"
#include "../http/ReplyContext.h"

namespace
{
	const std::set<std::string> &applicationInputKeys()
	{
		static const std::set<std::string> keys = {
			JSON_KEY_APP_name,
			JSON_KEY_APP_namespace,
			"namespace_uid",
			JSON_KEY_APP_command,
			JSON_KEY_APP_docker_image,
			JSON_KEY_APP_docker_ports,
			JSON_KEY_APP_docker_volumes,
			JSON_KEY_APP_docker_network,
			JSON_KEY_APP_description,
			JSON_KEY_APP_working_dir,
			JSON_KEY_APP_health_check_cmd,
			JSON_KEY_APP_env,
			JSON_KEY_APP_secret_env,
			JSON_KEY_APP_metadata,
			JSON_KEY_APP_stdin,
			JSON_KEY_APP_behavior,
			JSON_KEY_APP_permission,
			JSON_KEY_APP_enabled,
			JSON_KEY_APP_system,
			JSON_KEY_APP_startup_phase,
			JSON_KEY_APP_depends_on,
			JSON_KEY_APP_shell,
			JSON_KEY_APP_session_login,
			JSON_KEY_APP_owner_principal_id,
			JSON_KEY_APP_owner,
			JSON_KEY_APP_from_recover,
			JSON_KEY_APP_execution_user,
			JSON_KEY_APP_daily_limitation,
			JSON_KEY_APP_resource_limit,
			JSON_KEY_APP_stdout_backup_count,
			JSON_KEY_APP_stop_grace_period,
			JSON_KEY_APP_cron_schedule,
			JSON_KEY_APP_interval,
			JSON_KEY_APP_start_time,
			JSON_KEY_APP_end_time,
			JSON_KEY_APP_owner_display_name,
			JSON_KEY_APP_pid,
			JSON_KEY_APP_pid_user,
			JSON_KEY_APP_return_code,
			JSON_KEY_APP_memory,
			JSON_KEY_APP_cpu,
			JSON_KEY_APP_fd,
			JSON_KEY_APP_pstree,
			JSON_KEY_APP_container_id,
			JSON_KEY_APP_health,
			JSON_KEY_APP_starts,
			JSON_KEY_APP_register_time,
			JSON_KEY_APP_last_start,
			JSON_KEY_APP_last_exit,
			JSON_KEY_APP_next_start_time,
			JSON_KEY_APP_last_error,
			JSON_KEY_APP_stdout_dispatched_bytes,
			"register_time_TEXT",
			"start_time_TEXT",
			"end_time_TEXT",
			"last_start_time_TEXT",
			"last_exit_time_TEXT",
			"next_start_time_TEXT",
			JSON_KEY_APP_waiting_for,
			JSON_KEY_APP_sandbox_mode,
			JSON_KEY_APP_sandbox_workdir,
			JSON_KEY_APP_task_id,
			JSON_KEY_APP_task_status,
			JSON_KEY_APP_stdout_file_count,
			"subscription_id",
		};
		return keys;
	}

	std::function<bool()> subscriptionTokenValidator(const std::shared_ptr<HttpRequest> &message)
	{
		const auto authorization = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_JWT_Authorization));
		if (authorization.empty())
			return {};
		try
		{
			const auto bearer = Security::validatedBearerToken(authorization);
			if (!AccessTokenStore::isAccessToken(bearer))
				return {};
			return [bearer]()
			{
				try
				{
					Security::instance()->authenticate(bearer);
					return true;
				}
				catch (...)
				{
					return false;
				}
			};
		}
		catch (...)
		{
			return {};
		}
	}

	std::string unknownApplicationFields(const Json::Value &jsonApp)
	{
		const auto &known = applicationInputKeys();
		std::string unknown;
		for (const auto &key : jsonApp.getMemberNames())
		{
			if (known.count(key) != 0)
				continue;
			if (!unknown.empty())
				unknown += ", ";
			unknown += key;
			if (known.count(key + "s") != 0)
				unknown += " (did you mean \"" + key + "s\"?)";
		}
		return unknown;
	}

	std::set<std::string> principalPermissions(const DaemonContext &context, const std::string &principalId)
	{
		try
		{
			if (context.security())
				return context.security()->permissions(principalId);
		}
		catch (const std::exception &)
		{
		}
		return {};
	}

	bool definitionIsContainer(const Json::Value &definition)
	{
		return !Utility::stdStringTrim(GET_JSON_STR_VALUE(definition, JSON_KEY_APP_docker_image)).empty();
	}

	constexpr std::int64_t SYNC_RUN_REPLY_GRACE_MS = 1500;
	class HttpRequestSyncRun final : public HttpRequestAutoCleanup, public TimerHandler
	{
	public:
		HttpRequestSyncRun(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj)
			: HttpRequestAutoCleanup(message, appObj), m_timerResponseId(INVALID_TIMER_ID), m_httpRequestReplyFlag(false)
		{
		}

		~HttpRequestSyncRun() override { HttpRequest::reply(web::http::status_codes::ServiceUnavailable); }

		void initTimeout(int timeoutSeconds)
		{
			if (timeoutSeconds <= 0)
				return;
			registerTimer(m_timerResponseId, 1000L * timeoutSeconds + SYNC_RUN_REPLY_GRACE_MS, 0, "HttpRequestSyncRun",
						  std::bind(&HttpRequestSyncRun::onTimerResponse, this));
		}

		void abandonFailedStart()
		{
			cancelTimer(m_timerResponseId);
			m_httpRequestReplyFlag.store(true);
		}

	private:
		bool onTimerResponse()
		{
			HttpRequest::reply(
				web::http::status_codes::RequestTimeout,
				Utility::text2json("run timed out: the application did not finish within the requested timeout"));
			return false;
		}

		bool reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
				   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
				   const std::string &bodyType) const override
		{
			const_cast<HttpRequestSyncRun *>(this)->cancelTimer(m_timerResponseId);
			if (!m_httpRequestReplyFlag.exchange(true))
				return HttpRequest::reply(requestUri, uuid, body, headers, status, bodyType);
			return false;
		}

		mutable std::atomic_long m_timerResponseId;
		mutable std::atomic<bool> m_httpRequestReplyFlag;
	};
}

AppHandler::AppHandler(DaemonContext &context) : RestBase(context) {}

void AppHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::GET, REST_PATH_APP_VIEW, "", std::bind(&AppHandler::apiAppView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_APP_OUT_VIEW, "",
					std::bind(&AppHandler::apiAppOutputView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_APP_ALL_VIEW, "", std::bind(&AppHandler::apiAppsView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_APP_HEALTH, "", std::bind(&AppHandler::apiHealth, this, _1, _2));

	router.addRoute(web::http::methods::PUT, REST_PATH_APP_ADD, "", std::bind(&AppHandler::apiAppAdd, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_APP_ENABLE, "", std::bind(&AppHandler::apiAppEnable, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_APP_DISABLE, "",
					std::bind(&AppHandler::apiAppDisable, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_APP_DELETE, "", std::bind(&AppHandler::apiAppDelete, this, _1, _2));

	router.addRoute(web::http::methods::POST, REST_PATH_APP_RUN, "", std::bind(&AppHandler::apiRun, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_APP_INPUT, "", std::bind(&AppHandler::apiAppInput, this, _1, _2));

	router.addRoute(web::http::methods::POST, REST_PATH_APP_SUBSCRIBE, "",
					std::bind(&AppHandler::apiAppSubscribe, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_APP_SUBSCRIBE_ALL, "",
					std::bind(&AppHandler::apiAppSubscribe, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_APP_SUBSCRIBE, "",
					std::bind(&AppHandler::apiAppUnsubscribe, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_APP_SUBSCRIBE_ALL, "",
					std::bind(&AppHandler::apiAppUnsubscribe, this, _1, _2));
}

void AppHandler::apiAppView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(principalId, namespaceName);
	const auto &appName = params.at("app");
	const auto app = m_context.configuration()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "view", principalId);
	auto response = app->AsJson(true);
	addOwnerDisplayName(response);
	message->reply(web::http::status_codes::OK, response);
}

void AppHandler::apiAppOutputView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(principalId, namespaceName);
	const auto &appName = params.at("app");

	const auto app = m_context.configuration()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "output", principalId);
	if (app->isSystemProtected())
	{
		AuthorizationEngine::Request request;
		request.principalId = principalId;
		request.action = "edit";
		request.resourceType = "apps";
		request.namespaceName = app->getNamespace();
		request.resourceName = app->getName();
		request.ownerPrincipalId = app->getOwnerPrincipalId();
		request.legacyPermission = app->getOwnerPermission();
		if (!AuthorizationEngine::instance().decide(request).allow)
			throw AuthorizationException(
				Utility::stringFormat("Principal is not allowed to read system application <%s> output", appName.c_str()));
	}
	auto delayRequest = std::make_shared<HttpRequestOutputView>(message, app);
	delayRequest->init();
}

void AppHandler::apiAppsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const auto tokenUser = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(tokenUser, namespaceName);
	auto response = m_context.configuration()->serializeApplication(true, tokenUser, true, namespaceName);
	addOwnerDisplayNames(response);
	message->reply(web::http::status_codes::OK, response);
}

void AppHandler::apiAppAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "AppHandler::apiAppAdd() ";

	const auto tokenUser = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(tokenUser, namespaceName, "application write");
	if (message->m_body && message->m_body->size() > MAX_APP_DEFINITION_SIZE)
	{
		message->reply(web::http::status_codes::RequestEntityTooLarge,
					   Utility::text2json("application definition exceeds the 4 MB size limit"));
		return;
	}
	auto jsonApp = message->extractJsonObject();
	if (const auto unknown = unknownApplicationFields(jsonApp); !unknown.empty())
	{
		throw std::invalid_argument("unknown application field(s): " + unknown +
									"; see the Application schema in the REST API documentation");
	}
	jsonApp.removeMember(JSON_KEY_APP_from_recover);
	if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_namespace))
	{
		if (!jsonApp[JSON_KEY_APP_namespace].isString() ||
			Utility::stdStringTrim(jsonApp[JSON_KEY_APP_namespace].asString()) != namespaceName)
			throw std::invalid_argument("application namespace must match the request namespace");
	}
	jsonApp[JSON_KEY_APP_namespace] = namespaceName;

	const auto &urlName = params.at("app");
	const auto bodyName = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_name);
	if (bodyName.empty())
		throw std::invalid_argument("application name is required in the request body");
	if (urlName != bodyName)
		throw std::invalid_argument("application name in the URL and the request body must match");

	auto appName = normalizeAppName(bodyName);
	jsonApp[JSON_KEY_APP_name] = appName;
	LOG_DBG << fname << "Registering application <" << appName << ">";
	requireContainerAppForDockerScope(principalPermissions(m_context, tokenUser), definitionIsContainer(jsonApp),
									  "register");
	auto config = m_context.configuration();
	const auto observed = config->getAppInNamespace(appName, namespaceName, false);
	const bool manageAll = principalHasPermission(tokenUser, PERMISSION_KEY_app_manage_all);
	if (observed)
	{
		checkAppAccessPermission(message, observed, "edit", tokenUser);
	}
	else
	{
		AuthorizationEngine::Request request;
		request.principalId = tokenUser;
		request.action = "edit";
		request.resourceType = "apps";
		request.namespaceName = namespaceName;
		request.resourceName = appName;
		request.legacyPermission = 0;
		request.legacyGlobalPermission = namespaceName == "default" ? PERMISSION_KEY_app_reg : "";
		request.concreteResource = false;
		if (!AuthorizationEngine::instance().decide(request).allow)
		{
			throw AuthorizationException(
				Utility::stringFormat("Principal <%s> is not allowed to create applications in namespace <%s>",
									  tokenUser.c_str(), namespaceName.c_str()));
		}
	}

	if (!config->caseInsensitiveNameConflict(appName).empty())
	{
		message->reply(
			web::http::status_codes::Conflict,
			Utility::text2json("application name conflicts with an existing application that differs only by letter case"));
		return;
	}

	auto subscribeEvents = RestParams(*message).string("subscribe_events");
	uint32_t eventMask = 0;
	if (!subscribeEvents.empty())
	{
		eventMask = parseEventMask(subscribeEvents);
		if (eventMask == 0)
		{
			message->reply(web::http::status_codes::BadRequest,
						   Utility::text2json("No valid event types in subscribe_events: " + subscribeEvents));
			return;
		}
	}

	auto ownerPrincipalId = tokenUser;
	const auto requestedOwner = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_owner_principal_id);
	if (!requestedOwner.empty() && manageAll)
	{
		const auto target = m_context.security()->principal(requestedOwner);
		if (!target->active())
			throw std::invalid_argument("owner_principal_id must reference an active principal: " + requestedOwner);
		ownerPrincipalId = target->id();
		LOG_INF << fname << "Application <" << appName << "> owner set to <" << ownerPrincipalId << "> by <" << tokenUser
				<< ">";
	}
	else if (observed && !observed->getOwnerPrincipalId().empty() && observed->getOwnerPrincipalId() != tokenUser)
	{
		ownerPrincipalId = observed->getOwnerPrincipalId();
	}
	jsonApp[JSON_KEY_APP_owner_principal_id] = ownerPrincipalId;
	if (eventMask != 0)
	{
		requireEngineDecision(tokenUser, "subscribe", "apps", namespaceName, appName, ownerPrincipalId,
							  observed ? observed->getOwnerPermission() : 11, observed != nullptr);
	}
	jsonApp.removeMember(JSON_KEY_APP_execution_user);
	const auto executionUser = m_context.security()->principal(ownerPrincipalId)->executionUser();
	if (!executionUser.empty())
		jsonApp[JSON_KEY_APP_execution_user] = executionUser;
	std::string subId;
	Json::Value result;
	bool stale = false;
	try
	{
		{
			const auto mutation = config->lockAppMutation();
			if (!config->isCurrentApp(appName, observed))
				stale = true;
			else if (eventMask != 0)
			{
				ConnectionKey connKey;
				DeliveryCallback deliveryCb;
				if (buildDeliveryCallback(message, connKey, deliveryCb))
					subId = m_context.eventDispatcher().subscribe(appName, eventMask, tokenUser, std::move(deliveryCb),
																  connKey, namespaceName, "subscribe", {},
																  subscriptionTokenValidator(message));
			}
		}
		if (stale)
		{
			message->reply(web::http::status_codes::Conflict, Utility::text2json("application name is already in use"));
			return;
		}
		else
		{
			std::string startError;
			auto app = config->addApp(jsonApp, true, observed, true, &startError);
			if (!app)
			{
				if (!subId.empty())
					m_context.eventDispatcher().unsubscribe(subId);
				message->reply(web::http::status_codes::Conflict, Utility::text2json("application name is already in use"));
				return;
			}
			if (startError.empty() && app->isEnabled() && !app->hasActiveRun() && app->lastStartRejected())
			{
				const auto lastError = app->getLastError();
				startError = lastError.empty() ? "application start rejected" : lastError;
			}
			if (!startError.empty())
			{
				config->disableApp(appName, app.get());
				if (!observed && config->removeApp(appName, app.get()))
					app->removeDefinitionWorkspaces();
				throw std::invalid_argument(startError);
			}
			result = app->AsJson(true);
		}
		if (!subId.empty())
		{
			result["subscription_id"] = subId;
		}
		addOwnerDisplayName(result);
		message->reply(web::http::status_codes::OK, result);
	}
	catch (...)
	{
		if (!subId.empty())
		{
			m_context.eventDispatcher().unsubscribe(subId);
		}
		throw;
	}
}

void AppHandler::apiAppEnable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application control");
	const auto &appName = params.at("app");
	auto config = m_context.configuration();
	const auto app = config->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "control", principalId);
	if (app->isOneShot())
		throw ConflictException(Utility::stringFormat(
			"application <%s> is a one-shot run instance; enable/disable only applies to registered applications",
			appName.c_str()));
	requireContainerAppForDockerScope(principalPermissions(m_context, principalId), app->isContainerized(), "start");
	bool stale = false;
	{
		const auto mutation = config->lockAppMutation();
		if (!config->isCurrentApp(appName, app))
			stale = true;
		else
			config->enableApp(appName);
	}
	if (stale)
	{
		message->reply(web::http::status_codes::Conflict);
		return;
	}
	std::string startError;
	app->execute(nullptr, false, &startError);
	if (startError.empty() && app->isEnabled() && !app->hasActiveRun() && app->lastStartRejected())
	{
		const auto lastError = app->getLastError();
		startError = lastError.empty() ? "application start rejected" : lastError;
	}
	if (!startError.empty())
	{
		config->disableApp(appName, app.get());
		throw std::invalid_argument(startError);
	}
	auto result = app->AsJson(true);
	addOwnerDisplayName(result);
	message->reply(web::http::status_codes::OK, result);
}

void AppHandler::apiAppDisable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application control");
	const auto &appName = params.at("app");
	auto config = m_context.configuration();
	const auto app = config->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "control", principalId);
	if (app->isOneShot())
		throw ConflictException(Utility::stringFormat(
			"application <%s> is a one-shot run instance; enable/disable only applies to registered applications",
			appName.c_str()));
	if (!config->disableApp(appName, app.get()))
	{
		message->reply(web::http::status_codes::Conflict);
		return;
	}
	message->reply(web::http::status_codes::OK, Utility::text2json(std::string("Disable <") + appName + "> success."));
}

void AppHandler::apiAppDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "AppHandler::apiAppDelete() ";
	const auto tokenUser = permissionCheck(message, "");
	const auto &appName = params.at("app");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(tokenUser, namespaceName, "application delete");

	auto config = m_context.configuration();
	auto app = config->getAppInNamespace(appName, namespaceName, false);
	if (!app)
	{
		throw NotFoundException("No such application");
	}
	else
	{
		if (app->isSystemProtected())
			throw AuthorizationException("system applications cannot be removed through the application API");
		std::string dependents;
		for (const auto &other : config->getApps())
		{
			if (other && other->getName() != appName && other->getNamespace() == app->getNamespace())
			{
				for (const auto &dependency : other->dependsOn())
				{
					if (dependency == appName)
					{
						if (!dependents.empty())
							dependents += ", ";
						dependents += other->getName();
						break;
					}
				}
			}
		}
		if (!dependents.empty())
		{
			throw std::invalid_argument("application <" + appName + "> is a depends_on target of: " + dependents +
										"; remove or update those applications first");
		}

		checkAppAccessPermission(message, app, "delete", tokenUser);
		if (!config->removeApp(appName, app.get()))
		{
			message->reply(web::http::status_codes::Conflict);
			return;
		}
		LOG_INF << fname << "Principal <" << tokenUser << "> cascading run instances of <" << appName << ">";
		const auto removedInstances = config->removeRunInstances(appName);
		if (removedInstances < 0)
		{
			message->reply(web::http::status_codes::Conflict,
						   Utility::text2json(Utility::stringFormat("Application <%s> removed, but its run instances kept "
																	"re-registering; retry the delete",
																	appName.c_str())));
			return;
		}
		app->removeDefinitionWorkspaces();
		message->reply(web::http::status_codes::OK,
					   Utility::text2json(Utility::stringFormat("Application <%s> removed.", appName.c_str())));
	}
}

void AppHandler::apiRun(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	if (RestParams(*message).isSyncRun())
		apiRunSync(message);
	else
		apiRunAsync(message);
}

void AppHandler::apiHealth(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(principalId, namespaceName);
	const auto &appName = params.at("app");
	const auto app = m_context.configuration()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "view", principalId);
	auto health = app->health();
	auto body = std::to_string(health);
	message->reply(web::http::status_codes::OK, body);
}

void AppHandler::apiAppInput(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application input");

	const auto &appName = params.at("app");

	auto app = m_context.configuration()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "control", principalId);
	const bool closePipe = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_Input_Close)) == "true";
	const auto processUuid = message->m_query.count(HTTP_QUERY_KEY_process_uuid) != 0
								 ? message->m_query.at(HTTP_QUERY_KEY_process_uuid)
								 : std::string();
	const auto written = app->writeStdin(*message->m_body, closePipe, processUuid);
	Json::Value result;
	result["bytes_written"] = (Json::Int64)written;
	if (closePipe)
		result["closed"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void AppHandler::apiAppSubscribe(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	REST_INFO_PRINT;
	const auto userName = permissionCheck(message, "");

	std::string appName = "*";
	std::string subscriptionNamespace;
	auto config = m_context.configuration();
	std::shared_ptr<Application> observed;
	const auto appParam = params.find("app");
	if (appParam != params.end())
	{
		const auto namespaceName = resolveNamespace(message);
		requireSystemNamespaceReadAccess(userName, namespaceName);
		appName = appParam->second;
		observed = config->getAppInNamespace(appName, namespaceName);
		checkAppAccessPermission(message, observed, "subscribe", userName);
		subscriptionNamespace = observed->getNamespace();
	}
	else
	{
		const auto header = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_AppMesh_Namespace));
		const auto query = message->m_query.count(HTTP_QUERY_KEY_namespace) != 0
							   ? Utility::stdStringTrim(message->m_query.at(HTTP_QUERY_KEY_namespace))
							   : std::string();
		if (!header.empty() || !query.empty())
		{
			subscriptionNamespace = resolveNamespaceValue(header, query);
			requireSystemNamespaceReadAccess(userName, subscriptionNamespace);
		}
		else if (principalHasPermission(userName, PERMISSION_KEY_view_all_app))
		{
			subscriptionNamespace.clear();
		}
		else
		{
			subscriptionNamespace = "default";
		}
		requireEngineDecision(userName, "subscribe", "apps", subscriptionNamespace, "", "", 11, false);
	}

	auto events = RestParams(*message).string("events");
	uint32_t eventMask = parseEventMask(events);
	if (eventMask == 0)
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("No valid event types in: " + events));
		return;
	}

	ConnectionKey connKey;
	DeliveryCallback deliveryCb;
	if (!buildDeliveryCallback(message, connKey, deliveryCb))
	{
		message->reply(web::http::status_codes::MethodNotAllowed,
					   Utility::text2json("Subscribe requires a persistent connection (TCP or WebSocket)"));
		return;
	}

	std::unique_lock<std::recursive_mutex> mutation;
	if (observed)
	{
		mutation = config->lockAppMutation();
		if (!config->isCurrentApp(appName, observed))
		{
			mutation.unlock();
			message->reply(web::http::status_codes::Conflict);
			return;
		}
	}
	auto subId = m_context.eventDispatcher().subscribe(appName, eventMask, userName, std::move(deliveryCb), connKey,
													   subscriptionNamespace, "subscribe", {},
													   subscriptionTokenValidator(message));
	if (mutation.owns_lock())
		mutation.unlock();

	Json::Value result;
	result["subscription_id"] = subId;
	result["app_name"] = appName;
	Json::Value eventList = Json::Value(Json::arrayValue);
	for (uint32_t bit = 0x01; bit <= static_cast<uint32_t>(AppEventType::APP_REMOVED); bit <<= 1)
	{
		if (eventMask & bit)
			eventList.append(eventTypeToString(static_cast<AppEventType>(bit)));
	}
	result["events"] = eventList;
	message->reply(web::http::status_codes::OK, result);
}

void AppHandler::apiAppUnsubscribe(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	REST_INFO_PRINT;
	const auto userName = permissionCheck(message, "");

	auto subId = RestParams(*message).string("subscription_id");
	if (subId.empty())
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("Missing query parameter: subscription_id"));
		return;
	}

	if (m_context.eventDispatcher().unsubscribe(subId, userName))
	{
		message->reply(web::http::status_codes::OK, Utility::text2json("unsubscribed"));
	}
	else
	{
		message->reply(web::http::status_codes::NotFound,
					   Utility::text2json(std::string("Subscription not found: ") + subId));
	}
}

std::shared_ptr<Application> AppHandler::parseAndRegRunApp(const std::shared_ptr<HttpRequest> &message, int &runTimeout,
														   const std::string &routePermission)
{
	const static char fname[] = "AppHandler::parseAndRegRunApp() ";

	const auto callerPrincipalId = permissionCheck(message, "");
	const auto requestNamespace = resolveNamespace(message);
	requireSystemNamespaceAdmin(callerPrincipalId, requestNamespace, "application run");
	auto jsonApp = message->extractJsonObject();
	int bodyTimeout = DEFAULT_RUN_APP_TIMEOUT_SECONDS;
	if (jsonApp.isMember(HTTP_QUERY_KEY_timeout))
	{
		const auto &timeoutValue = jsonApp[HTTP_QUERY_KEY_timeout];
		if (!timeoutValue.isInt())
			throw std::invalid_argument(std::string(HTTP_QUERY_KEY_timeout) + " must be an integer number of seconds");
		bodyTimeout = timeoutValue.asInt();
		if (bodyTimeout < 0 || bodyTimeout > MAX_RUN_APP_TIMEOUT_SECONDS)
			throw std::invalid_argument(Utility::stringFormat("%s must be an integer within 0-%d seconds",
															  HTTP_QUERY_KEY_timeout, MAX_RUN_APP_TIMEOUT_SECONDS));
		jsonApp.removeMember(HTTP_QUERY_KEY_timeout);
	}
	if (const auto unknown = unknownApplicationFields(jsonApp); !unknown.empty())
	{
		throw std::invalid_argument("unknown application field(s): " + unknown +
									"; see the Application schema in the REST API documentation");
	}
	jsonApp.removeMember(JSON_KEY_APP_from_recover);
	if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_namespace))
	{
		if (!jsonApp[JSON_KEY_APP_namespace].isString() ||
			Utility::stdStringTrim(jsonApp[JSON_KEY_APP_namespace].asString()) != requestNamespace)
			throw std::invalid_argument("application namespace must match the request namespace");
	}
	if (GET_JSON_BOOL_VALUE(jsonApp, JSON_KEY_APP_system))
		throw AuthorizationException("system applications cannot be registered through the application API");
	auto clientProvideAppName = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_name);
	std::shared_ptr<Application> fromApp;
	if (clientProvideAppName.length() > 0)
	{
		clientProvideAppName = normalizeAppName(clientProvideAppName);
		jsonApp[JSON_KEY_APP_name] = clientProvideAppName;
		fromApp = m_context.configuration()->getAppInNamespace(clientProvideAppName, requestNamespace, false);
		if (fromApp)
		{
			if (fromApp->isSystemProtected())
				throw AuthorizationException("system applications cannot be used as on-demand run templates");
			checkAppAccessPermission(message, fromApp, "run", callerPrincipalId);
			const auto callerPermissions = principalPermissions(m_context, callerPrincipalId);
			if (callerPermissions.count(routePermission) == 0 &&
				callerPermissions.count(PERMISSION_KEY_app_manage_all) == 0)
			{
				AuthorizationEngine::Request request;
				request.principalId = callerPrincipalId;
				request.action = "run";
				request.resourceType = "apps";
				request.namespaceName = fromApp->getNamespace();
				request.resourceName = fromApp->getName();
				request.legacyPermission = 0;
				request.concreteResource = false;
				if (!AuthorizationEngine::instance().decide(request).allow)
				{
					throw AuthorizationException(Utility::stringFormat(
						"Principal <%s> is not allowed to run applications without permission <%s>",
						callerPrincipalId.c_str(), routePermission.c_str()));
				}
			}
			auto existApp = fromApp->AsJson(false);
			std::set<std::string> clientEnvKeys;
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_command))
			{
				throw std::invalid_argument(Utility::stringFormat(
					"Should not specify command for an existing application <%s>", clientProvideAppName.c_str()));
			}
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_stdin))
			{
				existApp[JSON_KEY_APP_stdin] = jsonApp[JSON_KEY_APP_stdin];
			}
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_metadata))
			{
				existApp[JSON_KEY_APP_metadata] = jsonApp[JSON_KEY_APP_metadata];
			}
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_env))
			{
				Json::Value mergedEnv = Json::Value(Json::objectValue);
				if (HAS_JSON_FIELD(existApp, JSON_KEY_APP_env))
				{
					mergedEnv = existApp[JSON_KEY_APP_env];
				}
				const auto &clientEnv = jsonApp[JSON_KEY_APP_env];
				for (const auto &envName : clientEnv.getMemberNames())
				{
					mergedEnv[envName] = clientEnv[envName];
					clientEnvKeys.insert(envName);
				}
				existApp[JSON_KEY_APP_env] = std::move(mergedEnv);
			}
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_secret_env))
			{
				existApp[JSON_KEY_APP_secret_env] = jsonApp[JSON_KEY_APP_secret_env];
			}
			else if (HAS_JSON_FIELD(existApp, JSON_KEY_APP_secret_env))
			{
				Json::Value decrypted = Json::Value(Json::objectValue);
				const auto &secretEnvs = existApp[JSON_KEY_APP_secret_env];
				for (const auto &envName : secretEnvs.getMemberNames())
				{
					if (clientEnvKeys.count(envName) != 0)
						continue;
					const std::string context = fromApp->getName() + '\0' + envName;
					decrypted[envName] = SecretProtector::instance().unprotect(secretEnvs[envName].asString(), context);
				}
				existApp[JSON_KEY_APP_secret_env] = std::move(decrypted);
			}
			existApp[JSON_KEY_APP_name] = m_context.configuration()->generateRunAppName(clientProvideAppName);
			existApp[JSON_KEY_APP_run_base] = clientProvideAppName;
			existApp[JSON_KEY_APP_owner_principal_id] = callerPrincipalId;
			existApp.removeMember(JSON_KEY_APP_depends_on);
			jsonApp = std::move(existApp);
		}
		else
		{
			if (!HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_command) && !HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_docker_image))
			{
				throw NotFoundException(Utility::stringFormat("unknown application <%s>", clientProvideAppName.c_str()));
			}
		}
	}
	else
	{
		jsonApp[JSON_KEY_APP_name] = Utility::shortID();
		if (!HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_command))
		{
			throw std::invalid_argument("Should specify command run application");
		}
	}

	requireContainerAppForDockerScope(principalPermissions(m_context, callerPrincipalId), definitionIsContainer(jsonApp),
									  "run");

	if (!fromApp)
	{
		bool allowed = false;
		AuthorizationEngine::Request request;
		request.principalId = callerPrincipalId;
		request.action = "edit";
		request.resourceType = "apps";
		request.namespaceName = requestNamespace;
		request.resourceName = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_name);
		request.legacyPermission = 0;
		request.legacyGlobalPermission = requestNamespace == "default" ? routePermission : "";
		request.concreteResource = false;
		allowed = AuthorizationEngine::instance().decide(request).allow;
		if (!allowed)
		{
			request.action = "run";
			allowed = AuthorizationEngine::instance().decide(request).allow;
		}
		if (!allowed)
		{
			throw AuthorizationException(
				Utility::stringFormat("Principal <%s> is not allowed to run applications in namespace <%s>",
									  callerPrincipalId.c_str(), requestNamespace.c_str()));
		}
	}

	int timeout =
		static_cast<int>(RestParams(*message).duration(HTTP_QUERY_KEY_timeout, bodyTimeout, 0, MAX_RUN_APP_TIMEOUT_SECONDS));
	runTimeout = timeout;
	const bool lifecycleDeclared = message->m_query.count(HTTP_QUERY_KEY_lifecycle) != 0;
	int lifecycle = static_cast<int>(RestParams(*message).duration(
		HTTP_QUERY_KEY_lifecycle, DEFAULT_RUN_APP_LIFECYCLE_SECONDS, timeout, MAX_RUN_APP_TIMEOUT_SECONDS));
	if (lifecycle == 0)
		throw std::invalid_argument("Zero timeout and lifecycle speficied");

	jsonApp[JSON_KEY_APP_enabled] = (static_cast<int>(STATUS::NOTAVAILABLE));
	jsonApp[JSON_KEY_APP_owner_principal_id] = callerPrincipalId;
	jsonApp[JSON_KEY_APP_namespace] = fromApp ? fromApp->getNamespace() : requestNamespace;
	jsonApp[JSON_KEY_APP_permission] = 11;
	jsonApp.removeMember(JSON_KEY_APP_execution_user);
	const auto &executionUser = m_context.security()->principal(callerPrincipalId)->executionUser();
	if (!executionUser.empty())
		jsonApp[JSON_KEY_APP_execution_user] = executionUser;
	auto app = m_context.configuration()->addApp(jsonApp, false);
	if (fromApp)
		LOG_INF << fname << "Run application <" << app->getName() << "> from <" << fromApp->getName() << ">";
	else
		LOG_INF << fname << "Run application <" << app->getName() << ">";

	if (lifecycleDeclared)
		app->scheduleRemoval(lifecycle);
	app->dump();
	return app;
}

void AppHandler::apiRunAsync(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "AppHandler::apiRunAsync() ";

	int timeout = DEFAULT_RUN_APP_TIMEOUT_SECONDS;
	auto appObj = parseAndRegRunApp(message, timeout, PERMISSION_KEY_run_app_async);

	std::string processUuid;
	try
	{
		processUuid = appObj->runAsync(timeout);
	}
	catch (...)
	{
		LOG_WAR << fname << "removing rejected on-demand application <" << appObj->getName() << ">";
		m_context.configuration()->removeApp(appObj->getName(), appObj.get());
		throw;
	}
	auto result = Json::Value(Json::objectValue);
	result[JSON_KEY_APP_name] = appObj->getName();
	result[HTTP_QUERY_KEY_process_uuid] = std::move(processUuid);
	message->reply(web::http::status_codes::OK, result);
}

void AppHandler::apiRunSync(const std::shared_ptr<HttpRequest> &message)
{
	int timeout = DEFAULT_RUN_APP_TIMEOUT_SECONDS;
	auto appObj = parseAndRegRunApp(message, timeout, PERMISSION_KEY_run_app_sync);

	auto asyncRequest = std::make_shared<HttpRequestSyncRun>(message, appObj);
	HttpRequestAutoCleanup::holdForDisconnect(asyncRequest);
	asyncRequest->initTimeout(timeout);
	try
	{
		appObj->runSync(timeout, asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandonFailedStart();
		throw;
	}
}

bool AppHandler::buildDeliveryCallback(const std::shared_ptr<HttpRequest> &message, ConnectionKey &connKey,
									   DeliveryCallback &deliveryCb)
{
	auto forwardRoute = message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARDED) &&
								message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE)
							? message->m_headers.get(HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE)
							: std::string();
	if (message->wsReplyContext() && message->wsReplyContext()->getProtocolType() == WSS::ReplyContext::ProtocolType::Framed)
	{
		auto wsCtx = message->wsReplyContext();
		connKey = ConnectionKey::wss(wsCtx->getNumericId());
		deliveryCb = [wsCtx = std::move(wsCtx),
					  forwardRoute = std::move(forwardRoute)](const EventEnvelope &envelope) -> bool
		{
			if (wsCtx->isAborted())
				return false;
			try
			{
				auto resp = std::make_unique<Response>();
				resp->uuid = Utility::shortID();
				resp->request_uri = "/appmesh/event";
				resp->http_status = web::http::status_codes::OK;
				resp->body_msg_type = web::http::mime_types::application_json;
				auto bodyStr = envelope.toJson();
				resp->body = std::vector<std::uint8_t>(bodyStr.begin(), bodyStr.end());
				resp->headers[HTTP_HEADER_KEY_X_Subscription_Id] = envelope.subscriptionId;
				resp->headers[HTTP_HEADER_KEY_X_Event_Type] = envelope.eventType;
				resp->headers[HTTP_HEADER_KEY_X_App_Name] = envelope.appName;
				if (!forwardRoute.empty())
					resp->headers[HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE] = forwardRoute;

				wsCtx->replyWebSocket(*resp, false, true);
				return true;
			}
			catch (...)
			{
				return false;
			}
		};
		return true;
	}
	return false;
}

// src/daemon/rest/handler/TaskHandler.cpp
#include "TaskHandler.h"

#include "../../DaemonContext.h"

#include "../../../common/Utility.h"
#include "../../Configuration.h"
#include "../../application/Application.h"
#include "../../security/Security.h"
#include "../HandlerUtils.h"
#include "../http/HttpRequest.h"
#include "../RestParams.h"
#include "../http/SseSink.h"

namespace
{
	// Packaged workflow roles (authorization.yaml) admitted by the run_task gate.
	constexpr auto WORKFLOW_RUNNER_ROLE = "appmesh-workflow-runner";

	// The workflow engine keeps its legacy default-namespace Task RPC for clients
	// that do not send a namespace header.
	std::shared_ptr<Application> findTaskTargetApp(const std::shared_ptr<Configuration> &config, const std::string &appName,
												   const std::string &namespaceName)
	{
		if (appName == WORKFLOW_APP_NAME && namespaceName == "default")
			return config->getApp(std::string(WORKFLOW_APP_NAME));
		return config->getAppInNamespace(appName, namespaceName);
	}

	// Whether the caller holds a workflow role: the packaged runner role or the
	// workflow-admin permission. Store lookups throw for an unprovisioned
	// principal; such a caller simply falls back to the owner/EDIT gate.
	bool hasWorkflowTaskRole(const std::shared_ptr<Security> &security, const std::string &principalId)
	{
		try
		{
			if (const auto principal = security->principal(principalId);
				principal && principal->roles().count(WORKFLOW_RUNNER_ROLE) != 0)
				return true;
			return security->permissions(principalId).count(PERMISSION_KEY_workflow_admin) != 0;
		}
		catch (const std::exception &)
		{
			return false;
		}
	}
}

TaskHandler::TaskHandler(DaemonContext &context) : RestBase(context) {}

void TaskHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::POST, REST_PATH_APP_TASK_STREAM, "",
					std::bind(&TaskHandler::apiSendTaskStream, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_APP_TASK_PARTIAL, "",
					std::bind(&TaskHandler::apiSendTaskPartial, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_APP_TASK, "", std::bind(&TaskHandler::apiSendTask, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_APP_TASK, "", std::bind(&TaskHandler::apiDeleteTask, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_APP_TASK, "", std::bind(&TaskHandler::apiFetchTask, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_APP_TASK, "", std::bind(&TaskHandler::apiReplyTask, this, _1, _2));
}

void TaskHandler::apiSendTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	// Short default so a stuck target can't hold the app's active slot for days; override via ?timeout=.
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application task");
	int timeout = static_cast<int>(RestParams(*message).duration(HTTP_QUERY_KEY_timeout,
																DEFAULT_RUN_TASK_TIMEOUT_SECONDS, 0,
																MAX_RUN_APP_TIMEOUT_SECONDS));
	const auto &appName = params.at("app");

	auto app = findTaskTargetApp(m_context.configuration(), appName, namespaceName);
	// Workflow actions enforce per-action owner/admin RBAC inside the Engine
	// capability, so the system workflow App admits the workflow roles at this
	// gate; every other App keeps the owner/EDIT gate.
	if (appName != WORKFLOW_APP_NAME || !hasWorkflowTaskRole(m_context.security(), principalId))
		checkAppAccessPermission(message, app, "task", principalId);
	auto asyncRequest = std::make_shared<HttpRequestWithTimeout>(message);
	asyncRequest->initTimer(timeout);
	try
	{
		app->sendTask(asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void TaskHandler::apiDeleteTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application task");

	const auto &appName = params.at("app");

	auto app = findTaskTargetApp(m_context.configuration(), appName, namespaceName);
	checkAppAccessPermission(message, app, "task", principalId);
	bool removed = app->deleteTask();
	message->reply(removed ? web::http::status_codes::OK : web::http::status_codes::AlreadyReported);
}

void TaskHandler::apiFetchTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	if (!message->isManagedPrivateTransport() || !message->transportPrincipalId().empty())
		throw AuthorizationException("worker task RPC is available only to a managed local process");
	if (message->m_query.count("process_key") != 0)
		throw std::invalid_argument("process_key query authentication is not supported");
	const std::string processKey = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY));
	if (processKey.empty())
		throw AuthorizationException("managed process proof is required");
	const auto &appName = params.at("app");
	auto app = m_context.configuration()->getApp(appName);

	// no need setup timer for service side request, process terminate will take care cleanup
	auto asyncRequest = std::make_shared<HttpRequestWithTimeout>(message);
	try
	{
		app->fetchTask(processKey, asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void TaskHandler::apiReplyTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	if (!message->isManagedPrivateTransport() || !message->transportPrincipalId().empty())
		throw AuthorizationException("worker task RPC is available only to a managed local process");
	if (message->m_query.count("process_key") != 0)
		throw std::invalid_argument("process_key query authentication is not supported");
	const std::string processKey = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY));
	if (processKey.empty())
		throw AuthorizationException("managed process proof is required");
	const auto &appName = params.at("app");

	auto app = m_context.configuration()->getApp(appName);
	// no need setup timer for service side request, process terminate will take care cleanup
	auto asyncRequest = std::make_shared<HttpRequestWithTimeout>(message);
	try
	{
		app->replyTask(processKey, asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void TaskHandler::apiSendTaskStream(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application task");

	const auto &appName = params.at("app");

	auto app = findTaskTargetApp(m_context.configuration(), appName, namespaceName);
	checkAppAccessPermission(message, app, "task", principalId);

	// Only the plain-HTTP entry (DrogonAdaptor::handleTaskStream) attaches the
	// sink marker; framed transports cannot receive an SSE response.
	const auto marker = message->m_headers.get(HTTP_HEADER_KEY_X_AppMesh_Sse_Stream);
	auto sink = marker.empty() ? nullptr : SseStreamRegistry::instance()->take(marker);
	if (!sink)
	{
		message->reply(web::http::status_codes::MethodNotAllowed,
					   Utility::text2json("Task streaming requires a plain HTTP connection"));
		return;
	}

	// Short default so a stuck target can't hold the app's active slot for days; override via ?timeout=.
	// A stream request always keeps a bounded park: timeout=0 would skip the
	// timer entirely and let a vanished client pin the active slot forever.
	int timeout = static_cast<int>(RestParams(*message).duration(HTTP_QUERY_KEY_timeout,
																 DEFAULT_RUN_TASK_TIMEOUT_SECONDS, 0,
																 MAX_RUN_APP_TIMEOUT_SECONDS));
	if (timeout <= 0)
		timeout = DEFAULT_RUN_TASK_TIMEOUT_SECONDS;
	auto asyncRequest = std::make_shared<HttpRequestTaskStream>(message, std::move(sink), marker);
	asyncRequest->initTimer(timeout);
	try
	{
		app->sendTask(asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void TaskHandler::apiSendTaskPartial(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	if (!message->isManagedPrivateTransport() || !message->transportPrincipalId().empty())
		throw AuthorizationException("worker task RPC is available only to a managed local process");
	if (message->m_query.count("process_key") != 0)
		throw std::invalid_argument("process_key query authentication is not supported");
	const std::string processKey = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY));
	if (processKey.empty())
		throw AuthorizationException("managed process proof is required");
	const auto &appName = params.at("app");

	auto app = m_context.configuration()->getApp(appName);
	const auto &body = *message->m_body;
	const std::string_view payload(body.empty() ? "" : reinterpret_cast<const char *>(body.data()), body.size());
	bool delivered = false;
	app->partialTask(processKey, payload, delivered);
	Json::Value result;
	result["delivered"] = delivered;
	message->reply(web::http::status_codes::OK, result);
}

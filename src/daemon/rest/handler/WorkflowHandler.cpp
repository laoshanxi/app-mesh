// src/daemon/rest/handler/WorkflowHandler.cpp
#include "WorkflowHandler.h"

#include "../../DaemonContext.h"

#include <algorithm>
#include <chrono>
#include <set>

#include "../../../common/Utility.h"
#include "../../Configuration.h"
#include "../../application/Application.h"
#include "../../process/DockerApiProcess.h"
#include "../../security/HMACVerifier.h"
#include "../../security/InternalCapability.h"
#include "../../security/SecretProtector.h"
#include "../../security/Security.h"
#include "../HandlerUtils.h"
#include "../http/HttpRequest.h"

namespace
{
	// Workflow identifiers and secret_env keys share the schema's safe patterns.
	bool validWorkflowSecretIdentifier(const std::string &value)
	{
		return !value.empty() && value.size() <= 128 &&
			   std::all_of(value.begin(), value.end(),
						   [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
	}

	bool validWorkflowSecretKey(const std::string &value)
	{
		if (value.empty() || value.size() > 255)
			return false;
		if (!(std::isalpha(static_cast<unsigned char>(value[0])) || value[0] == '_'))
			return false;
		return std::all_of(value.begin(), value.end(),
						   [](unsigned char c) { return std::isalnum(c) || c == '_'; });
	}

	// Broker call bounds.
	constexpr std::size_t MAX_WORKFLOW_SECRET_ENTRIES = 128;
	constexpr std::size_t MAX_WORKFLOW_SECRET_VALUE_SIZE = 1024 * 1024;
	constexpr std::size_t MAX_WORKFLOW_SECRET_TOTAL_SIZE = 4 * 1024 * 1024;
}

WorkflowHandler::WorkflowHandler(DaemonContext &context) : RestBase(context) {}

void WorkflowHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::POST, REST_PATH_INTERNAL_WORKFLOW_CAPABILITY, "",
					std::bind(&WorkflowHandler::apiWorkflowCapability, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_INTERNAL_WORKFLOW_CLEANUP_ORPHANS, "",
					std::bind(&WorkflowHandler::apiWorkflowCleanupOrphans, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_INTERNAL_WORKFLOW_REGISTRY, PERMISSION_KEY_view_all_app,
					std::bind(&WorkflowHandler::apiWorkflowRegistry, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_INTERNAL_WORKFLOW_SECRET, PERMISSION_KEY_workflow_secret,
					std::bind(&WorkflowHandler::apiWorkflowSecret, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_INTERNAL_AGENT_CONTAINER_EVENT, "",
					std::bind(&WorkflowHandler::apiAgentContainerEvent, this, _1, _2));
}

void WorkflowHandler::apiWorkflowCapability(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	// This route is intentionally absent from OpenAPI. The peer address comes
	// from the accepted socket, not from request headers/body.
	if (!message->isManagedPrivateTransport())
		throw AuthorizationException("workflow capabilities are available only over local loopback transports");
	// A forwarded hop is never local, even when the gateway proxies it as loopback.
	if (message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARDED))
		throw AuthorizationException("workflow capabilities reject forwarded requests");

	const auto workflowProcess = m_context.configuration()->getApp(WORKFLOW_APP_NAME, false);
	if (!workflowProcess || !workflowProcess->isSystemProtected())
		throw AuthorizationException("managed Workflow system application is unavailable");
	// A bad or superseded proof is an authentication failure (401), not an
	// authorization denial (403).
	const auto processUuid =
		workflowProcess->currentProcessUuidForProof(message->m_uuid, message->m_headers.get(HMAC_HTTP_HEADER));
	if (processUuid.empty())
		throw std::domain_error("workflow process proof is invalid or superseded");

	const auto request = message->extractJsonObject();
	const auto audience = GET_JSON_STR_VALUE(request, "audience");
	const auto ttlSeconds = request.isMember("expires_in") ? request["expires_in"].asInt64() : 300;
	if (ttlSeconds < 60 || ttlSeconds > 300)
		throw std::invalid_argument("workflow capability expires_in must be between 60 and 300 seconds");
	if (!request.isMember("operations") || !request["operations"].isArray())
		throw std::invalid_argument("workflow capability operations must be an array");

	std::set<std::string> operations;
	for (const auto &entry : request["operations"])
	{
		if (!entry.isString() || entry.asString().empty())
			throw std::invalid_argument("workflow capability operation must be a non-empty string");
		operations.insert(entry.asString());
	}
	if (operations.empty())
		throw std::invalid_argument("workflow capability requires at least one operation");

	InternalCapability::Audience capabilityAudience;
	std::string workflowId;
	std::string runId;
	std::string ownerPrincipalId;
	std::set<std::string> allowedOperations;
	if (audience == InternalCapability::audienceName(InternalCapability::Audience::WorkflowControl))
	{
		capabilityAudience = InternalCapability::Audience::WorkflowControl;
		workflowId = "__control__";
		runId = processUuid;
		ownerPrincipalId = WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX + processUuid;
		allowedOperations = {PERMISSION_KEY_view_app,    PERMISSION_KEY_view_all_app, PERMISSION_KEY_app_subscribe,
							 PERMISSION_KEY_workflow_secret};
	}
	else if (audience == InternalCapability::audienceName(InternalCapability::Audience::WorkflowRun))
	{
		capabilityAudience = InternalCapability::Audience::WorkflowRun;
		workflowId = GET_JSON_STR_VALUE(request, "workflow_id");
		runId = GET_JSON_STR_VALUE(request, "run_id");
		auto validIdentifier = [](const std::string &value)
		{
			return !value.empty() && value.size() <= 128 &&
				   std::all_of(value.begin(), value.end(),
							   [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
		};
		if (!validIdentifier(workflowId) || !validIdentifier(runId))
			throw std::invalid_argument("workflow_id and run_id must be safe identifiers");

		const auto workflow = m_context.configuration()->getApp(WORKFLOW_DEFINITION_PREFIX + workflowId, false);
		if (!workflow)
			throw NotFoundException("registered workflow was not found");
		const auto definition = workflow->AsJson(false);
		if (!definition.isMember(JSON_KEY_APP_metadata) || !definition[JSON_KEY_APP_metadata].isObject() ||
			GET_JSON_STR_VALUE(definition[JSON_KEY_APP_metadata], "type") != "workflow")
			throw AuthorizationException("capability target is not an Engine-managed workflow definition");
		ownerPrincipalId = workflow->getOwnerPrincipalId();
		if (ownerPrincipalId.empty())
			throw AuthorizationException("registered workflow has no owner Principal");
		allowedOperations = {
			PERMISSION_KEY_run_app_async, PERMISSION_KEY_view_app, PERMISSION_KEY_view_app_output,
			PERMISSION_KEY_app_delete,    PERMISSION_KEY_run_task, PERMISSION_KEY_app_subscribe,
			PERMISSION_KEY_label_view,
		};
		const auto currentPermissions = m_context.security()->permissions(ownerPrincipalId);
		// Name every missing operation so the caller can grant them all at once.
		std::string missing;
		for (const auto &operation : operations)
			if (currentPermissions.count(operation) == 0)
				missing += (missing.empty() ? "" : ", ") + operation;
		if (!missing.empty())
			throw AuthorizationException("workflow owner is missing permission(s): " + missing);
	}
	else
	{
		throw std::invalid_argument("workflow capability audience is invalid");
	}

	for (const auto &operation : operations)
		if (allowedOperations.count(operation) == 0)
			throw AuthorizationException("operation is outside the workflow capability allow-list: " + operation);

	const auto capability = InternalCapability::instance().issue(capabilityAudience, workflowId, runId, ownerPrincipalId,
																 processUuid, operations, ttlSeconds);
	const auto expiresAt =
		std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count() +
		ttlSeconds;
	Json::Value response;
	response["capability"] = capability;
	response["expires_at"] = expiresAt;
	response["owner_principal_id"] = ownerPrincipalId;
	response[JSON_KEY_process_uuid] = processUuid;
	message->reply(web::http::status_codes::OK, response);
}

void WorkflowHandler::apiWorkflowCleanupOrphans(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	// This is a private startup reconciliation operation, not an app-delete
	// permission. Forwarded and non-loopback requests are denied.
	if (!message->isManagedPrivateTransport())
		throw AuthorizationException("workflow orphan cleanup is available only over local loopback transports");
	// A forwarded hop is never local, even when the gateway proxies it as loopback.
	if (message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARDED))
		throw AuthorizationException("workflow orphan cleanup rejects forwarded requests");

	const auto workflowProcess = m_context.configuration()->getApp(WORKFLOW_APP_NAME, false);
	if (!workflowProcess || !workflowProcess->isSystemProtected())
		throw AuthorizationException("managed Workflow system application is unavailable");
	const auto processUuid =
		workflowProcess->currentProcessUuidForProof(message->m_uuid, message->m_headers.get(HMAC_HTTP_HEADER));
	if (processUuid.empty())
		throw std::domain_error("workflow process proof is invalid or superseded");

	constexpr const char *stepPrefix = WORKFLOW_STEP_PREFIX;
	const auto prefixLength = std::char_traits<char>::length(stepPrefix);
	auto validIdentifier = [](const std::string &value)
	{
		return !value.empty() && value.size() <= 128 &&
			   std::all_of(value.begin(), value.end(),
						   [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
	};

	std::size_t removed = 0;
	auto config = m_context.configuration();
	for (const auto &app : config->getApps())
	{
		if (!app || app->isSystemProtected())
			continue;
		const auto &name = app->getName();
		if (name.size() <= prefixLength || name.compare(0, prefixLength, stepPrefix) != 0)
			continue;

		const auto definition = app->AsJson(false);
		if (!definition.isMember(JSON_KEY_APP_metadata) || !definition[JSON_KEY_APP_metadata].isObject())
			continue;
		const auto &metadata = definition[JSON_KEY_APP_metadata];
		if (!metadata.isMember("type") || !metadata["type"].isString() || metadata["type"].asString() != "workflow-step" ||
			!metadata.isMember("workflow_id") || !metadata["workflow_id"].isString() || !metadata.isMember("run_id") ||
			!metadata["run_id"].isString() || !metadata.isMember(JSON_KEY_process_uuid) || !metadata[JSON_KEY_process_uuid].isString())
			continue;
		const auto workflowId = metadata["workflow_id"].asString();
		const auto runId = metadata["run_id"].asString();
		const auto creatorProcessUuid = metadata[JSON_KEY_process_uuid].asString();
		if (!validIdentifier(workflowId) || !validIdentifier(runId) || creatorProcessUuid.empty() ||
			creatorProcessUuid == processUuid)
			continue;

		// removeApp's expected pointer makes the snapshot race-safe. A replacement
		// with the same name is not removed. Destruction runs inside removeApp
		// but outside the mutation lock, so a slow Docker backend cannot stall
		// other application management.
		if (config->removeApp(name, app.get()))
			++removed;
	}

	Json::Value response;
	response["removed"] = (Json::UInt64)removed;
	message->reply(web::http::status_codes::OK, response);
}

void WorkflowHandler::apiWorkflowRegistry(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	// This private endpoint is the control capability's only registry view. It
	// deliberately does not expose arbitrary applications or bypass their owner
	// permissions through the synthetic Workflow controller principal.
	const auto principalId = permissionCheck(message, PERMISSION_KEY_view_all_app);
	if (!Utility::startWith(principalId, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX))
	{
		throw AuthorizationException("workflow registry is available only to the managed Workflow controller");
	}

	Json::Value result = Json::Value(Json::arrayValue);
	for (const auto &app : m_context.configuration()->getApps())
	{
		if (!app || !Utility::startWith(app->getName(), WORKFLOW_DEFINITION_PREFIX))
			continue;
		auto definition = app->AsJson(true);
		if (!definition.isMember(JSON_KEY_APP_metadata) || !definition[JSON_KEY_APP_metadata].isObject())
			continue;
		const auto &metadata = definition[JSON_KEY_APP_metadata];
		if (!metadata.isMember("type") || !metadata["type"].isString() || metadata["type"].asString() != "workflow")
			continue;
		addOwnerDisplayName(definition);
		result.append(definition);
	}
	message->reply(web::http::status_codes::OK, result);
}

void WorkflowHandler::apiWorkflowSecret(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	// Only the Workflow controller may call this broker; it never starts an application.
	const auto principalId = permissionCheck(message, PERMISSION_KEY_workflow_secret);
	if (!Utility::startWith(principalId, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX))
		throw AuthorizationException("workflow secret broker is available only to the managed Workflow controller");

	const auto request = message->extractJsonObject();
	const auto op = GET_JSON_STR_VALUE(request, "op");
	if (op != "protect" && op != "unprotect")
		throw std::invalid_argument("workflow secret op must be protect or unprotect");
	const auto workflow = GET_JSON_STR_VALUE(request, "workflow");
	if (!validWorkflowSecretIdentifier(workflow))
		throw std::invalid_argument("workflow must be a safe identifier");
	if (!request.isMember("secrets") || !request["secrets"].isArray())
		throw std::invalid_argument("workflow secret request must carry a secrets array");
	const auto &entries = request["secrets"];
	if (entries.empty() || entries.size() > MAX_WORKFLOW_SECRET_ENTRIES)
		throw std::invalid_argument("workflow secret request must carry between 1 and 128 values");

	Json::Value response;
	response["secrets"] = Json::Value(Json::arrayValue);
	std::size_t totalSize = 0;
	for (const auto &entry : entries)
	{
		if (!entry.isObject() || !entry.isMember("key") || !entry.isMember("value") || !entry["key"].isString() ||
			!entry["value"].isString())
			throw std::invalid_argument("workflow secret entries must be {key, value} strings");
		const auto key = entry["key"].asString();
		if (!validWorkflowSecretKey(key))
			throw std::invalid_argument(
				Utility::stringFormat("workflow secret key <%s> is not a valid environment name", key.c_str()));
		const auto value = entry["value"].asString();
		totalSize += value.size();
		if (value.size() > MAX_WORKFLOW_SECRET_VALUE_SIZE || totalSize > MAX_WORKFLOW_SECRET_TOTAL_SIZE)
			throw std::invalid_argument("workflow secret value is too large");

		const auto context = SecretProtector::workflowSecretContext(workflow, key);
		std::string result;
		if (op == "protect")
		{
			result = SecretProtector::instance().protect(value, context);
		}
		else
		{
			try
			{
				result = SecretProtector::instance().unprotect(value, context);
			}
			catch (const std::invalid_argument &)
			{
				throw std::invalid_argument(Utility::stringFormat(
					"workflow secret <%s> is not valid protected ciphertext for workflow <%s>", key.c_str(),
					workflow.c_str()));
			}
			catch (const std::domain_error &)
			{
				throw std::invalid_argument(Utility::stringFormat(
					"workflow secret <%s> cannot be decrypted for workflow <%s>; it belongs to another workflow "
					"name or the master key changed",
					key.c_str(), workflow.c_str()));
			}
		}
		Json::Value output;
		output["key"] = key;
		output["value"] = result;
		response["secrets"].append(output);
	}
	message->reply(web::http::status_codes::OK, response, {{"Cache-Control", "no-store"}});
}

void WorkflowHandler::apiAgentContainerEvent(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "WorkflowHandler::apiAgentContainerEvent() ";
	// Absent from OpenAPI: the agent's signed pushes are the only caller.
	if (!message->isManagedPrivateTransport())
		throw AuthorizationException("container events are available only over local loopback transports");

	const auto agentProcess = m_context.configuration()->getApp(SEPARATE_AGENT_APP_NAME, false);
	if (!agentProcess || !agentProcess->isSystemProtected())
		throw AuthorizationException("managed agent system application is unavailable");
	// A bad or superseded proof is an authentication failure (401), not a 403.
	if (agentProcess->currentProcessUuidForProof(message->m_uuid, message->m_headers.get(HMAC_HTTP_HEADER)).empty())
		throw std::domain_error("agent process proof is invalid or superseded");

	const auto event = message->extractJsonObject();
	const auto type = GET_JSON_STR_VALUE(event, "type");
	if (type != "die" && type != "sync")
		throw std::invalid_argument("unknown container event type <" + type + ">");

	// Every accepted push refreshes the liveness marker; die events route to the owning app.
	// The marker has no Windows reader (DockerApiProcess is not built there).
#if !defined(_WIN32)
	DockerApiProcess::noteContainerEventsAlive();
#endif
	if (type == "die")
	{
		const auto appName = GET_JSON_STR_VALUE(event, "app");
		const auto containerId = GET_JSON_STR_VALUE(event, "containerId");
		if (appName.empty() || containerId.empty())
			throw std::invalid_argument("a container die event must carry app and containerId");
		LOG_DBG << fname << "die event for container <" << containerId << "> of application <" << appName << ">";
		if (const auto app = m_context.configuration()->getApp(appName, false))
			app->reportContainerEvent(containerId);
	}
	message->reply(web::http::status_codes::OK);
}

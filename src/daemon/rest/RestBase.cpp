// src/daemon/rest/RestBase.cpp
#include <set>

#include "../../common/Utility.h"
#include "../Configuration.h"
#include "../DaemonContext.h"
#include "../application/AppUtils.h"
#include "../application/Application.h"
#include "../security/AuthorizationEngine.h"
#include "../security/InternalCapability.h"
#include "../security/Security.h"
#include "../security/TenancyStore.h"
#include "HttpRequest.h"
#include "RestBase.h"

namespace
{
	bool hasWorkflowStepPrefix(const std::string &appName)
	{
		return appName.compare(0, std::char_traits<char>::length(WORKFLOW_STEP_PREFIX), WORKFLOW_STEP_PREFIX) == 0;
	}

	void requireMatchingWorkflowStepMetadata(const Json::Value &definition, const InternalCapability::Claims &claims)
	{
		if (!definition.isMember(JSON_KEY_APP_metadata) || !definition[JSON_KEY_APP_metadata].isObject())
			throw AuthorizationException("workflow temporary application metadata is missing");
		const auto &metadata = definition[JSON_KEY_APP_metadata];
		auto matches = [&metadata](const char *field, const std::string &expected)
		{ return metadata.isMember(field) && metadata[field].isString() && metadata[field].asString() == expected; };
		if (!matches("type", "workflow-step") || !matches("workflow_id", claims.workflowId) ||
			!matches("run_id", claims.runId) || !matches(JSON_KEY_process_uuid, claims.processUuid))
		{
			throw AuthorizationException("workflow temporary application is not bound to this run capability");
		}
	}

	std::string capabilityTargetAppName(const HttpRequest &message)
	{
		constexpr const char *appPrefix = "/appmesh/apps/";
		const auto prefixLength = std::char_traits<char>::length(appPrefix);
		if (message.m_relative_uri.size() <= prefixLength || message.m_relative_uri.compare(0, prefixLength, appPrefix) != 0)
			return {};

		auto resource = message.m_relative_uri.substr(prefixLength);
		for (const auto *suffix : {"/output", "/subscribe", "/task"})
		{
			const auto suffixLength = std::char_traits<char>::length(suffix);
			if (resource.size() > suffixLength &&
				resource.compare(resource.size() - suffixLength, suffixLength, suffix) == 0)
			{
				resource.resize(resource.size() - suffixLength);
				break;
			}
		}
		if (resource.find('/') != std::string::npos)
			return std::string();
		return resource;
	}

	void validateRunCapabilityTarget(const std::shared_ptr<HttpRequest> &message, const InternalCapability::Claims &claims,
									 const std::shared_ptr<Configuration> &config)
	{
		if (message->m_method == web::http::methods::POST && message->m_relative_uri == REST_PATH_APP_RUN)
		{
			const auto definition = message->extractJsonObject();
			const auto suppliedName = Utility::stdStringTrim(GET_JSON_STR_VALUE(definition, JSON_KEY_APP_name));
			if (suppliedName.empty())
				throw AuthorizationException("workflow capability may create only explicitly named temporary applications");
			const auto appName = normalizeAppName(suppliedName);
			const auto existing = config->getApp(appName, false);
			if (existing)
			{
				// App steps may run an existing owner-authorized application. A reserved
				// workflow temporary name, however, must remain bound to this run.
				if (hasWorkflowStepPrefix(appName))
					requireMatchingWorkflowStepMetadata(existing->AsJson(false), claims);
				return;
			}
			if (!hasWorkflowStepPrefix(appName))
				throw AuthorizationException("workflow capability may create applications only in the wf-cmd namespace");
			requireMatchingWorkflowStepMetadata(definition, claims);
			return;
		}

		const auto appName = capabilityTargetAppName(*message);
		if (appName.empty() || !hasWorkflowStepPrefix(appName))
			return;
		const auto app = config->getApp(appName, false);
		if (!app)
			throw NotFoundException("workflow temporary application not found");
		requireMatchingWorkflowStepMetadata(app->AsJson(false), claims);
	}

	std::set<std::string> capabilityOperationsForRequest(const HttpRequest &message)
	{
		const auto &path = message.m_relative_uri;
		if (message.m_method == web::http::methods::GET && path == REST_PATH_INTERNAL_WORKFLOW_REGISTRY)
			return {PERMISSION_KEY_view_all_app};
		// Workflow secret broker: the daemon owns the master key.
		if (message.m_method == web::http::methods::POST && path == REST_PATH_INTERNAL_WORKFLOW_SECRET)
			return {PERMISSION_KEY_workflow_secret};
		// The Engine's control capability checks that a derived app name is free
		// before it registers a workflow pseudo-App (the list route gates on
		// app-view; the controller's owner bypass lives in checkOwnerPermission).
		if (message.m_method == web::http::methods::GET && path == REST_PATH_APP_ALL_VIEW)
			return {PERMISSION_KEY_view_app};
		// One run endpoint serves both variants; sync=1 selects the blocking one.
		// The capability operation follows the selected variant.
		if (message.m_method == web::http::methods::POST && path == REST_PATH_APP_RUN)
		{
			const auto sync = message.m_query.find("sync");
			if (sync != message.m_query.end() && sync->second == "1")
				return {PERMISSION_KEY_run_app_sync};
			return {PERMISSION_KEY_run_app_async};
		}
		if (message.m_method == web::http::methods::GET && path == REST_PATH_LABEL_VIEW_ALL)
			return {PERMISSION_KEY_label_view};
		if ((message.m_method == web::http::methods::POST || message.m_method == web::http::methods::DEL) &&
			path == REST_PATH_APP_SUBSCRIBE_ALL)
		{
			// Wildcard subscription performs both checks in its handler.
			return {PERMISSION_KEY_app_subscribe, PERMISSION_KEY_view_all_app};
		}
		constexpr const char *appPrefix = "/appmesh/apps/";
		const auto appPrefixLength = std::char_traits<char>::length(appPrefix);
		if (path.size() > appPrefixLength && path.compare(0, appPrefixLength, appPrefix) == 0)
		{
			const auto resource = path.substr(appPrefixLength);
			auto isSingleResourceRoute = [&resource](const char *suffix)
			{
				const auto suffixLength = std::char_traits<char>::length(suffix);
				return resource.size() > suffixLength &&
					   resource.compare(resource.size() - suffixLength, suffixLength, suffix) == 0 &&
					   resource.substr(0, resource.size() - suffixLength).find('/') == std::string::npos;
			};
			if (message.m_method == web::http::methods::GET && isSingleResourceRoute("/output"))
				return {PERMISSION_KEY_view_app_output};
			if ((message.m_method == web::http::methods::POST || message.m_method == web::http::methods::DEL) &&
				isSingleResourceRoute("/subscribe"))
				return {PERMISSION_KEY_app_subscribe};
			if ((message.m_method == web::http::methods::POST || message.m_method == web::http::methods::DEL) &&
				isSingleResourceRoute("/task"))
				return {PERMISSION_KEY_run_task};
			// Plain app view/delete has exactly one path segment. Never use a
			// generic GET/DELETE fallback for other /appmesh endpoints.
			if (resource.find('/') == std::string::npos && message.m_method == web::http::methods::DEL)
				return {PERMISSION_KEY_app_delete};
			if (resource.find('/') == std::string::npos && message.m_method == web::http::methods::GET)
				return {PERMISSION_KEY_view_app};
		}
		return {};
	}

	std::string validateInternalCapability(DaemonContext &context, const std::shared_ptr<HttpRequest> &message,
										   const std::string &token, const std::string &permission)
	{
		// The peer address is captured from the accepted socket, never from
		// request headers/body, so only a local loopback transport qualifies.
		if (!message->isManagedPrivateTransport())
			throw std::domain_error("internal capabilities are accepted only over local loopback transports");

		const auto routeOperations = capabilityOperationsForRequest(*message);
		if (routeOperations.empty() || (!permission.empty() && routeOperations.count(permission) == 0))
			throw std::domain_error("internal capability is not accepted for this route");
		// Empty permission checks are owner/access checks performed after the route's
		// primary RBAC check. Requiring one route operation again keeps such checks
		// from turning into a capability bypass.
		const auto operation = permission.empty() ? *routeOperations.begin() : permission;
		const auto claims = InternalCapability::instance().verify(token, operation);

		auto workflowProcess = context.configuration()->getApp(WORKFLOW_APP_NAME, false);
		if (!workflowProcess || !workflowProcess->isSystemProtected() ||
			!workflowProcess->isCurrentProcessUuid(claims.processUuid))
			throw std::domain_error("internal capability is not bound to the current Workflow process");

		if (claims.audience == InternalCapability::Audience::WorkflowControl)
		{
			// A distinct non-RBAC principal is returned only for the control
			// operations issued by the Engine.  It is never a general system/admin
			// principal and cannot pass any operation outside the capability.
			return "internal:workflow-controller:" + claims.processUuid;
		}

		// Re-check the Engine-owned workflow registration on every operation so
		// ownership changes invalidate an already-issued run capability.
		auto workflow =
			context.configuration()->getApp(std::string(WORKFLOW_DEFINITION_PREFIX) + claims.workflowId, false);
		if (!workflow || workflow->getOwnerPrincipalId() != claims.ownerPrincipalId)
			throw AuthorizationException("workflow capability owner binding is no longer current");

		// permissions() also checks active status.  Role removal or principal
		// disable therefore takes effect immediately, without waiting for expiry.
		const auto currentPermissions = context.security()->permissions(claims.ownerPrincipalId);
		if (currentPermissions.count(operation) == 0)
			throw AuthorizationException("workflow capability owner no longer allows this operation");
		validateRunCapabilityTarget(message, claims, context.configuration());
		return claims.ownerPrincipalId;
	}
}

RestBase::RestBase(DaemonContext &context) : m_context(context) {}

RestBase::~RestBase() {}

void RestBase::checkAppAccessPermission(const std::shared_ptr<HttpRequest> &message,
										const std::shared_ptr<Application> &app, const std::string &action,
										const std::string &authenticatedPrincipal)
{
	const auto tokenUser = authenticatedPrincipal.empty() ? permissionCheck(message, "") : authenticatedPrincipal;
	if (!app)
		throw NotFoundException("Application not found");
	const auto &appName = app->getName();
	AuthorizationEngine::Request request;
	request.principalId = tokenUser;
	request.action = action;
	request.resourceType = "apps";
	request.namespaceName = app->getNamespace();
	request.resourceName = appName;
	request.ownerPrincipalId = app->getOwnerPrincipalId();
	request.legacyPermission = app->getOwnerPermission();
	if (!AuthorizationEngine::instance().decide(request).allow)
	{
		throw AuthorizationException(Utility::stringFormat("Principal <%s> is not allowed to <%s> app <%s>",
														   tokenUser.c_str(), action.c_str(), appName.c_str()));
	}
	const bool readAction = AuthorizationEngine::isLegacyReadAction(action);
	if (!readAction && appName == SEPARATE_AGENT_APP_NAME)
	{
		throw std::invalid_argument("REST service application is not allowed to <EDIT>");
	}
}

std::string RestBase::getBearerToken(const std::shared_ptr<HttpRequest> &message)
{
	if (!message->m_headers.count(HTTP_HEADER_JWT_Authorization))
		throw std::domain_error("No authentication token provided");

	return Security::validatedBearerToken(message->m_headers.find(HTTP_HEADER_JWT_Authorization)->second);
}

std::string RestBase::resolveNamespaceValue(const std::string &headerValue, const std::string &queryValue)
{
	const auto header = Utility::stdStringTrim(headerValue);
	const auto query = Utility::stdStringTrim(queryValue);
	if (!header.empty() && !query.empty() && header != query)
		throw std::invalid_argument("X-AppMesh-Namespace header and namespace query parameter must match");
	const auto resolved = !header.empty() ? header : (!query.empty() ? query : std::string("default"));
	if (!isValidNamespaceName(resolved))
		throw std::invalid_argument("invalid namespace name: " + resolved);
	if (resolved != "default" && resolved != "system" && !TenancyStore::instance().namespaceExists(resolved))
		throw NotFoundException("namespace not found");
	return resolved;
}

std::string RestBase::resolveNamespace(const std::shared_ptr<HttpRequest> &message) const
{
	const auto header = message->m_headers.get(HTTP_HEADER_KEY_X_AppMesh_Namespace);
	const auto query = message->m_query.count(HTTP_QUERY_KEY_namespace) != 0 ? message->m_query.at(HTTP_QUERY_KEY_namespace)
																			: std::string();
	return resolveNamespaceValue(header, query);
}

std::string RestBase::permissionCheck(const std::shared_ptr<HttpRequest> &message, const std::string &permission)
{
	const static char fname[] = "RestBase::permissionCheck() ";

	// A user WebSocket is authenticated once during upgrade. Worker::process has
	// already rejected any frame that tried to change that identity. Re-check
	// current RBAC on every protected route.
	if (!message->transportPrincipalId().empty())
	{
		Security::requirePermission(message->transportPrincipalId(), permission);
		return message->transportPrincipalId();
	}

	const auto token = getBearerToken(message);
	if (token.compare(0, std::char_traits<char>::length(InternalCapability::PREFIX), InternalCapability::PREFIX) == 0)
	{
		return validateInternalCapability(m_context, message, token, permission);
	}

	// REST and WebSocket side channels share the exact same Bearer parser and
	// OIDC authentication boundary.
	const auto tokenValidationResult =
		Security::authenticateBearerAuthorization(message->m_headers.find(HTTP_HEADER_JWT_Authorization)->second);

	const auto &principalId = tokenValidationResult.id();

	Security::requirePermission(principalId, permission);

	LOG_DBG << fname << "Authentication successful for client: " << message->m_remote_address
			<< ", principal: " << principalId << ", permission: " << (permission.empty() ? "none" : permission);
	return principalId;
}

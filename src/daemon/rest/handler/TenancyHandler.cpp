// src/daemon/rest/handler/TenancyHandler.cpp
#include "TenancyHandler.h"

#include "../../DaemonContext.h"

#include <algorithm>
#include <mutex>
#include <optional>
#include <set>

#include "../../../common/Utility.h"
#include "../../../common/json.h"
#include "../../Configuration.h"
#include "../../application/Application.h"
#include "../../security/AuthorizationEngine.h"
#include "../../security/Security.h"
#include "../../security/TenancyStore.h"
#include "AppHandler.h"
#include "../HandlerUtils.h"
#include "../http/HttpRequest.h"
#include "../RestParams.h"
#include "TaskHandler.h"

namespace
{
	bool isSyntheticSubject(const std::string &name)
	{
		return Utility::startWith(name, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX) || Utility::startWith(name, "internal:");
	}

	void validatePrincipalSubject(const std::shared_ptr<Security> &security, const std::string &kind, const std::string &name)
	{
		if (isSyntheticSubject(name))
			return;
		std::shared_ptr<AuthorizationPrincipal> principal;
		try
		{
			principal = security->principal(name);
		}
		catch (const NotFoundException &)
		{
			throw ConflictException("subject principal does not exist: " + name);
		}
		if (!principal || !principal->active())
			throw ConflictException("subject principal is not active: " + name);
		if (kind == "service" && principal->kind() != Principal::Kind::Service)
			throw std::invalid_argument("service subject must reference a service principal: " + name);
	}

	void validateBindingSubjects(const std::shared_ptr<Security> &security, const Json::Value &subjects)
	{
		if (!subjects.isArray() || subjects.empty())
			throw std::invalid_argument("binding requires a non-empty subjects array");
		for (const auto &subject : subjects)
		{
			if (!subject.isObject())
				throw std::invalid_argument("binding subject must be an object");
			const auto kind = Utility::stdStringTrim(JSON::optionalString(subject, "kind"));
			const auto name = Utility::stdStringTrim(JSON::optionalString(subject, "name"));
			if (kind != "principal" && kind != "group" && kind != "service")
				throw std::invalid_argument("unknown binding subject kind: " + kind);
			if (name.empty())
				throw std::invalid_argument("binding subject name must not be empty");
			if (kind == "group")
			{
				try
				{
					TenancyStore::instance().groupJson(name);
				}
				catch (const NotFoundException &)
				{
					throw ConflictException("group does not exist: " + name);
				}
			}
			else
			{
				validatePrincipalSubject(security, kind, name);
			}
		}
	}

	void validateGroupMembers(const std::shared_ptr<Security> &security, const Json::Value &members)
	{
		if (!members.isArray())
			throw std::invalid_argument("members must be an array");
		for (const auto &member : members)
		{
			if (!member.isString() || member.asString().empty())
				throw std::invalid_argument("members entries must be non-empty strings");
			validatePrincipalSubject(security, "principal", member.asString());
		}
	}

	bool hasNamespaceAdminBinding(const std::string &principalId, const std::string &namespaceName)
	{
		return TenancyStore::instance().hasNamespaceAdminBinding(principalId, namespaceName);
	}

	// Rewrite a namespace app sub-resource request to its legacy path and pin the
	// namespace, so the legacy handler runs unchanged.
	void delegateNamespaceAppRequest(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params,
									 const std::string &legacySuffix)
	{
		const auto &namespaceName = params.at("namespace");
		const auto &appName = params.at("app");
		requireSafeRouteSegment(namespaceName, "namespace name");
		requireSafeRouteSegment(appName, "application name");
		message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName) + legacySuffix;
		message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
		message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	}

	bool validResourceNamePattern(const std::string &name)
	{
		return !name.empty() && name.find_first_of("*?[](){}|^$+\\") == std::string::npos;
	}

	const std::set<std::string> &knownPolicyActions()
	{
		static const std::set<std::string> actions = []()
		{
			const auto &list = AuthorizationEngine::actionsForResource("apps");
			return std::set<std::string>(list.begin(), list.end());
		}();
		return actions;
	}

	Json::Value validatePolicyRules(const Json::Value &rules)
	{
		if (!rules.isArray() || rules.empty())
			throw std::invalid_argument("role rules must be a non-empty array");
		Json::Value normalized(Json::arrayValue);
		for (const auto &rule : rules)
		{
			if (!rule.isObject())
				throw std::invalid_argument("role rule must be an object");
			JSON::rejectUnknownFields(rule, {"resources", "actions", "resourceNames"}, "rule");
			if (!rule.isMember("resources") || !rule["resources"].isArray() || rule["resources"].empty())
				throw std::invalid_argument("role rule requires a non-empty resources array");
			if (!rule.isMember("actions") || !rule["actions"].isArray() || rule["actions"].empty())
				throw std::invalid_argument("role rule requires a non-empty actions array");
			Json::Value resources(Json::arrayValue);
			Json::Value actions(Json::arrayValue);
			std::set<std::string> resourceSet;
			std::set<std::string> seen;
			for (const auto &resource : rule["resources"])
			{
				if (!resource.isString() || resource.asString() != "apps")
					throw std::invalid_argument("unknown resource type in role rule");
				if (seen.insert(resource.asString()).second)
					resources.append(resource.asString());
				resourceSet.insert(resource.asString());
			}
			seen.clear();
			for (const auto &action : rule["actions"])
			{
				if (!action.isString() || knownPolicyActions().count(action.asString()) == 0)
					throw std::invalid_argument("unknown action in role rule");
				const auto name = action.asString();
				if ((name == "output" || name == "subscribe" || name == "run" || name == "task" ||
					 name == "control" || name == "delete") &&
					resourceSet.count("apps") == 0)
					throw std::invalid_argument("action is not valid for the role resources: " + name);
				if (seen.insert(name).second)
					actions.append(name);
			}
			Json::Value item(Json::objectValue);
			item["resources"] = std::move(resources);
			item["actions"] = std::move(actions);
			if (rule.isMember("resourceNames") && !rule["resourceNames"].isNull())
			{
				if (!rule["resourceNames"].isArray())
					throw std::invalid_argument("resourceNames must be an array");
				Json::Value names(Json::arrayValue);
				std::set<std::string> seenNames;
				for (const auto &name : rule["resourceNames"])
				{
					if (!name.isString() || !validResourceNamePattern(name.asString()))
						throw std::invalid_argument("resourceNames must be exact names without wildcards or regex");
					if (seenNames.insert(name.asString()).second)
						names.append(name.asString());
				}
				if (names.empty())
					throw std::invalid_argument("resourceNames must not be empty");
				item["resourceNames"] = std::move(names);
			}
			normalized.append(std::move(item));
		}
		return normalized;
	}
}

TenancyHandler::TenancyHandler(DaemonContext &context, AppHandler &appHandler, TaskHandler &taskHandler)
	: RestBase(context), m_appHandler(appHandler), m_taskHandler(taskHandler)
{
}

void TenancyHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACES, PERMISSION_KEY_policy_view,
					std::bind(&TenancyHandler::apiNamespacesView, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_NAMESPACES, PERMISSION_KEY_namespace_set,
					std::bind(&TenancyHandler::apiNamespaceCreate, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE, PERMISSION_KEY_policy_view,
					std::bind(&TenancyHandler::apiNamespaceView, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_NAMESPACE, PERMISSION_KEY_namespace_set,
					std::bind(&TenancyHandler::apiNamespaceDelete, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_APPS, "",
					std::bind(&TenancyHandler::apiNamespaceAppsView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_APP, "",
					std::bind(&TenancyHandler::apiNamespaceAppView, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_NAMESPACE_APP, "",
					std::bind(&TenancyHandler::apiNamespaceAppAdd, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_NAMESPACE_APP, "",
					std::bind(&TenancyHandler::apiNamespaceAppDelete, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_NAMESPACE_APPS, "",
					std::bind(&TenancyHandler::apiNamespaceAppsAdd, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_NAMESPACE_APP_RUN, "",
					std::bind(&TenancyHandler::apiNamespaceAppRun, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_APP_OUTPUT, "",
					std::bind(&TenancyHandler::apiNamespaceAppOutputView, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_NAMESPACE_APP_ENABLE, "",
					std::bind(&TenancyHandler::apiNamespaceAppEnable, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_NAMESPACE_APP_DISABLE, "",
					std::bind(&TenancyHandler::apiNamespaceAppDisable, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_NAMESPACE_APP_TASK, "",
					std::bind(&TenancyHandler::apiNamespaceAppTask, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_NAMESPACE_APP_TASK, "",
					std::bind(&TenancyHandler::apiNamespaceAppTask, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_APP_TASK, "",
					std::bind(&TenancyHandler::apiNamespaceAppTask, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_NAMESPACE_APP_TASK, "",
					std::bind(&TenancyHandler::apiNamespaceAppTask, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_ROLES, PERMISSION_KEY_policy_view,
					std::bind(&TenancyHandler::apiNamespaceRolesView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_ROLE, PERMISSION_KEY_policy_view,
					std::bind(&TenancyHandler::apiNamespaceRoleView, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_NAMESPACE_ROLE, PERMISSION_KEY_policy_set,
					std::bind(&TenancyHandler::apiNamespaceRolePut, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_NAMESPACE_ROLE, PERMISSION_KEY_policy_set,
					std::bind(&TenancyHandler::apiNamespaceRoleDelete, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_BINDINGS, "",
					std::bind(&TenancyHandler::apiNamespaceBindingsView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_BINDINGS_EFFECTIVE, "",
					std::bind(&TenancyHandler::apiNamespaceBindingsEffective, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_NAMESPACE_BINDING, "",
					std::bind(&TenancyHandler::apiNamespaceBindingView, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_NAMESPACE_BINDING, "",
					std::bind(&TenancyHandler::apiNamespaceBindingPut, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_NAMESPACE_BINDING, "",
					std::bind(&TenancyHandler::apiNamespaceBindingDelete, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_SEC_GROUPS, PERMISSION_KEY_policy_view,
					std::bind(&TenancyHandler::apiGroupsView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_SEC_GROUP, PERMISSION_KEY_policy_view,
					std::bind(&TenancyHandler::apiGroupView, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_SEC_GROUP, PERMISSION_KEY_policy_set,
					std::bind(&TenancyHandler::apiGroupPut, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_SEC_GROUP, PERMISSION_KEY_policy_set,
					std::bind(&TenancyHandler::apiGroupDelete, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_SEC_POLICY, PERMISSION_KEY_policy_view,
					std::bind(&TenancyHandler::apiPolicyExport, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_SEC_POLICY_APPLY, PERMISSION_KEY_policy_set,
					std::bind(&TenancyHandler::apiPolicyApply, this, _1, _2));
}

void TenancyHandler::apiNamespacesView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespacesJson());
}

void TenancyHandler::apiNamespaceCreate(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body, {"name", "description", "labels"}, "namespace");
	if (!body.isMember("name") || !body["name"].isString() || Utility::stdStringTrim(body["name"].asString()).empty())
		throw std::invalid_argument("namespace name is required");
	const auto name = Utility::stdStringTrim(body["name"].asString());
	if (!isValidNamespaceName(name))
		throw std::invalid_argument("invalid namespace name: " + name);
	if (isBuiltinNamespace(name))
		throw std::invalid_argument("namespace is reserved: " + name);
	if (TenancyStore::instance().namespaceExists(name))
		throw ConflictException("namespace already exists: " + name);
	body["name"] = name;
	TenancyStore::instance().createNamespace(body);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespaceJson(name));
}

void TenancyHandler::apiNamespaceView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &namespaceName = params.at("namespace");
	requireNamespaceExists(namespaceName);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespaceJson(namespaceName));
}

void TenancyHandler::apiNamespaceDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "TenancyHandler::apiNamespaceDelete() ";
	const auto &namespaceName = params.at("namespace");
	requireNamespaceExists(namespaceName);
	if (isBuiltinNamespace(namespaceName))
		throw ConflictException("built-in namespace cannot be deleted: " + namespaceName);
	const auto forceText = RestParams(*message).string("force");
	const bool force = forceText == "true" || forceText == "1";
	if (force)
		permissionCheck(message, PERMISSION_KEY_policy_set);
	TenancyStore::instance().requireWritable();

	auto config = m_context.configuration();
	if (!force)
	{
		const auto mutation = config->lockAppMutation();
		for (const auto &app : config->getApps())
		{
			if (app && app->getNamespace() == namespaceName)
				throw ConflictException("namespace is not empty: " + namespaceName);
		}
		try
		{
			TenancyStore::instance().deleteNamespace(namespaceName, false);
		}
		catch (const std::invalid_argument &e)
		{
			if (std::string(e.what()).find("not empty") != std::string::npos)
				throw ConflictException(e.what());
			throw;
		}
	}
	else
	{
		// Serializes force-deletes: the app-mutation lock below is not held across removeApp().
		static std::mutex namespaceDeleteMutex;
		std::lock_guard deleteGuard(namespaceDeleteMutex);

		std::vector<Json::Value> definitions;
		{
			const auto mutation = config->lockAppMutation();
			for (const auto &app : config->getApps())
				if (app && app->getNamespace() == namespaceName)
				{
					if (app->isSystemProtected())
						throw AuthorizationException("system applications cannot be removed through the application API");
					definitions.push_back(app->AsJson(false));
				}
		}
		const auto restoreApplications = [&config, &definitions]()
		{
			bool restored = true;
			for (auto definition : definitions)
			{
				const auto name = GET_JSON_STR_VALUE(definition, JSON_KEY_APP_name);
				if (config->getApp(name, false))
					continue;
				try
				{
					definition[JSON_KEY_APP_from_recover] = true;
					if (!config->addApp(definition, true))
						restored = false;
				}
				catch (const std::exception &e)
				{
					restored = false;
					LOG_ERR << fname << "failed to restore application <" << name << ">: " << e.what();
				}
			}
			return restored;
		};
		try
		{
			for (int pass = 0; pass < 8; ++pass)
			{
				std::vector<std::shared_ptr<Application>> apps;
				{
					const auto mutation = config->lockAppMutation();
					for (const auto &app : config->getApps())
						if (app && app->getNamespace() == namespaceName)
							apps.push_back(app);
				}
				if (apps.empty())
					break;
				for (const auto &app : apps)
				{
					// Runs unlocked: removeApp()'s destroy() may block on a slow backend.
					if (!config->removeApp(app->getName(), app.get()))
						throw ConflictException("failed to remove an application from the namespace");
					app->removeDefinitionWorkspaces();
				}
			}
		}
		catch (...)
		{
			restoreApplications();
			throw;
		}

		// One lock hold spans the emptiness check and the delete so no app can be added in between.
		const auto mutation = config->lockAppMutation();
		for (const auto &app : config->getApps())
			if (app && app->getNamespace() == namespaceName)
			{
				restoreApplications();
				throw ConflictException("namespace deletion failed because an application appeared during deletion");
			}
		try
		{
			TenancyStore::instance().deleteNamespace(namespaceName, true);
		}
		catch (const std::exception &e)
		{
			const bool restored = restoreApplications();
			LOG_ERR << fname << "failed to persist namespace deletion <" << namespaceName << ">: " << e.what()
					<< "; application restoration " << (restored ? "succeeded" : "failed");
			message->reply(web::http::status_codes::InternalError,
						   Utility::text2json(restored ? "namespace deletion could not be persisted; applications were restored"
											   : "namespace deletion could not be persisted; application restoration requires operator attention"));
			return;
		}
	}
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void TenancyHandler::apiNamespaceAppsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &namespaceName = params.at("namespace");
	message->m_relative_uri = REST_PATH_APP_ALL_VIEW;
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	m_appHandler.apiAppsView(message, params);
}

void TenancyHandler::apiNamespaceAppView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &namespaceName = params.at("namespace");
	const auto &appName = params.at("app");
	requireSafeRouteSegment(namespaceName, "namespace name");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	m_appHandler.apiAppView(message, params);
}

void TenancyHandler::apiNamespaceAppAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &namespaceName = params.at("namespace");
	const auto &appName = params.at("app");
	requireSafeRouteSegment(namespaceName, "namespace name");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	m_appHandler.apiAppAdd(message, params);
}

void TenancyHandler::apiNamespaceAppDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &namespaceName = params.at("namespace");
	const auto &appName = params.at("app");
	requireSafeRouteSegment(namespaceName, "namespace name");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	m_appHandler.apiAppDelete(message, params);
}

void TenancyHandler::apiNamespaceAppsAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &namespaceName = params.at("namespace");
	requireSafeRouteSegment(namespaceName, "namespace name");
	// Collection-style registration: the name lives only in the body. apiAppAdd
	// re-reads the body and enforces the URL/body name match itself.
	const auto appName = GET_JSON_STR_VALUE(message->extractJsonObject(), JSON_KEY_APP_name);
	if (appName.empty())
		throw std::invalid_argument("application name is required in the request body");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	// The collection route has no {app} segment; apiAppAdd requires it.
	auto forwarded = params;
	forwarded["app"] = appName;
	m_appHandler.apiAppAdd(message, forwarded);
}

void TenancyHandler::apiNamespaceAppRun(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &namespaceName = params.at("namespace");
	requireSafeRouteSegment(namespaceName, "namespace name");
	message->m_relative_uri = REST_PATH_APP_RUN;
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	m_appHandler.apiRun(message, params);
}

void TenancyHandler::apiNamespaceAppOutputView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	delegateNamespaceAppRequest(message, params, "/output");
	m_appHandler.apiAppOutputView(message, params);
}

void TenancyHandler::apiNamespaceAppEnable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	delegateNamespaceAppRequest(message, params, "/enable");
	m_appHandler.apiAppEnable(message, params);
}

void TenancyHandler::apiNamespaceAppDisable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	delegateNamespaceAppRequest(message, params, "/disable");
	m_appHandler.apiAppDisable(message, params);
}

void TenancyHandler::apiNamespaceAppTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	delegateNamespaceAppRequest(message, params, "/task");
	if (message->m_method == web::http::methods::POST)
		m_taskHandler.apiSendTask(message, params);
	else if (message->m_method == web::http::methods::DEL)
		m_taskHandler.apiDeleteTask(message, params);
	else if (message->m_method == web::http::methods::GET)
		m_taskHandler.apiFetchTask(message, params);
	else
		m_taskHandler.apiReplyTask(message, params);
}

void TenancyHandler::apiNamespaceRolesView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	requireNamespaceExists(params.at("namespace"));
	message->reply(web::http::status_codes::OK, TenancyStore::instance().rolesJson());
}

void TenancyHandler::apiNamespaceRoleView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	requireNamespaceExists(params.at("namespace"));
	const auto &roleName = params.at("role");
	message->reply(web::http::status_codes::OK, TenancyStore::instance().roleJson(roleName));
}

void TenancyHandler::apiNamespaceRolePut(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	requireNamespaceExists(params.at("namespace"));
	const auto &roleName = params.at("role");
	auto body = message->extractJsonObject();
	if (body.isMember("name") && (!body["name"].isString() || body["name"].asString() != roleName))
		throw std::invalid_argument("role name in the body and the request path must match");
	if (body.isMember("builtin") && body["builtin"].isBool() && body["builtin"].asBool())
		throw std::invalid_argument("built-in role cannot be overridden: " + roleName);
	try
	{
		TenancyStore::instance().putRole(roleName, body);
	}
	catch (const std::invalid_argument &e)
	{
		if (std::string(e.what()).find("built-in role cannot be overridden") != std::string::npos)
			throw ConflictException(e.what());
		throw;
	}
	message->reply(web::http::status_codes::OK, TenancyStore::instance().roleJson(roleName));
}

void TenancyHandler::apiNamespaceRoleDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	requireNamespaceExists(params.at("namespace"));
	const auto &roleName = params.at("role");
	try
	{
		TenancyStore::instance().deleteRole(roleName);
	}
	catch (const std::invalid_argument &e)
	{
		const std::string messageText = e.what();
		if (messageText.find("built-in") != std::string::npos || messageText.find("still bound") != std::string::npos)
			throw ConflictException(messageText);
		throw;
	}
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void TenancyHandler::apiNamespaceBindingsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto &namespaceName = params.at("namespace");
	requireNamespaceExists(namespaceName);
	if (!principalHasPermission(principalId, PERMISSION_KEY_policy_view) &&
		!hasNamespaceAdminBinding(principalId, namespaceName))
		throw AuthorizationException("policy-view permission or the namespace-admin role is required");
	message->reply(web::http::status_codes::OK, TenancyStore::instance().bindingsJson(namespaceName));
}

void TenancyHandler::apiNamespaceBindingsEffective(const std::shared_ptr<HttpRequest> &message,
												   const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto &namespaceName = params.at("namespace");
	requireNamespaceExists(namespaceName);
	const auto subject = Utility::stdStringTrim(RestParams(*message).string("subject"));
	if (subject.empty())
		throw std::invalid_argument("subject query parameter is required");
	const bool policyView = principalHasPermission(principalId, PERMISSION_KEY_policy_view) ||
							hasNamespaceAdminBinding(principalId, namespaceName);
	if (!policyView && subject != principalId)
		throw AuthorizationException("policy-view permission or your own subject is required");

	const auto resource = Utility::stdStringTrim(RestParams(*message).string("resource"));
	std::string resourceType = "apps";
	std::string resourceName;
	std::shared_ptr<Application> resourceApp;
	if (!resource.empty())
	{
		const auto slash = resource.find('/');
		if (slash == std::string::npos)
		{
			if (resource != "apps")
				throw std::invalid_argument("resource must be apps or apps/<name>");
			resourceType = "apps";
		}
		else
		{
			resourceType = resource.substr(0, slash);
			resourceName = resource.substr(slash + 1);
			if (resourceType != "apps" || resourceName.empty())
				throw std::invalid_argument("resource must be apps or apps/<name>");
			resourceApp = m_context.configuration()->getAppInNamespace(resourceName, namespaceName, false);
		}
	}

	// The evaluated action defaults to view; effective_actions below keeps
	// reporting every allowed action either way.
	auto action = Utility::stdStringTrim(RestParams(*message).string("action"));
	if (action.empty())
		action = "view";
	const auto &knownActions = AuthorizationEngine::actionsForResource(resourceType);
	if (std::find(knownActions.begin(), knownActions.end(), action) == knownActions.end())
		throw std::invalid_argument("unknown action: " + action);

	AuthorizationEngine::Request request;
	request.principalId = subject;
	request.action = action;
	request.resourceType = resourceType;
	request.namespaceName = namespaceName;
	request.resourceName = resourceName;
	request.concreteResource = resourceType == "apps" && resourceApp != nullptr;
	AuthorizationEngine::SubjectContext groupContext;
	const auto tryBindGroup = [&](const std::string &groupName)
	{
		try
		{
			TenancyStore::instance().groupJson(groupName);
			groupContext.active = true;
			groupContext.groups.insert(groupName);
			request.principalId = "group:" + groupName;
			request.context = &groupContext;
			return true;
		}
		catch (const NotFoundException &)
		{
			return false;
		}
	};
	if (Utility::startWith(subject, "group:"))
	{
		tryBindGroup(subject.substr(6));
	}
	else if (!tryBindGroup(subject))
	{
		request.principalId = subject;
	}
	if (resourceType == "apps" && resourceApp)
	{
		request.ownerPrincipalId = resourceApp->getOwnerPrincipalId();
		request.legacyPermission = resourceApp->getOwnerPermission();
	}
	auto result = AuthorizationEngine::instance().explain(request);
	result["resource_type"] = resourceType;
	if (!resourceName.empty())
		result["resource_name"] = resourceName;
	message->reply(web::http::status_codes::OK, result);
}

void TenancyHandler::apiNamespaceBindingView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto &namespaceName = params.at("namespace");
	const auto &bindingId = params.at("binding");
	requireNamespaceExists(namespaceName);
	if (!principalHasPermission(principalId, PERMISSION_KEY_policy_view) &&
		!hasNamespaceAdminBinding(principalId, namespaceName))
		throw AuthorizationException("policy-view permission or the namespace-admin role is required");
	const auto binding = TenancyStore::instance().bindingJson(bindingId);
	const auto &bindingNamespace =
		binding.isMember("namespace") && binding["namespace"].isString() ? binding["namespace"].asString() : std::string();
	if (bindingNamespace != namespaceName && !bindingNamespace.empty())
		throw NotFoundException("binding not found");
	message->reply(web::http::status_codes::OK, binding);
}

void TenancyHandler::apiNamespaceBindingPut(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto &namespaceName = params.at("namespace");
	const auto &bindingId = params.at("binding");
	requireNamespaceExists(namespaceName);
	auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body,
							{"id", "namespace", "effect", "role", "rules", "actions", "resources", "resourceNames",
							 "subjects"},
							"binding");
	if (body.isMember("id") && !body["id"].isNull() &&
		(!body["id"].isString() || body["id"].asString() != bindingId))
		throw std::invalid_argument("binding id in the body and the request path must match");
	std::string bindingNamespace = namespaceName;
	if (body.isMember("namespace") && !body["namespace"].isNull())
	{
		if (!body["namespace"].isString())
			throw std::invalid_argument("binding namespace must be a string");
		const auto requested = Utility::stdStringTrim(body["namespace"].asString());
		if (requested.empty())
			bindingNamespace.clear();
		else if (requested != namespaceName)
			throw std::invalid_argument("binding namespace must match the request namespace");
	}
	body["namespace"] = bindingNamespace;
	body["id"] = bindingId;
	const auto effect = Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(body, "effect")));
	if (effect.empty())
		body["effect"] = "allow";
	else if (effect != "allow" && effect != "deny")
		throw std::invalid_argument("binding effect must be allow or deny");
	else
		body["effect"] = effect;

	const bool policySet = principalHasPermission(principalId, PERMISSION_KEY_policy_set);
	if (!policySet)
	{
		if (body["effect"].asString() == "deny")
			throw AuthorizationException("deny bindings require policy-set permission");
		if (bindingNamespace.empty())
			throw AuthorizationException("cluster-wide bindings require policy-set permission");
		try
		{
			const auto existing = TenancyStore::instance().bindingJson(bindingId);
			const auto &existingNamespace =
				existing.isMember("namespace") && existing["namespace"].isString() ? existing["namespace"].asString()
																				   : std::string();
			const auto &existingEffect =
				existing.isMember("effect") && existing["effect"].isString() ? existing["effect"].asString()
																			  : std::string();
			if (existingEffect == "deny" || existingNamespace.empty() || existingNamespace != namespaceName)
				throw AuthorizationException("modifying this binding requires policy-set permission");
		}
		catch (const NotFoundException &)
		{
		}
		if (!hasNamespaceAdminBinding(principalId, namespaceName))
			throw AuthorizationException("writing bindings requires policy-set permission or the namespace-admin role");
	}
	requireSystemNamespaceAdmin(principalId, bindingNamespace, "binding write");
	if (body.isMember("subjects"))
		validateBindingSubjects(m_context.security(), body["subjects"]);
	try
	{
		TenancyStore::instance().putBinding(bindingId, body);
	}
	catch (const std::invalid_argument &e)
	{
		const std::string messageText = e.what();
		if (messageText.find("role does not exist") != std::string::npos ||
			messageText.find("namespace does not exist") != std::string::npos)
			throw ConflictException(messageText);
		throw;
	}
	message->reply(web::http::status_codes::OK, TenancyStore::instance().bindingJson(bindingId));
}

void TenancyHandler::apiNamespaceBindingDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto principalId = permissionCheck(message, "");
	const auto &namespaceName = params.at("namespace");
	const auto &bindingId = params.at("binding");
	requireNamespaceExists(namespaceName);
	const auto binding = TenancyStore::instance().bindingJson(bindingId);
	const auto &bindingNamespace =
		binding.isMember("namespace") && binding["namespace"].isString() ? binding["namespace"].asString() : std::string();
	const bool policySet = principalHasPermission(principalId, PERMISSION_KEY_policy_set);
	if (!policySet)
	{
		const auto &effect =
			binding.isMember("effect") && binding["effect"].isString() ? binding["effect"].asString() : std::string();
		if (effect == "deny" || bindingNamespace.empty() || bindingNamespace != namespaceName)
			throw AuthorizationException("deleting this binding requires policy-set permission");
		if (!hasNamespaceAdminBinding(principalId, namespaceName))
			throw AuthorizationException("deleting bindings requires policy-set permission or the namespace-admin role");
	}
	else if (bindingNamespace != namespaceName && !bindingNamespace.empty())
	{
		throw NotFoundException("binding not found");
	}
	requireSystemNamespaceAdmin(principalId, bindingNamespace, "binding delete");
	TenancyStore::instance().deleteBinding(bindingId);
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void TenancyHandler::apiGroupsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupsJson());
}

void TenancyHandler::apiGroupView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupJson(params.at("group")));
}

void TenancyHandler::apiGroupPut(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &groupName = params.at("group");
	auto body = message->extractJsonObject();
	if (body.isMember("name") && (!body["name"].isString() || body["name"].asString() != groupName))
		throw std::invalid_argument("group name in the body and the request path must match");
	if (body.isMember("members"))
		validateGroupMembers(m_context.security(), body["members"]);
	TenancyStore::instance().putGroup(groupName, body);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupJson(groupName));
}

void TenancyHandler::apiGroupDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	TenancyStore::instance().requireWritable();
	try
	{
		TenancyStore::instance().deleteGroup(params.at("group"));
	}
	catch (const std::invalid_argument &e)
	{
		if (std::string(e.what()).find("still bound") != std::string::npos)
			throw ConflictException(e.what());
		throw;
	}
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void TenancyHandler::apiPolicyExport(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	auto &store = TenancyStore::instance();
	const auto snapshot = store.policySnapshotJson();
	constexpr auto API_VERSION = "appmesh.io/v1";
	Json::Value documents(Json::arrayValue);
	const auto namespaces = snapshot["namespaces"];
	for (const auto &namespaceDef : namespaces)
	{
		const auto name = namespaceDef["name"].asString();
		if (isBuiltinNamespace(name))
			continue;
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Namespace";
		Json::Value metadata(Json::objectValue);
		metadata["name"] = name;
		if (namespaceDef.isMember("labels") && namespaceDef["labels"].isObject() && !namespaceDef["labels"].empty())
			metadata["labels"] = namespaceDef["labels"];
		document["metadata"] = std::move(metadata);
		if (namespaceDef.isMember("description") && namespaceDef["description"].isString() &&
			!namespaceDef["description"].asString().empty())
			document["description"] = namespaceDef["description"].asString();
		documents.append(std::move(document));
	}
	for (const auto &role : snapshot["roles"])
	{
		if (role.isMember("builtin") && role["builtin"].asBool())
			continue;
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Role";
		Json::Value metadata(Json::objectValue);
		metadata["name"] = role["name"].asString();
		document["metadata"] = std::move(metadata);
		document["rules"] = role["rules"];
		documents.append(std::move(document));
	}
	for (const auto &group : snapshot["groups"])
	{
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Group";
		document["metadata"]["name"] = group["name"];
		document["members"] = group["members"];
		documents.append(std::move(document));
	}
	for (const auto &binding : snapshot["bindings"])
	{
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "RoleBinding";
		Json::Value metadata(Json::objectValue);
		metadata["name"] = binding["id"].asString();
		const auto &bindingNamespace =
			binding.isMember("namespace") && binding["namespace"].isString() ? binding["namespace"].asString() : std::string();
		if (!bindingNamespace.empty())
			metadata["namespace"] = bindingNamespace;
		document["metadata"] = std::move(metadata);
		document["effect"] = binding["effect"];
		if (binding.isMember("resourceNames") && binding["resourceNames"].isArray())
			document["resourceNames"] = binding["resourceNames"];
		document["subjects"] = binding["subjects"];
		if (binding.isMember("role") && binding["role"].isString())
			document["role"] = binding["role"];
		else
		{
			document["resources"] = binding["resources"];
			document["actions"] = binding["actions"];
		}
		documents.append(std::move(document));
	}
	Json::Value result(Json::objectValue);
	result["revision"] = snapshot["revision"];
	result["documents"] = std::move(documents);
	message->reply(web::http::status_codes::OK, result);
}

void TenancyHandler::apiPolicyApply(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body, {"documents", "dry_run", "revision"}, "policy apply");
	if (!body.isMember("documents") || !body["documents"].isArray())
		throw std::invalid_argument("documents must be an array");
	bool dryRun = false;
	if (body.isMember("dry_run") && !body["dry_run"].isNull())
	{
		if (!body["dry_run"].isBool())
			throw std::invalid_argument("dry_run must be a boolean");
		dryRun = body["dry_run"].asBool();
	}
	std::optional<std::uint64_t> requestedRevision;
	if (body.isMember("revision") && !body["revision"].isNull())
	{
		if ((!body["revision"].isUInt64() && !body["revision"].isInt64()) ||
			(body["revision"].isInt64() && body["revision"].asInt64() < 0))
			throw std::invalid_argument("revision must be a non-negative integer");
		requestedRevision = body["revision"].asUInt64();
	}
	auto &store = TenancyStore::instance();
	const auto snapshot = store.policySnapshotJson();
	const auto snapshotRevision = snapshot["revision"].asUInt64();
	if (requestedRevision && *requestedRevision != snapshotRevision)
		throw ConflictException("policy revision does not match the current revision; re-export and retry");
	if (!dryRun)
		store.requireWritable();

	struct ParsedDocument
	{
		std::string kind;
		std::string name;
		std::string namespaceName;
		std::string action;
		Json::Value document;
		Json::Value definition;
	};
	std::vector<ParsedDocument> parsed;
	constexpr auto API_VERSION = "appmesh.io/v1";
	const auto documents = body["documents"];
	std::set<std::string> seenDocuments;
	for (const auto &document : documents)
	{
		if (!document.isObject())
			throw std::invalid_argument("policy document must be an object");
		if (document.isMember("apiVersion") && !document["apiVersion"].isNull())
		{
			if (!document["apiVersion"].isString() || (document["apiVersion"].asString() != API_VERSION &&
													   !document["apiVersion"].asString().empty()))
				throw std::invalid_argument(std::string("policy document apiVersion must be ") + API_VERSION);
		}
		const auto kind = Utility::stdStringTrim(JSON::optionalString(document, "kind"));
		if (kind != "Namespace" && kind != "Role" && kind != "Group" && kind != "RoleBinding")
			throw std::invalid_argument("unknown policy document kind: " + kind);
		if (!document.isMember("metadata") || !document["metadata"].isObject())
			throw std::invalid_argument("policy document requires metadata");
		const auto &metadata = document["metadata"];
		const auto name = Utility::stdStringTrim(JSON::optionalString(metadata, "name"));
		if (name.empty())
			throw std::invalid_argument("policy document requires metadata.name");
		std::string namespaceName;
		if (kind == "RoleBinding")
		{
			namespaceName = Utility::stdStringTrim(JSON::optionalString(metadata, "namespace"));
			if (namespaceName.empty())
				namespaceName = Utility::stdStringTrim(JSON::optionalString(document, "namespace"));
		}
		// Binding ids are global, so the same id in two namespaces is a duplicate.
		const auto key = kind + '\0' + (kind == "RoleBinding" ? std::string() : namespaceName) + '\0' + name;
		if (!seenDocuments.insert(key).second)
			throw std::invalid_argument("duplicate policy document: " + kind + "/" + name);
		ParsedDocument entry;
		entry.kind = kind;
		entry.name = name;
		entry.namespaceName = std::move(namespaceName);
		entry.document = document;
		parsed.push_back(std::move(entry));
	}

	// All dry-run validation and optimistic change detection use this one working copy.
	std::set<std::string> namespaces;
	std::map<std::string, Json::Value> namespaceDefs;
	for (const auto &namespaceDef : snapshot["namespaces"])
	{
		const auto name = namespaceDef["name"].asString();
		namespaces.insert(name);
		namespaceDefs[name] = namespaceDef;
	}
	namespaces.insert("default");
	namespaces.insert("system");
	std::set<std::string> builtinRoles;
	std::set<std::string> allRoleNames;
	std::map<std::string, Json::Value> roleDefs;
	for (const auto &role : snapshot["roles"])
	{
		const auto name = role["name"].asString();
		allRoleNames.insert(name);
		if (role.isMember("builtin") && role["builtin"].asBool())
			builtinRoles.insert(name);
		else
			roleDefs[name] = role["rules"];
	}
	std::map<std::string, Json::Value> bindingDefs;
	for (const auto &binding : snapshot["bindings"])
		bindingDefs[binding["id"].asString()] = binding;
	std::map<std::string, Json::Value> groupDefs;
	for (const auto &group : snapshot["groups"])
		groupDefs[group["name"].asString()] = group;

	const auto normalizeResourceNames = [](const Json::Value &value)
	{
		if (value.isNull())
			return Json::Value(Json::arrayValue);
		if (!value.isArray())
			throw std::invalid_argument("resourceNames must be an array");
		Json::Value names(Json::arrayValue);
		std::set<std::string> seen;
		for (const auto &name : value)
		{
			if (!name.isString() || !validResourceNamePattern(name.asString()))
				throw std::invalid_argument("resourceNames must be exact names without wildcards or regex");
			if (seen.insert(name.asString()).second)
				names.append(name.asString());
		}
		if (names.empty())
			throw std::invalid_argument("resourceNames must not be empty");
		return names;
	};

	// Validate Namespace documents.
	for (auto &entry : parsed)
	{
		if (entry.kind != "Namespace")
			continue;
		if (!isValidNamespaceName(entry.name))
			throw std::invalid_argument("invalid namespace name: " + entry.name);
		if (isBuiltinNamespace(entry.name))
			throw std::invalid_argument("namespace is reserved: " + entry.name);
		const auto &document = entry.document;
		const auto &metadata = document["metadata"];
		Json::Value labels(Json::objectValue);
		const Json::Value *labelSource = nullptr;
		if (document.isMember("labels") && !document["labels"].isNull())
			labelSource = &document["labels"];
		else if (metadata.isMember("labels") && !metadata["labels"].isNull())
			labelSource = &metadata["labels"];
		if (labelSource)
		{
			if (!labelSource->isObject())
				throw std::invalid_argument("namespace labels must be an object");
			for (const auto &key : labelSource->getMemberNames())
			{
				if (key.empty() || !(*labelSource)[key].isString())
					throw std::invalid_argument("namespace labels must map non-empty keys to strings");
				labels[key] = (*labelSource)[key].asString();
			}
		}
		std::string description;
		if (document.isMember("description") && !document["description"].isNull())
			description = JSON::optionalString(document, "description");
		else if (metadata.isMember("description") && !metadata["description"].isNull())
			description = JSON::optionalString(metadata, "description");
		Json::Value definition(Json::objectValue);
		definition["name"] = entry.name;
		definition["description"] = description;
		definition["labels"] = labels;
		if (namespaces.count(entry.name) != 0)
		{
			const auto existing = namespaceDefs.find(entry.name);
			if (existing == namespaceDefs.end() ||
				existing->second.get("description", "").asString() != description ||
				!existing->second.isMember("labels") || existing->second["labels"] != labels)
				throw std::invalid_argument("namespace metadata update is not supported: " + entry.name);
			entry.action = "unchanged";
		}
		else
		{
			entry.action = "create";
			namespaces.insert(entry.name);
		}
		entry.definition = std::move(definition);
	}

	// Validate Role documents.
	for (auto &entry : parsed)
	{
		if (entry.kind != "Role")
			continue;
		if (!isValidRoleName(entry.name))
			throw std::invalid_argument("invalid role name: " + entry.name);
		if (builtinRoles.count(entry.name) != 0)
			throw std::invalid_argument("built-in role cannot be overridden: " + entry.name);
		const auto &document = entry.document;
		if (!document.isMember("rules"))
			throw std::invalid_argument("role document requires rules");
		Json::Value definition(Json::objectValue);
		definition["rules"] = validatePolicyRules(document["rules"]);
		const auto existing = roleDefs.find(entry.name);
		if (existing == roleDefs.end())
			entry.action = "create";
		else
			entry.action = existing->second == definition["rules"] ? "unchanged" : "update";
		roleDefs[entry.name] = definition["rules"];
		allRoleNames.insert(entry.name);
		entry.definition = std::move(definition);
	}

	// Validate Group documents before any binding that references them.
	for (auto &entry : parsed)
	{
		if (entry.kind != "Group")
			continue;
		if (!isValidRoleName(entry.name))
			throw std::invalid_argument("invalid group name: " + entry.name);
		const auto &document = entry.document;
		JSON::rejectUnknownFields(document, {"apiVersion", "kind", "metadata", "members"}, "policy Group");
		if (!document.isMember("members") || !document["members"].isArray())
			throw std::invalid_argument("group document requires a members array");
		validateGroupMembers(m_context.security(), document["members"]);
		Json::Value members(Json::arrayValue);
		std::set<std::string> seenMembers;
		for (const auto &member : document["members"])
			if (seenMembers.insert(member.asString()).second)
				members.append(member.asString());
		entry.definition["members"] = std::move(members);
		const auto existing = groupDefs.find(entry.name);
		if (existing == groupDefs.end())
			entry.action = "create";
		else
			entry.action = existing->second["members"] == entry.definition["members"] ? "unchanged" : "update";
		groupDefs[entry.name] = entry.definition;
	}

	// Validate RoleBinding documents.
	for (auto &entry : parsed)
	{
		if (entry.kind != "RoleBinding")
			continue;
		if (!isValidBindingId(entry.name))
			throw std::invalid_argument("invalid binding id: " + entry.name);
		const auto &document = entry.document;
		JSON::rejectUnknownFields(document,
								{"apiVersion", "kind", "metadata", "effect", "role", "roleRef", "resources", "actions",
								 "resourceNames", "subjects", "namespace"},
								"policy RoleBinding");
		if (!entry.namespaceName.empty())
		{
			if (!isValidNamespaceName(entry.namespaceName))
				throw std::invalid_argument("invalid namespace name: " + entry.namespaceName);
			if (namespaces.count(entry.namespaceName) == 0)
				throw std::invalid_argument("binding references unknown namespace: " + entry.namespaceName);
		}
		Json::Value roleRef;
		bool hasRoleRef = false;
		if (document.isMember("roleRef") && !document["roleRef"].isNull())
		{
			if (!document["roleRef"].isObject())
				throw std::invalid_argument("roleRef must be an object");
			roleRef = document["roleRef"];
			hasRoleRef = true;
		}
		auto effect = Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(document, "effect")));
		const auto &roleRefEffect = hasRoleRef ? Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(roleRef, "effect")))
											   : std::string();
		if (!effect.empty() && !roleRefEffect.empty() && effect != roleRefEffect)
			throw std::invalid_argument("binding effect and roleRef.effect must match");
		if (effect.empty())
			effect = roleRefEffect;
		if (effect.empty())
			effect = "allow";
		if (effect != "allow" && effect != "deny")
			throw std::invalid_argument("binding effect must be allow or deny");

		auto roleName = Utility::stdStringTrim(JSON::optionalString(document, "role"));
		const auto &roleRefName = hasRoleRef ? Utility::stdStringTrim(JSON::optionalString(roleRef, "name")) : std::string();
		if (!roleRefName.empty())
		{
			if (!roleName.empty() && roleName != roleRefName)
				throw std::invalid_argument("binding role and roleRef.name must match");
			roleName = roleRefName;
		}
		const bool hasActions = document.isMember("actions") && !document["actions"].isNull();
		const bool hasResources = document.isMember("resources") && !document["resources"].isNull();
		if (!roleName.empty() && (hasActions || hasResources))
			throw std::invalid_argument("binding must specify either role or inline actions/resources");
		Json::Value definition(Json::objectValue);
		definition["id"] = entry.name;
		definition["namespace"] = entry.namespaceName;
		definition["effect"] = effect;
		if (!roleName.empty())
		{
			if (allRoleNames.count(roleName) == 0)
				throw std::invalid_argument("binding references unknown role: " + roleName);
			definition["role"] = roleName;
			if (document.isMember("resourceNames") && !document["resourceNames"].isNull())
				definition["resourceNames"] = normalizeResourceNames(document["resourceNames"]);
		}
		else
		{
			if (!hasActions || !hasResources)
				throw std::invalid_argument("binding requires role or inline actions and resources");
			Json::Value rule(Json::objectValue);
			rule["resources"] = document["resources"];
			rule["actions"] = document["actions"];
			if (document.isMember("resourceNames") && !document["resourceNames"].isNull())
				rule["resourceNames"] = document["resourceNames"];
			Json::Value rules(Json::arrayValue);
			rules.append(rule);
			const auto normalized = validatePolicyRules(rules)[0];
			definition["resources"] = normalized["resources"];
			definition["actions"] = normalized["actions"];
			if (normalized.isMember("resourceNames"))
				definition["resourceNames"] = normalized["resourceNames"];
		}
		if (!document.isMember("subjects") || !document["subjects"].isArray() || document["subjects"].empty())
			throw std::invalid_argument("binding requires a non-empty subjects array");
		Json::Value subjects(Json::arrayValue);
		std::set<std::string> seenSubjects;
		for (const auto &subject : document["subjects"])
		{
			if (!subject.isObject())
				throw std::invalid_argument("binding subject must be an object");
			JSON::rejectUnknownFields(subject, {"kind", "name"}, "subject");
			const auto kind = Utility::stdStringTrim(JSON::optionalString(subject, "kind"));
			const auto subjectName = Utility::stdStringTrim(JSON::optionalString(subject, "name"));
			if (kind != "principal" && kind != "group" && kind != "service")
				throw std::invalid_argument("unknown binding subject kind: " + kind);
			if (subjectName.empty())
				throw std::invalid_argument("binding subject name must not be empty");
			const auto subjectKey = kind + '\0' + subjectName;
			if (!seenSubjects.insert(subjectKey).second)
				continue;
			Json::Value item(Json::objectValue);
			item["kind"] = kind;
			item["name"] = subjectName;
			subjects.append(std::move(item));
		}
		for (const auto &subject : subjects)
		{
			const auto kind = subject["kind"].asString();
			const auto &name = subject["name"].asString();
			if (kind == "group")
			{
				if (groupDefs.count(name) == 0)
					throw ConflictException("group does not exist: " + name);
			}
			else
			{
				validatePrincipalSubject(m_context.security(), kind, name);
			}
		}
		definition["subjects"] = std::move(subjects);
		const auto existing = bindingDefs.find(entry.name);
		if (existing == bindingDefs.end())
			entry.action = "create";
		else
			entry.action = existing->second == definition ? "unchanged" : "update";
		bindingDefs[entry.name] = definition;
		entry.definition = std::move(definition);
	}

	std::size_t appliedCount = 0;
	if (!dryRun)
	{
		std::vector<std::size_t> order(parsed.size());
		for (std::size_t i = 0; i < order.size(); ++i)
			order[i] = i;
		const auto kindRank = [](const std::string &kind)
		{
			if (kind == "Namespace")
				return 0;
			if (kind == "Role")
				return 1;
			if (kind == "Group")
				return 2;
			if (kind == "RoleBinding")
				return 3;
			return 4;
		};
		std::stable_sort(order.begin(), order.end(), [&parsed, &kindRank](std::size_t left, std::size_t right)
						 { return kindRank(parsed[left].kind) < kindRank(parsed[right].kind); });
		std::vector<TenancyStore::PolicyChange> changesToApply;
		changesToApply.reserve(parsed.size());
		for (const auto index : order)
		{
			const auto &entry = parsed[index];
			if (entry.action == "unchanged")
				continue;
			TenancyStore::PolicyChange change;
			change.name = entry.name;
			change.namespaceName = entry.namespaceName;
			change.definition = entry.definition;
			if (entry.kind == "Namespace")
				change.kind = TenancyStore::PolicyChange::Kind::Namespace;
			else if (entry.kind == "Role")
				change.kind = TenancyStore::PolicyChange::Kind::Role;
			else if (entry.kind == "Group")
				change.kind = TenancyStore::PolicyChange::Kind::Group;
			else
				change.kind = TenancyStore::PolicyChange::Kind::RoleBinding;
			changesToApply.push_back(std::move(change));
		}
		if (store.applyPolicyChanges(changesToApply, snapshotRevision))
			appliedCount = changesToApply.size();
	}

	Json::Value changes(Json::arrayValue);
	for (const auto &entry : parsed)
	{
		Json::Value item(Json::objectValue);
		item["kind"] = entry.kind;
		item["name"] = entry.name;
		if (!entry.namespaceName.empty())
			item["namespace"] = entry.namespaceName;
		item["action"] = entry.action;
		changes.append(std::move(item));
	}
	Json::Value result(Json::objectValue);
	result["dry_run"] = dryRun;
	result["applied"] = appliedCount > 0;
	result["applied_count"] = Json::UInt64(appliedCount);
	result["revision"] = Json::UInt64(store.revision());
	result["changes"] = changes;
	result["documents"] = std::move(changes);
	message->reply(web::http::status_codes::OK, result);
}

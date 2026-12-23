// src/daemon/rest/RestHandlerTenancy.cpp
// Multi-tenancy routes (ported from main's TenancyHandler): namespaces,
// namespace roles and bindings, groups, and the policy export/apply documents.
// Namespace app sub-resources rewrite the request to the legacy path and
// delegate to the app handlers with the X-AppMesh-Namespace header pinned.
#include <algorithm>
#include <mutex>
#include <set>
#include <vector>

#include <boost/regex.hpp>

#include "../../common/RestClient.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "../Configuration.h"
#include "../application/Application.h"
#include "../security/AuthorizationEngine.h"
#include "../security/Security.h"
#include "../security/TenancyStore.h"
#include "HandlerUtils.h"
#include "HttpRequest.h"
#include "RestHandler.h"

// Route templates (legacy regex style; the dispatch table matches the raw URI,
// handlers decode before capturing).
// 1. Namespaces and namespace app sub-resources.
constexpr auto REST_PATH_NAMESPACES = "/appmesh/namespaces";
constexpr auto REST_PATH_NAMESPACE = R"(/appmesh/namespaces/([^/\*]+)$)";
constexpr auto REST_PATH_NAMESPACE_APPS = R"(/appmesh/namespaces/([^/\*]+)/apps$)";
constexpr auto REST_PATH_NAMESPACE_APP = R"(/appmesh/namespaces/([^/\*]+)/apps/([^/\*]+)$)";
// "run" is a collection-level POST whose name lives in the body, mirroring /appmesh/apps/run.
constexpr auto REST_PATH_NAMESPACE_APP_RUN = R"(/appmesh/namespaces/([^/\*]+)/apps/run$)";
constexpr auto REST_PATH_NAMESPACE_APP_OUTPUT = R"(/appmesh/namespaces/([^/\*]+)/apps/([^/\*]+)/output$)";
constexpr auto REST_PATH_NAMESPACE_APP_ENABLE = R"(/appmesh/namespaces/([^/\*]+)/apps/([^/\*]+)/enable$)";
constexpr auto REST_PATH_NAMESPACE_APP_DISABLE = R"(/appmesh/namespaces/([^/\*]+)/apps/([^/\*]+)/disable$)";
constexpr auto REST_PATH_NAMESPACE_APP_TASK = R"(/appmesh/namespaces/([^/\*]+)/apps/([^/\*]+)/task$)";

// 2. Namespace roles and bindings
constexpr auto REST_PATH_NAMESPACE_ROLES = R"(/appmesh/namespaces/([^/\*]+)/roles$)";
constexpr auto REST_PATH_NAMESPACE_ROLE = R"(/appmesh/namespaces/([^/\*]+)/roles/([^/\*]+)$)";
constexpr auto REST_PATH_NAMESPACE_BINDINGS = R"(/appmesh/namespaces/([^/\*]+)/bindings$)";
// "effective" is resolved inside apiNamespaceBindingView (main excludes the
// literal in the route template; the legacy regex table cannot).
constexpr auto REST_PATH_NAMESPACE_BINDING = R"(/appmesh/namespaces/([^/\*]+)/bindings/([^/\*]+)$)";

// 3. Groups and policy documents
constexpr auto REST_PATH_SEC_GROUPS = "/appmesh/security/groups";
constexpr auto REST_PATH_SEC_GROUP = R"(/appmesh/security/groups/([^/\*]+)$)";
constexpr auto REST_PATH_SEC_POLICY = "/appmesh/security/policy";
constexpr auto REST_PATH_SEC_POLICY_APPLY = "/appmesh/security/policy/apply";

namespace
{
	// Full-match capture extraction in the style of RestHandler::regexSearch,
	// returning every capture group of the decoded path.
	std::vector<std::string> restPathCaptures(const std::string &decodedPath, const char *pattern)
	{
		boost::smatch what;
		if (boost::regex_search(decodedPath, what, boost::regex(pattern)) && what.size() > 1)
		{
			std::vector<std::string> result;
			for (size_t i = 1; i < what.size(); ++i)
			{
				if (what[i].matched)
					result.push_back(Utility::stdStringTrim(what[i].str()));
			}
			if (!result.empty())
				return result;
		}
		throw std::invalid_argument("Invalid request path");
	}

	bool isSyntheticSubject(const std::string &name)
	{
		return Utility::startWith(name, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX) || Utility::startWith(name, "internal:");
	}

	void validatePrincipalSubject(const std::string &kind, const std::string &name)
	{
		if (isSyntheticSubject(name))
			return;
		std::shared_ptr<AuthorizationPrincipal> principal;
		try
		{
			principal = Security::instance()->principal(name);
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

	void validateBindingSubjects(const nlohmann::json &subjects)
	{
		if (!subjects.is_array() || subjects.empty())
			throw std::invalid_argument("binding requires a non-empty subjects array");
		for (const auto &subject : subjects)
		{
			if (!subject.is_object())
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
				validatePrincipalSubject(kind, name);
			}
		}
	}

	void validateGroupMembers(const nlohmann::json &members)
	{
		if (!members.is_array())
			throw std::invalid_argument("members must be an array");
		for (const auto &member : members)
		{
			if (!member.is_string() || member.get<std::string>().empty())
				throw std::invalid_argument("members entries must be non-empty strings");
			validatePrincipalSubject("principal", member.get<std::string>());
		}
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

	nlohmann::json validatePolicyRules(const nlohmann::json &rules)
	{
		if (!rules.is_array() || rules.empty())
			throw std::invalid_argument("role rules must be a non-empty array");
		nlohmann::json normalized = nlohmann::json::array();
		for (const auto &rule : rules)
		{
			if (!rule.is_object())
				throw std::invalid_argument("role rule must be an object");
			JSON::rejectUnknownFields(rule, {"resources", "actions", "resourceNames"}, "rule");
			if (!rule.contains("resources") || !rule["resources"].is_array() || rule["resources"].empty())
				throw std::invalid_argument("role rule requires a non-empty resources array");
			if (!rule.contains("actions") || !rule["actions"].is_array() || rule["actions"].empty())
				throw std::invalid_argument("role rule requires a non-empty actions array");
			nlohmann::json resources = nlohmann::json::array();
			nlohmann::json actions = nlohmann::json::array();
			std::set<std::string> resourceSet;
			std::set<std::string> seen;
			for (const auto &resource : rule["resources"])
			{
				if (!resource.is_string() || resource.get<std::string>() != "apps")
					throw std::invalid_argument("unknown resource type in role rule");
				if (seen.insert(resource.get<std::string>()).second)
					resources.push_back(resource.get<std::string>());
				resourceSet.insert(resource.get<std::string>());
			}
			seen.clear();
			for (const auto &action : rule["actions"])
			{
				if (!action.is_string() || knownPolicyActions().count(action.get<std::string>()) == 0)
					throw std::invalid_argument("unknown action in role rule");
				const auto name = action.get<std::string>();
				if ((name == "output" || name == "subscribe" || name == "run" || name == "task" ||
					 name == "control" || name == "delete") &&
					resourceSet.count("apps") == 0)
					throw std::invalid_argument("action is not valid for the role resources: " + name);
				if (seen.insert(name).second)
					actions.push_back(name);
			}
			nlohmann::json item = nlohmann::json::object();
			item["resources"] = std::move(resources);
			item["actions"] = std::move(actions);
			if (rule.contains("resourceNames") && !rule["resourceNames"].is_null())
			{
				if (!rule["resourceNames"].is_array())
					throw std::invalid_argument("resourceNames must be an array");
				nlohmann::json names = nlohmann::json::array();
				std::set<std::string> seenNames;
				for (const auto &name : rule["resourceNames"])
				{
					if (!name.is_string() || !validResourceNamePattern(name.get<std::string>()))
						throw std::invalid_argument("resourceNames must be exact names without wildcards or regex");
					if (seenNames.insert(name.get<std::string>()).second)
						names.push_back(name.get<std::string>());
				}
				if (names.empty())
					throw std::invalid_argument("resourceNames must not be empty");
				item["resourceNames"] = std::move(names);
			}
			normalized.push_back(std::move(item));
		}
		return normalized;
	}

	// Rewrite a namespace app sub-resource request to its legacy path and pin the
	// namespace, so the legacy handler runs unchanged.
	void delegateNamespaceAppRequest(const std::shared_ptr<HttpRequest> &message, const std::string &namespaceName,
									 const std::string &appName, const std::string &legacySuffix)
	{
		requireSafeRouteSegment(namespaceName, "namespace name");
		requireSafeRouteSegment(appName, "application name");
		message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName) + legacySuffix;
		message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
		message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	}
}

void RestHandler::bindTenancyRoutes()
{
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACES, std::bind(&RestHandler::apiNamespacesView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACES, std::bind(&RestHandler::apiNamespaceCreate, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE, std::bind(&RestHandler::apiNamespaceView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE, std::bind(&RestHandler::apiNamespaceDelete, this, std::placeholders::_1));

	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APPS, std::bind(&RestHandler::apiNamespaceAppsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APP, std::bind(&RestHandler::apiNamespaceAppView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_APP, std::bind(&RestHandler::apiNamespaceAppAdd, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_APP, std::bind(&RestHandler::apiNamespaceAppDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APPS, std::bind(&RestHandler::apiNamespaceAppsAdd, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_RUN, std::bind(&RestHandler::apiNamespaceAppRun, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APP_OUTPUT, std::bind(&RestHandler::apiNamespaceAppOutputView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_ENABLE, std::bind(&RestHandler::apiNamespaceAppEnable, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_DISABLE, std::bind(&RestHandler::apiNamespaceAppDisable, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_TASK, std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_APP_TASK, std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APP_TASK, std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_APP_TASK, std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));

	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_ROLES, std::bind(&RestHandler::apiNamespaceRolesView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_ROLE, std::bind(&RestHandler::apiNamespaceRoleView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_ROLE, std::bind(&RestHandler::apiNamespaceRolePut, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_ROLE, std::bind(&RestHandler::apiNamespaceRoleDelete, this, std::placeholders::_1));

	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_BINDINGS, std::bind(&RestHandler::apiNamespaceBindingsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_BINDING, std::bind(&RestHandler::apiNamespaceBindingView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_BINDING, std::bind(&RestHandler::apiNamespaceBindingPut, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_BINDING, std::bind(&RestHandler::apiNamespaceBindingDelete, this, std::placeholders::_1));

	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_GROUPS, std::bind(&RestHandler::apiGroupsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_GROUP, std::bind(&RestHandler::apiGroupView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_SEC_GROUP, std::bind(&RestHandler::apiGroupPut, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_SEC_GROUP, std::bind(&RestHandler::apiGroupDelete, this, std::placeholders::_1));

	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_POLICY, std::bind(&RestHandler::apiPolicyExport, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_SEC_POLICY_APPLY, std::bind(&RestHandler::apiPolicyApply, this, std::placeholders::_1));
}

void RestHandler::apiNamespacesView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespacesJson());
}

void RestHandler::apiNamespaceCreate(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_namespace_set);
	auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body, {"name", "description", "labels"}, "namespace");
	if (!body.contains("name") || !body["name"].is_string() || Utility::stdStringTrim(body["name"].get<std::string>()).empty())
		throw std::invalid_argument("namespace name is required");
	const auto name = Utility::stdStringTrim(body["name"].get<std::string>());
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

void RestHandler::apiNamespaceView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE);
	const auto namespaceName = params.at(0);
	requireNamespaceExists(namespaceName);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespaceJson(namespaceName));
}

void RestHandler::apiNamespaceDelete(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiNamespaceDelete() ";
	permissionCheck(message, PERMISSION_KEY_namespace_set);
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE);
	const auto namespaceName = params.at(0);
	requireNamespaceExists(namespaceName);
	if (isBuiltinNamespace(namespaceName))
		throw ConflictException("built-in namespace cannot be deleted: " + namespaceName);
	const auto forceText = getHttpQueryString(*message, "force");
	const bool force = forceText == "true" || forceText == "1";
	if (force)
		permissionCheck(message, PERMISSION_KEY_policy_set);
	TenancyStore::instance().requireWritable();

	auto config = Configuration::instance();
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
		std::lock_guard<std::mutex> deleteGuard(namespaceDeleteMutex);

		std::vector<nlohmann::json> definitions;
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
	nlohmann::json result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiNamespaceAppsView(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APPS);
	const auto namespaceName = params.at(0);
	requireNamespaceExists(namespaceName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiAppsView(message);
}

void RestHandler::apiNamespaceAppView(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP);
	delegateNamespaceAppRequest(message, params.at(0), params.at(1), "");
	apiAppView(message);
}

void RestHandler::apiNamespaceAppAdd(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP);
	delegateNamespaceAppRequest(message, params.at(0), params.at(1), "");
	apiAppAdd(message);
}

void RestHandler::apiNamespaceAppDelete(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP);
	delegateNamespaceAppRequest(message, params.at(0), params.at(1), "");
	apiAppDelete(message);
}

void RestHandler::apiNamespaceAppsAdd(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APPS);
	const auto namespaceName = params.at(0);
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
	apiAppAdd(message);
}

void RestHandler::apiNamespaceAppRun(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP_RUN);
	const auto namespaceName = params.at(0);
	requireSafeRouteSegment(namespaceName, "namespace name");
	message->m_relative_uri = "/appmesh/apps/run";
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiRun(message);
}

void RestHandler::apiNamespaceAppOutputView(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP_OUTPUT);
	delegateNamespaceAppRequest(message, params.at(0), params.at(1), "/output");
	apiAppOutputView(message);
}

void RestHandler::apiNamespaceAppEnable(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP_ENABLE);
	delegateNamespaceAppRequest(message, params.at(0), params.at(1), "/enable");
	apiAppEnable(message);
}

void RestHandler::apiNamespaceAppDisable(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP_DISABLE);
	delegateNamespaceAppRequest(message, params.at(0), params.at(1), "/disable");
	apiAppDisable(message);
}

void RestHandler::apiNamespaceAppTask(const std::shared_ptr<HttpRequest> &message)
{
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_APP_TASK);
	delegateNamespaceAppRequest(message, params.at(0), params.at(1), "/task");
	if (message->m_method == web::http::methods::POST)
		apiSendMessage(message);
	else if (message->m_method == web::http::methods::DEL)
		apiRemoveMessage(message);
	else if (message->m_method == web::http::methods::GET)
		apiGetMessage(message);
	else
		apiSendMessageResponse(message);
}

void RestHandler::apiNamespaceRolesView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto path = curlpp::unescape(message->m_relative_uri);
	requireNamespaceExists(restPathCaptures(path, REST_PATH_NAMESPACE_ROLES).at(0));
	message->reply(web::http::status_codes::OK, TenancyStore::instance().rolesJson());
}

void RestHandler::apiNamespaceRoleView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_ROLE);
	requireNamespaceExists(params.at(0));
	message->reply(web::http::status_codes::OK, TenancyStore::instance().roleJson(params.at(1)));
}

void RestHandler::apiNamespaceRolePut(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_ROLE);
	requireNamespaceExists(params.at(0));
	const auto &roleName = params.at(1);
	auto body = message->extractJsonObject();
	if (body.contains("name") && (!body["name"].is_string() || body["name"].get<std::string>() != roleName))
		throw std::invalid_argument("role name in the body and the request path must match");
	if (body.contains("builtin") && body["builtin"].is_boolean() && body["builtin"].get<bool>())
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

void RestHandler::apiNamespaceRoleDelete(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_ROLE);
	requireNamespaceExists(params.at(0));
	try
	{
		TenancyStore::instance().deleteRole(params.at(1));
	}
	catch (const std::invalid_argument &e)
	{
		const std::string messageText = e.what();
		if (messageText.find("built-in") != std::string::npos || messageText.find("still bound") != std::string::npos)
			throw ConflictException(messageText);
		throw;
	}
	nlohmann::json result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiNamespaceBindingsView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_BINDINGS);
	const auto namespaceName = params.at(0);
	requireNamespaceExists(namespaceName);
	if (!principalHasPermission(principalId, PERMISSION_KEY_policy_view) &&
		!TenancyStore::instance().hasNamespaceAdminBinding(principalId, namespaceName))
		throw AuthorizationException("policy-view permission or the namespace-admin role is required");
	message->reply(web::http::status_codes::OK, TenancyStore::instance().bindingsJson(namespaceName));
}

// Answers GET .../bindings/{binding}; the literal "effective" id is the
// effective-policy document (main owns it with a dedicated route).
void RestHandler::apiNamespaceBindingView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_BINDING);
	const auto &namespaceName = params.at(0);
	const auto bindingId = params.at(1);
	requireNamespaceExists(namespaceName);

	if (bindingId == "effective" && message->m_method == web::http::methods::GET)
	{
		const auto subject = Utility::stdStringTrim(getHttpQueryString(*message, "subject"));
		if (subject.empty())
			throw std::invalid_argument("subject query parameter is required");
		const bool policyView = principalHasPermission(principalId, PERMISSION_KEY_policy_view) ||
								TenancyStore::instance().hasNamespaceAdminBinding(principalId, namespaceName);
		if (!policyView && subject != principalId)
			throw AuthorizationException("policy-view permission or your own subject is required");

		const auto resource = Utility::stdStringTrim(getHttpQueryString(*message, "resource"));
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
				resourceApp = Configuration::instance()->getAppInNamespace(resourceName, namespaceName, false);
			}
		}

		// The evaluated action defaults to view; effective_actions below keeps
		// reporting every allowed action either way.
		auto action = Utility::stdStringTrim(getHttpQueryString(*message, "action"));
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
		return;
	}

	if (!principalHasPermission(principalId, PERMISSION_KEY_policy_view) &&
		!TenancyStore::instance().hasNamespaceAdminBinding(principalId, namespaceName))
		throw AuthorizationException("policy-view permission or the namespace-admin role is required");
	const auto binding = TenancyStore::instance().bindingJson(bindingId);
	const auto bindingNamespace =
		binding.contains("namespace") && binding["namespace"].is_string() ? binding["namespace"].get<std::string>() : std::string();
	if (bindingNamespace != namespaceName && !bindingNamespace.empty())
		throw NotFoundException("binding not found");
	message->reply(web::http::status_codes::OK, binding);
}

void RestHandler::apiNamespaceBindingPut(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_BINDING);
	const auto &namespaceName = params.at(0);
	const auto bindingId = params.at(1);
	// The literal "effective" id names the read-only effective-policy document.
	if (bindingId == "effective")
		throw NotFoundException("binding not found");
	requireNamespaceExists(namespaceName);
	auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body,
							{"id", "namespace", "effect", "role", "rules", "actions", "resources", "resourceNames",
							 "subjects"},
							"binding");
	if (body.contains("id") && !body["id"].is_null() &&
		(!body["id"].is_string() || body["id"].get<std::string>() != bindingId))
		throw std::invalid_argument("binding id in the body and the request path must match");
	std::string bindingNamespace = namespaceName;
	if (body.contains("namespace") && !body["namespace"].is_null())
	{
		if (!body["namespace"].is_string())
			throw std::invalid_argument("binding namespace must be a string");
		const auto requested = Utility::stdStringTrim(body["namespace"].get<std::string>());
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
		if (body["effect"].get<std::string>() == "deny")
			throw AuthorizationException("deny bindings require policy-set permission");
		if (bindingNamespace.empty())
			throw AuthorizationException("cluster-wide bindings require policy-set permission");
		try
		{
			const auto existing = TenancyStore::instance().bindingJson(bindingId);
			const auto existingNamespace =
				existing.contains("namespace") && existing["namespace"].is_string() ? existing["namespace"].get<std::string>()
																				   : std::string();
			const auto existingEffect =
				existing.contains("effect") && existing["effect"].is_string() ? existing["effect"].get<std::string>()
																			  : std::string();
			if (existingEffect == "deny" || existingNamespace.empty() || existingNamespace != namespaceName)
				throw AuthorizationException("modifying this binding requires policy-set permission");
		}
		catch (const NotFoundException &)
		{
		}
		if (!TenancyStore::instance().hasNamespaceAdminBinding(principalId, namespaceName))
			throw AuthorizationException("writing bindings requires policy-set permission or the namespace-admin role");
	}
	requireSystemNamespaceAdmin(principalId, bindingNamespace, "binding write");
	if (body.contains("subjects"))
		validateBindingSubjects(body["subjects"]);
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

void RestHandler::apiNamespaceBindingDelete(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_NAMESPACE_BINDING);
	const auto &namespaceName = params.at(0);
	const auto &bindingId = params.at(1);
	// The literal "effective" id names the read-only effective-policy document.
	if (bindingId == "effective")
		throw NotFoundException("binding not found");
	requireNamespaceExists(namespaceName);
	const auto binding = TenancyStore::instance().bindingJson(bindingId);
	const auto bindingNamespace =
		binding.contains("namespace") && binding["namespace"].is_string() ? binding["namespace"].get<std::string>() : std::string();
	const bool policySet = principalHasPermission(principalId, PERMISSION_KEY_policy_set);
	if (!policySet)
	{
		const auto effect =
			binding.contains("effect") && binding["effect"].is_string() ? binding["effect"].get<std::string>() : std::string();
		if (effect == "deny" || bindingNamespace.empty() || bindingNamespace != namespaceName)
			throw AuthorizationException("deleting this binding requires policy-set permission");
		if (!TenancyStore::instance().hasNamespaceAdminBinding(principalId, namespaceName))
			throw AuthorizationException("deleting bindings requires policy-set permission or the namespace-admin role");
	}
	else if (bindingNamespace != namespaceName && !bindingNamespace.empty())
	{
		throw NotFoundException("binding not found");
	}
	requireSystemNamespaceAdmin(principalId, bindingNamespace, "binding delete");
	TenancyStore::instance().deleteBinding(bindingId);
	nlohmann::json result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiGroupsView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupsJson());
}

void RestHandler::apiGroupView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto path = curlpp::unescape(message->m_relative_uri);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupJson(restPathCaptures(path, REST_PATH_SEC_GROUP).at(0)));
}

void RestHandler::apiGroupPut(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_SEC_GROUP);
	const auto groupName = params.at(0);
	auto body = message->extractJsonObject();
	if (body.contains("name") && (!body["name"].is_string() || body["name"].get<std::string>() != groupName))
		throw std::invalid_argument("group name in the body and the request path must match");
	if (body.contains("members"))
		validateGroupMembers(body["members"]);
	TenancyStore::instance().putGroup(groupName, body);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupJson(groupName));
}

void RestHandler::apiGroupDelete(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto path = curlpp::unescape(message->m_relative_uri);
	const auto params = restPathCaptures(path, REST_PATH_SEC_GROUP);
	const auto groupName = params.at(0);
	TenancyStore::instance().requireWritable();
	try
	{
		TenancyStore::instance().deleteGroup(groupName);
	}
	catch (const std::invalid_argument &e)
	{
		if (std::string(e.what()).find("still bound") != std::string::npos)
			throw ConflictException(e.what());
		throw;
	}
	nlohmann::json result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiPolicyExport(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	auto &store = TenancyStore::instance();
	const auto snapshot = store.policySnapshotJson();
	constexpr auto API_VERSION = "appmesh.io/v1";
	nlohmann::json documents = nlohmann::json::array();
	for (const auto &namespaceDef : snapshot["namespaces"])
	{
		const auto name = namespaceDef["name"].get<std::string>();
		if (isBuiltinNamespace(name))
			continue;
		nlohmann::json document = nlohmann::json::object();
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Namespace";
		nlohmann::json metadata = nlohmann::json::object();
		metadata["name"] = name;
		if (namespaceDef.contains("labels") && namespaceDef["labels"].is_object() && !namespaceDef["labels"].empty())
			metadata["labels"] = namespaceDef["labels"];
		document["metadata"] = std::move(metadata);
		if (namespaceDef.contains("description") && namespaceDef["description"].is_string() &&
			!namespaceDef["description"].get<std::string>().empty())
			document["description"] = namespaceDef["description"].get<std::string>();
		documents.push_back(std::move(document));
	}
	for (const auto &role : snapshot["roles"])
	{
		if (role.contains("builtin") && role["builtin"].is_boolean() && role["builtin"].get<bool>())
			continue;
		nlohmann::json document = nlohmann::json::object();
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Role";
		nlohmann::json metadata = nlohmann::json::object();
		metadata["name"] = role["name"].get<std::string>();
		document["metadata"] = std::move(metadata);
		document["rules"] = role["rules"];
		documents.push_back(std::move(document));
	}
	for (const auto &group : snapshot["groups"])
	{
		nlohmann::json document = nlohmann::json::object();
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Group";
		document["metadata"]["name"] = group["name"];
		document["members"] = group["members"];
		documents.push_back(std::move(document));
	}
	for (const auto &binding : snapshot["bindings"])
	{
		nlohmann::json document = nlohmann::json::object();
		document["apiVersion"] = API_VERSION;
		document["kind"] = "RoleBinding";
		nlohmann::json metadata = nlohmann::json::object();
		metadata["name"] = binding["id"].get<std::string>();
		const auto bindingNamespace =
			binding.contains("namespace") && binding["namespace"].is_string() ? binding["namespace"].get<std::string>() : std::string();
		if (!bindingNamespace.empty())
			metadata["namespace"] = bindingNamespace;
		document["metadata"] = std::move(metadata);
		document["effect"] = binding["effect"];
		if (binding.contains("resourceNames") && binding["resourceNames"].is_array())
			document["resourceNames"] = binding["resourceNames"];
		document["subjects"] = binding["subjects"];
		if (binding.contains("role") && binding["role"].is_string())
			document["role"] = binding["role"];
		else
		{
			document["resources"] = binding["resources"];
			document["actions"] = binding["actions"];
		}
		documents.push_back(std::move(document));
	}
	nlohmann::json result = nlohmann::json::object();
	result["revision"] = snapshot["revision"];
	result["documents"] = std::move(documents);
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiPolicyApply(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body, {"documents", "dry_run", "revision"}, "policy apply");
	if (!body.contains("documents") || !body["documents"].is_array())
		throw std::invalid_argument("documents must be an array");
	bool dryRun = false;
	if (body.contains("dry_run") && !body["dry_run"].is_null())
	{
		if (!body["dry_run"].is_boolean())
			throw std::invalid_argument("dry_run must be a boolean");
		dryRun = body["dry_run"].get<bool>();
	}
	bool hasRequestedRevision = false;
	std::uint64_t requestedRevision = 0;
	if (body.contains("revision") && !body["revision"].is_null())
	{
		if (!body["revision"].is_number_unsigned() && !body["revision"].is_number_integer())
			throw std::invalid_argument("revision must be a non-negative integer");
		if (body["revision"].is_number_integer() && body["revision"].get<long long>() < 0)
			throw std::invalid_argument("revision must be a non-negative integer");
		hasRequestedRevision = true;
		requestedRevision = body["revision"].get<std::uint64_t>();
	}
	auto &store = TenancyStore::instance();
	const auto snapshot = store.policySnapshotJson();
	const auto snapshotRevision = snapshot["revision"].get<std::uint64_t>();
	if (hasRequestedRevision && requestedRevision != snapshotRevision)
		throw ConflictException("policy revision does not match the current revision; re-export and retry");
	if (!dryRun)
		store.requireWritable();

	struct ParsedDocument
	{
		std::string kind;
		std::string name;
		std::string namespaceName;
		std::string action;
		nlohmann::json document;
		nlohmann::json definition;
	};
	std::vector<ParsedDocument> parsed;
	constexpr auto API_VERSION = "appmesh.io/v1";
	const auto documents = body["documents"];
	std::set<std::string> seenDocuments;
	for (const auto &document : documents)
	{
		if (!document.is_object())
			throw std::invalid_argument("policy document must be an object");
		if (document.contains("apiVersion") && !document["apiVersion"].is_null())
		{
			if (!document["apiVersion"].is_string() || (document["apiVersion"].get<std::string>() != API_VERSION &&
													   !document["apiVersion"].get<std::string>().empty()))
				throw std::invalid_argument(std::string("policy document apiVersion must be ") + API_VERSION);
		}
		const auto kind = Utility::stdStringTrim(JSON::optionalString(document, "kind"));
		if (kind != "Namespace" && kind != "Role" && kind != "Group" && kind != "RoleBinding")
			throw std::invalid_argument("unknown policy document kind: " + kind);
		if (!document.contains("metadata") || !document["metadata"].is_object())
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
	std::map<std::string, nlohmann::json> namespaceDefs;
	for (const auto &namespaceDef : snapshot["namespaces"])
	{
		const auto name = namespaceDef["name"].get<std::string>();
		namespaces.insert(name);
		namespaceDefs[name] = namespaceDef;
	}
	namespaces.insert("default");
	namespaces.insert("system");
	std::set<std::string> builtinRoles;
	std::set<std::string> allRoleNames;
	std::map<std::string, nlohmann::json> roleDefs;
	for (const auto &role : snapshot["roles"])
	{
		const auto name = role["name"].get<std::string>();
		allRoleNames.insert(name);
		if (role.contains("builtin") && role["builtin"].is_boolean() && role["builtin"].get<bool>())
			builtinRoles.insert(name);
		else
			roleDefs[name] = role["rules"];
	}
	std::map<std::string, nlohmann::json> bindingDefs;
	for (const auto &binding : snapshot["bindings"])
		bindingDefs[binding["id"].get<std::string>()] = binding;
	std::map<std::string, nlohmann::json> groupDefs;
	for (const auto &group : snapshot["groups"])
		groupDefs[group["name"].get<std::string>()] = group;

	const auto normalizeResourceNames = [](const nlohmann::json &value)
	{
		if (value.is_null())
			return nlohmann::json(nlohmann::json::array());
		if (!value.is_array())
			throw std::invalid_argument("resourceNames must be an array");
		nlohmann::json names = nlohmann::json::array();
		std::set<std::string> seen;
		for (const auto &name : value)
		{
			if (!name.is_string() || !validResourceNamePattern(name.get<std::string>()))
				throw std::invalid_argument("resourceNames must be exact names without wildcards or regex");
			if (seen.insert(name.get<std::string>()).second)
				names.push_back(name.get<std::string>());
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
		nlohmann::json labels = nlohmann::json::object();
		const nlohmann::json *labelSource = nullptr;
		if (document.contains("labels") && !document["labels"].is_null())
			labelSource = &document["labels"];
		else if (metadata.contains("labels") && !metadata["labels"].is_null())
			labelSource = &metadata["labels"];
		if (labelSource)
		{
			if (!labelSource->is_object())
				throw std::invalid_argument("namespace labels must be an object");
			for (auto it = labelSource->begin(); it != labelSource->end(); ++it)
			{
				if (it.key().empty() || !it.value().is_string())
					throw std::invalid_argument("namespace labels must map non-empty keys to strings");
				labels[it.key()] = it.value().get<std::string>();
			}
		}
		std::string description;
		if (document.contains("description") && !document["description"].is_null())
			description = JSON::optionalString(document, "description");
		else if (metadata.contains("description") && !metadata["description"].is_null())
			description = JSON::optionalString(metadata, "description");
		nlohmann::json definition = nlohmann::json::object();
		definition["name"] = entry.name;
		definition["description"] = description;
		definition["labels"] = labels;
		if (namespaces.count(entry.name) != 0)
		{
			const auto existing = namespaceDefs.find(entry.name);
			if (existing == namespaceDefs.end() ||
				existing->second.value("description", "") != description ||
				!existing->second.contains("labels") || existing->second["labels"] != labels)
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
		if (!document.contains("rules"))
			throw std::invalid_argument("role document requires rules");
		nlohmann::json definition = nlohmann::json::object();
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
		if (!document.contains("members") || !document["members"].is_array())
			throw std::invalid_argument("group document requires a members array");
		validateGroupMembers(document["members"]);
		nlohmann::json members = nlohmann::json::array();
		std::set<std::string> seenMembers;
		for (const auto &member : document["members"])
			if (seenMembers.insert(member.get<std::string>()).second)
				members.push_back(member.get<std::string>());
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
		nlohmann::json roleRef;
		bool hasRoleRef = false;
		if (document.contains("roleRef") && !document["roleRef"].is_null())
		{
			if (!document["roleRef"].is_object())
				throw std::invalid_argument("roleRef must be an object");
			roleRef = document["roleRef"];
			hasRoleRef = true;
		}
		auto effect = Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(document, "effect")));
		const auto roleRefEffect = hasRoleRef ? Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(roleRef, "effect")))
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
		const auto roleRefName = hasRoleRef ? Utility::stdStringTrim(JSON::optionalString(roleRef, "name")) : std::string();
		if (!roleRefName.empty())
		{
			if (!roleName.empty() && roleName != roleRefName)
				throw std::invalid_argument("binding role and roleRef.name must match");
			roleName = roleRefName;
		}
		const bool hasActions = document.contains("actions") && !document["actions"].is_null();
		const bool hasResources = document.contains("resources") && !document["resources"].is_null();
		if (!roleName.empty() && (hasActions || hasResources))
			throw std::invalid_argument("binding must specify either role or inline actions/resources");
		nlohmann::json definition = nlohmann::json::object();
		definition["id"] = entry.name;
		definition["namespace"] = entry.namespaceName;
		definition["effect"] = effect;
		if (!roleName.empty())
		{
			if (allRoleNames.count(roleName) == 0)
				throw std::invalid_argument("binding references unknown role: " + roleName);
			definition["role"] = roleName;
			if (document.contains("resourceNames") && !document["resourceNames"].is_null())
				definition["resourceNames"] = normalizeResourceNames(document["resourceNames"]);
		}
		else
		{
			if (!hasActions || !hasResources)
				throw std::invalid_argument("binding requires role or inline actions and resources");
			nlohmann::json rule = nlohmann::json::object();
			rule["resources"] = document["resources"];
			rule["actions"] = document["actions"];
			if (document.contains("resourceNames") && !document["resourceNames"].is_null())
				rule["resourceNames"] = document["resourceNames"];
			nlohmann::json rules = nlohmann::json::array();
			rules.push_back(rule);
			const auto normalized = validatePolicyRules(rules).at(0);
			definition["resources"] = normalized["resources"];
			definition["actions"] = normalized["actions"];
			if (normalized.contains("resourceNames"))
				definition["resourceNames"] = normalized["resourceNames"];
		}
		if (!document.contains("subjects") || !document["subjects"].is_array() || document["subjects"].empty())
			throw std::invalid_argument("binding requires a non-empty subjects array");
		nlohmann::json subjects = nlohmann::json::array();
		std::set<std::string> seenSubjects;
		for (const auto &subject : document["subjects"])
		{
			if (!subject.is_object())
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
			nlohmann::json item = nlohmann::json::object();
			item["kind"] = kind;
			item["name"] = subjectName;
			subjects.push_back(std::move(item));
		}
		for (const auto &subject : subjects)
		{
			const auto kind = subject["kind"].get<std::string>();
			const auto &name = subject["name"].get<std::string>();
			if (kind == "group")
			{
				if (groupDefs.count(name) == 0)
					throw ConflictException("group does not exist: " + name);
			}
			else
			{
				validatePrincipalSubject(kind, name);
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

	nlohmann::json changes = nlohmann::json::array();
	for (const auto &entry : parsed)
	{
		nlohmann::json item = nlohmann::json::object();
		item["kind"] = entry.kind;
		item["name"] = entry.name;
		if (!entry.namespaceName.empty())
			item["namespace"] = entry.namespaceName;
		item["action"] = entry.action;
		changes.push_back(std::move(item));
	}
	nlohmann::json result = nlohmann::json::object();
	result["dry_run"] = dryRun;
	result["applied"] = appliedCount > 0;
	result["applied_count"] = static_cast<std::uint64_t>(appliedCount);
	result["revision"] = static_cast<std::uint64_t>(store.revision());
	result["changes"] = changes;
	result["documents"] = changes;
	message->reply(web::http::status_codes::OK, result);
}

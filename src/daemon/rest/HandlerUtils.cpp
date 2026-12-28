// src/daemon/rest/HandlerUtils.cpp
#include "HandlerUtils.h"

#include "../../common/Utility.h"
#include "../security/AuthorizationEngine.h"
#include "../security/Security.h"
#include "../security/TenancyStore.h"
#include "http/HttpRequest.h"

bool hasUnsafeRouteChars(const std::string &value)
{
	if (value.empty() || value == "." || value == ".." || value.find('/') != std::string::npos ||
		value.find('\\') != std::string::npos || value.find('?') != std::string::npos ||
		value.find('#') != std::string::npos || value.find('%') != std::string::npos ||
		value.find('*') != std::string::npos)
		return true;
	for (const unsigned char c : value)
		if (c < 0x20 || c == 0x7f)
			return true;
	return false;
}

void requireSafeRouteSegment(const std::string &value, const char *label)
{
	if (value.find("..") != std::string::npos || hasUnsafeRouteChars(value))
		throw std::invalid_argument(std::string("invalid ") + label);
}

void addOwnerDisplayName(Json::Value &application)
{
	if (!application.isObject())
		return;
	const auto ownerPrincipalId = GET_JSON_STR_VALUE(application, JSON_KEY_APP_owner_principal_id);
	if (ownerPrincipalId.empty())
		return;
	if (ownerPrincipalId == AuthorizationStore::systemPrincipalId())
	{
		application[JSON_KEY_APP_owner_display_name] = "system";
		return;
	}

	try
	{
		const auto principal = Security::instance()->principal(ownerPrincipalId)->asJson();
		const auto displayName = GET_JSON_STR_VALUE(principal, "display_name");
		if (!displayName.empty())
			application[JSON_KEY_APP_owner_display_name] = displayName;
	}
	catch (const std::exception &)
	{
		// Presentation data must not make an otherwise valid App response fail.
		// Clients fall back to the stable owner_principal_id.
	}
}

void addOwnerDisplayNames(Json::Value &applications)
{
	if (!applications.isArray())
		return;
	for (auto &application : applications)
		addOwnerDisplayName(application);
}

bool isBuiltinNamespace(const std::string &name) { return name == "default" || name == "system"; }

std::string resolveNamespaceValue(const std::string &headerValue, const std::string &queryValue)
{
	const auto header = Utility::stdStringTrim(headerValue);
	const auto query = Utility::stdStringTrim(queryValue);
	if (!header.empty() && !query.empty() && header != query)
		throw std::invalid_argument("X-AppMesh-Namespace header and namespace query parameter must match");
	const auto resolved = !header.empty() ? header : (!query.empty() ? query : std::string("default"));
	if (!isValidNamespaceName(resolved))
		throw std::invalid_argument("invalid namespace name: " + resolved);
	if (!isBuiltinNamespace(resolved) && !TenancyStore::instance().namespaceExists(resolved))
		throw NotFoundException("namespace not found");
	return resolved;
}

std::string resolveNamespace(const std::shared_ptr<HttpRequest> &message)
{
	const auto header = message->m_headers.get(HTTP_HEADER_KEY_X_AppMesh_Namespace);
	const auto query = message->m_query.count(HTTP_QUERY_KEY_namespace) != 0 ? message->m_query.at(HTTP_QUERY_KEY_namespace)
																			  : std::string();
	return resolveNamespaceValue(header, query);
}

void requireNamespaceExists(const std::string &namespaceName)
{
	if (!isValidNamespaceName(namespaceName))
		throw std::invalid_argument("invalid namespace name: " + namespaceName);
	if (!isBuiltinNamespace(namespaceName) && !TenancyStore::instance().namespaceExists(namespaceName))
		throw NotFoundException("namespace not found");
}

bool principalHasPermission(const std::string &principalId, const std::string &permission)
{
	try
	{
		return Security::instance()->permissions(principalId).count(permission) != 0;
	}
	catch (const std::exception &)
	{
		return false;
	}
}

bool isDockerScopedPrincipal(const std::set<std::string> &permissions)
{
	if (permissions.count(PERMISSION_KEY_app_manage_all) != 0)
		return false;
	return permissions.count(PERMISSION_KEY_docker_image_view) != 0 ||
		   permissions.count(PERMISSION_KEY_docker_image_pull) != 0 ||
		   permissions.count(PERMISSION_KEY_docker_image_delete) != 0;
}

void requireContainerAppForDockerScope(const std::set<std::string> &permissions, bool containerized,
									   const char *operation)
{
	if (!isDockerScopedPrincipal(permissions) || containerized)
		return;
	throw AuthorizationException(std::string("Docker-scoped principals may only ") + operation +
								 " applications with docker_image");
}

void requireSystemNamespaceAdmin(const std::string &principalId, const std::string &namespaceName, const char *operation)
{
	if (namespaceName != "system")
		return;
	if (principalHasPermission(principalId, PERMISSION_KEY_policy_set) ||
		principalHasPermission(principalId, PERMISSION_KEY_namespace_set))
		return;
	throw AuthorizationException(std::string("system namespace ") + operation +
								 " requires policy-set or namespace-set permission");
}

void requireSystemNamespaceReadAccess(const std::string &principalId, const std::string &namespaceName)
{
	if (namespaceName != "system")
		return;
	if (principalHasPermission(principalId, PERMISSION_KEY_app_manage_all))
		return;
	throw AuthorizationException("system namespace access requires app-manage-all permission");
}

void requireEngineDecision(const std::string &principalId, const std::string &action, const std::string &resourceType,
						   const std::string &namespaceName, const std::string &resourceName,
						   const std::string &ownerPrincipalId, int legacyPermission, bool concreteResource)
{
	AuthorizationEngine::Request request;
	request.principalId = principalId;
	request.action = action;
	request.resourceType = resourceType;
	request.namespaceName = namespaceName;
	request.resourceName = resourceName;
	request.ownerPrincipalId = ownerPrincipalId;
	request.legacyPermission = legacyPermission;
	request.concreteResource = concreteResource;
	if (!AuthorizationEngine::instance().decide(request).allow)
	{
		throw AuthorizationException(Utility::stringFormat("Principal <%s> is not allowed to <%s> %s in namespace <%s>",
														   principalId.c_str(), action.c_str(), resourceType.c_str(),
														   namespaceName.c_str()));
	}
}

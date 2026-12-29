#pragma once

#include <memory>
#include <set>
#include <string>

#include <json/json.h>

class HttpRequest;

bool hasUnsafeRouteChars(const std::string &value);

void requireSafeRouteSegment(const std::string &value, const char *label);

void addOwnerDisplayName(Json::Value &application);
void addOwnerDisplayNames(Json::Value &applications);

bool isBuiltinNamespace(const std::string &name);
void requireNamespaceExists(const std::string &namespaceName);

/// Resolve the namespace of a legacy /appmesh/apps* request from the
/// X-AppMesh-Namespace header or the namespace query parameter (default "default").
std::string resolveNamespace(const std::shared_ptr<HttpRequest> &message);
/// Resolve a namespace from raw header and query values; throws on mismatch,
/// invalid syntax, or an unknown namespace.
std::string resolveNamespaceValue(const std::string &headerValue, const std::string &queryValue);

bool principalHasPermission(const std::string &principalId, const std::string &permission);

bool isDockerScopedPrincipal(const std::set<std::string> &permissions);
void requireContainerAppForDockerScope(const std::set<std::string> &permissions, bool containerized,
									   const char *operation);

void requireSystemNamespaceAdmin(const std::string &principalId, const std::string &namespaceName, const char *operation);
void requireSystemNamespaceReadAccess(const std::string &principalId, const std::string &namespaceName);

// Throws AuthorizationException when the engine denies the action.
void requireEngineDecision(const std::string &principalId, const std::string &action, const std::string &resourceType,
						   const std::string &namespaceName, const std::string &resourceName = "",
						   const std::string &ownerPrincipalId = "", int legacyPermission = 11,
						   bool concreteResource = true);

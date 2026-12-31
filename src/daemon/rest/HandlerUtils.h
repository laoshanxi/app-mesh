#pragma once

#include <memory>
#include <set>
#include <string>

#include <json/json.h>

class HttpRequest;

// Route-segment hardening shared by requireSafeRouteSegment and the router's parameter decoding:
// rejects empty, "." / "..", path separators, URL delimiters and control characters.
bool hasUnsafeRouteChars(const std::string &value);

// Stricter than hasUnsafeRouteChars: also rejects a ".." substring anywhere in the segment (e.g. "a..b").
void requireSafeRouteSegment(const std::string &value, const char *label);

// Keep immutable ownership and mutable presentation separate: display names go only into API
// responses; persistence and authorization keep using owner_principal_id exclusively.
void addOwnerDisplayName(Json::Value &application);
void addOwnerDisplayNames(Json::Value &applications);

bool isBuiltinNamespace(const std::string &name);
void requireNamespaceExists(const std::string &namespaceName);

/// Resolve raw header/query namespace values; throws on mismatch, invalid syntax, or unknown namespace.
std::string resolveNamespaceValue(const std::string &headerValue, const std::string &queryValue);
/// Resolve a legacy /appmesh/apps* namespace from X-AppMesh-Namespace header or query (default "default").
std::string resolveNamespace(const std::shared_ptr<HttpRequest> &message);

bool principalHasPermission(const std::string &principalId, const std::string &permission);

// Docker-scoped principals hold docker-image-* permissions without app-manage-all; they manage
// containers only (a native command would run inside the agent container with the daemon UID).
bool isDockerScopedPrincipal(const std::set<std::string> &permissions);
void requireContainerAppForDockerScope(const std::set<std::string> &permissions, bool containerized, const char *operation);

void requireSystemNamespaceAdmin(const std::string &principalId, const std::string &namespaceName, const char *operation);
void requireSystemNamespaceReadAccess(const std::string &principalId, const std::string &namespaceName);

// Throws AuthorizationException when the engine denies the action.
void requireEngineDecision(const std::string &principalId, const std::string &action, const std::string &resourceType,
						   const std::string &namespaceName, const std::string &resourceName = "",
						   const std::string &ownerPrincipalId = "", int legacyPermission = 11,
						   bool concreteResource = true);

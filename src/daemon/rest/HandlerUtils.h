// src/daemon/rest/HandlerUtils.h
#pragma once

#include <memory>
#include <set>
#include <string>

#include <json/json.h>

class HttpRequest;

/// Helpers shared by the domain REST handlers. Route-segment hardening,
/// owner display-name decoration, namespace resolution, and the
/// namespace/system authorization gates that more than one handler domain
/// applies.

// Route segment hardening shared by requireSafeRouteSegment and the router's
// parameter decoding: empty, "." / "..", path separators, URL delimiters
// and control characters.
bool hasUnsafeRouteChars(const std::string &value);

// Stricter than hasUnsafeRouteChars: also rejects a ".." substring anywhere in
// the segment (e.g. "a..b"), not just the exact "." / ".." segments.
void requireSafeRouteSegment(const std::string &value, const char *label);

// Keep immutable ownership and mutable presentation separate. The display name
// is added only to API responses; persistence and authorization continue to
// use owner_principal_id exclusively.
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

// Docker-scoped principals hold docker-image-* permissions without app-manage-all.
// They manage containers only: native command apps would execute inside the agent
// container with the daemon UID, docker.sock, and work/auth access.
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

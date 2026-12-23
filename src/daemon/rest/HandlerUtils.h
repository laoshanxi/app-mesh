// src/daemon/rest/HandlerUtils.h
#pragma once

#include <memory>
#include <string>

class HttpRequest;

/// Helpers shared by the REST handlers. Route-segment hardening, namespace
/// resolution, and the namespace/system authorization gates that more than one
/// handler domain applies. (Ported from main's HandlerUtils; the owner
/// display-name decoration stays file-local to RestHandler.cpp here.)

// Route segment hardening: empty, "." / "..", path separators, URL delimiters
// and control characters.
bool hasUnsafeRouteChars(const std::string &value);

// Stricter than hasUnsafeRouteChars: also rejects a ".." substring anywhere in
// the segment (e.g. "a..b"), not just the exact "." / ".." segments.
void requireSafeRouteSegment(const std::string &value, const char *label);

bool isBuiltinNamespace(const std::string &name);
void requireNamespaceExists(const std::string &namespaceName);

/// Resolve the namespace of a legacy /appmesh/apps* request from the
/// X-AppMesh-Namespace header or the namespace query parameter (default "default").
std::string resolveNamespace(const std::shared_ptr<HttpRequest> &message);
/// Resolve a namespace from raw header and query values; throws on mismatch,
/// invalid syntax, or an unknown namespace.
std::string resolveNamespaceValue(const std::string &headerValue, const std::string &queryValue);

bool principalHasPermission(const std::string &principalId, const std::string &permission);

void requireSystemNamespaceAdmin(const std::string &principalId, const std::string &namespaceName, const char *operation);
void requireSystemNamespaceReadAccess(const std::string &principalId, const std::string &namespaceName);

// Throws AuthorizationException when the engine denies the action.
void requireEngineDecision(const std::string &principalId, const std::string &action, const std::string &resourceType,
						   const std::string &namespaceName, const std::string &resourceName = "",
						   const std::string &ownerPrincipalId = "", int legacyPermission = 11,
						   bool concreteResource = true);

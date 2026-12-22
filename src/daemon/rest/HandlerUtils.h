// src/daemon/rest/HandlerUtils.h
#pragma once

#include <string>

#include <json/json.h>

/// Helpers shared by the domain REST handlers. Route-segment hardening,
/// owner display-name decoration, and the namespace/system authorization gates
/// that more than one handler domain applies.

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

bool principalHasPermission(const std::string &principalId, const std::string &permission);

void requireSystemNamespaceAdmin(const std::string &principalId, const std::string &namespaceName, const char *operation);
void requireSystemNamespaceReadAccess(const std::string &principalId, const std::string &namespaceName);

// Throws AuthorizationException when the engine denies the action.
void requireEngineDecision(const std::string &principalId, const std::string &action, const std::string &resourceType,
						   const std::string &namespaceName, const std::string &resourceName = "",
						   const std::string &ownerPrincipalId = "", int legacyPermission = 11,
						   bool concreteResource = true);

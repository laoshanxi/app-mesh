#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "AuthorizationStore.h"

struct AuthorizationDecision
{
	bool allow;
	std::string reason;
	std::uint64_t revision;
	AuthorizationDecision() : allow(false), revision(0) {}
};

/// Resource-level authorization over namespaces, roles, bindings, and legacy
/// App share bits. Compiles and caches the tenancy snapshot keyed by revision.
class AuthorizationEngine
{
public:
	struct SubjectContext
	{
		bool active;
		std::set<std::string> permissions;
		std::set<std::string> groups;
		SubjectContext() : active(true) {}
	};

	struct Request
	{
		std::string principalId;
		std::string action;
		std::string resourceType; // "apps"; unknown type is denied
		std::string namespaceName;
		std::string resourceName;
		std::string ownerPrincipalId; // App owner_principal_id
		int legacyPermission;		  // App share bits; ignored outside default namespace
		std::string legacyGlobalPermission; // Checked only after explicit deny bindings.
		const SubjectContext *context; // null resolves via Security and TenancyStore
		/// False when the request names a type or a resource that was not resolved
		/// to a concrete existing app; disables legacy ownerless/share rules.
		bool concreteResource;
		Request() : legacyPermission(11), context(nullptr), concreteResource(true) {}
	};

	static AuthorizationEngine &instance();
	AuthorizationDecision decide(const Request &request) const;
	/// {allow, reason, revision, effective_actions: [...]}
	nlohmann::json explain(const Request &request) const;
	/// Canonical action list of a resource type in policy order; an unknown
	/// resource type yields an empty list.
	static const std::vector<std::string> &actionsForResource(const std::string &resourceType);
	/// Read actions ("view"/"output"/"subscribe"); the legacy set is identical
	/// ("run" is never a read: execution requires an explicit grant).
	static bool isReadAction(const std::string &action);
	static bool isLegacyReadAction(const std::string &action);
	/// Resolve a principal through the supplied lookups. Fails closed when the
	/// principal is missing or inactive; only an existing active principal
	/// yields an active context and loads its permissions.
	static SubjectContext resolveSubjectContext(
		const std::string &principalId,
		const std::function<std::shared_ptr<AuthorizationPrincipal>(const std::string &)> &principalLookup,
		const std::function<std::set<std::string>(const std::string &)> &permissionsLookup);

private:
	AuthorizationEngine() : m_cachedRevision(0), m_cachedGeneration(0) {}

	struct CompiledRule
	{
		std::set<std::string> resources;
		std::set<std::string> actions;
		std::set<std::string> resourceNames;
	};
	struct CompiledSubject
	{
		std::string kind;
		std::string name;
	};
	struct CompiledBinding
	{
		std::string id;
		std::string namespaceName;
		bool deny;
		std::vector<CompiledSubject> subjects;
		std::vector<CompiledRule> rules;
		std::set<std::string> resourceNames;
		CompiledBinding() : deny(false) {}
	};
	struct CompiledSnapshot
	{
		bool valid;
		std::uint64_t revision;
		std::set<std::string> namespaces;
		std::map<std::string, std::set<std::string>> groupMembers;
		std::vector<CompiledBinding> bindings;
		CompiledSnapshot() : valid(true), revision(0) {}
	};

	std::shared_ptr<const CompiledSnapshot> snapshot() const;
	AuthorizationDecision decideWithPolicy(const Request &request,
										   const std::shared_ptr<const CompiledSnapshot> &policy) const;

	mutable std::mutex m_cacheMutex;
	mutable std::shared_ptr<const CompiledSnapshot> m_cached;
	mutable std::uint64_t m_cachedRevision;
	mutable std::uint64_t m_cachedGeneration;
};

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <json/json.h>

#include "AuthorizationStore.h"

struct AuthorizationDecision
{
	bool allow = false;
	std::string reason;
	std::uint64_t revision = 0;
};

/// Resource-level authorization over namespaces, roles, bindings, and legacy App share bits;
/// compiles and caches the tenancy snapshot keyed by revision.
class AuthorizationEngine
{
public:
	struct SubjectContext
	{
		bool active = true;
		std::set<std::string> permissions;
		std::set<std::string> groups;
	};

	struct Request
	{
		std::string principalId;
		std::string action;
		std::string resourceType; ///< "apps"; unknown type is denied
		std::string namespaceName;
		std::string resourceName;
		std::string ownerPrincipalId;
		int legacyPermission = 11;               ///< App share bits; ignored outside default namespace
		std::string legacyGlobalPermission;      ///< Checked only after explicit deny bindings
		const SubjectContext *context = nullptr; ///< null resolves via Security and TenancyStore
		/// False when the resource was not resolved to an existing app; disables legacy ownerless/share rules.
		bool concreteResource = true;
	};

	static AuthorizationEngine &instance();
	AuthorizationDecision decide(const Request &request) const;
	/// {allow, reason, revision, effective_actions: [...]}
	Json::Value explain(const Request &request) const;
	/// Canonical action list of a resource type in policy order; unknown type yields an empty list.
	static const std::vector<std::string> &actionsForResource(const std::string &resourceType);
	/// Read actions ("view"/"output"/"subscribe"); legacy set is identical, and "run" is never a read.
	static bool isReadAction(const std::string &action);
	static bool isLegacyReadAction(const std::string &action);
	/// Resolve a principal via the supplied lookups; fails closed when missing or inactive.
	static SubjectContext
	resolveSubjectContext(const std::string &principalId,
						  const std::function<std::shared_ptr<AuthorizationPrincipal>(const std::string &)> &principalLookup,
						  const std::function<std::set<std::string>(const std::string &)> &permissionsLookup);

private:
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
		bool deny = false;
		std::vector<CompiledSubject> subjects;
		std::vector<CompiledRule> rules;
		std::set<std::string> resourceNames;
	};
	struct CompiledSnapshot
	{
		bool valid = true;
		std::uint64_t revision = 0;
		std::set<std::string> namespaces;
		std::map<std::string, std::set<std::string>> groupMembers;
		std::vector<CompiledBinding> bindings;
	};

	std::shared_ptr<const CompiledSnapshot> snapshot() const;
	AuthorizationDecision decideWithPolicy(const Request &request,
										   const std::shared_ptr<const CompiledSnapshot> &policy) const;

	mutable std::mutex m_cacheMutex;
	mutable std::shared_ptr<const CompiledSnapshot> m_cached;
	mutable std::uint64_t m_cachedRevision = 0;
	mutable std::uint64_t m_cachedGeneration = 0;
};

#include "AuthorizationEngine.h"

#include "ReplicationSnapshot.h"
#include "Security.h"
#include "TenancyStore.h"

#include "../../common/Utility.h"
#include "../../common/json.h"

#include <stdexcept>

namespace
{
	bool isKnownAction(const std::string &resourceType, const std::string &action)
	{
		const auto &actions = AuthorizationEngine::actionsForResource(resourceType);
		return std::find(actions.begin(), actions.end(), action) != actions.end();
	}
} // namespace

const std::vector<std::string> &AuthorizationEngine::actionsForResource(const std::string &resourceType)
{
	static const std::vector<std::string> apps{"view", "output", "subscribe", "run", "task", "control", "edit", "delete"};
	static const std::vector<std::string> none;
	if (resourceType == "apps")
		return apps;
	return none;
}

bool AuthorizationEngine::isReadAction(const std::string &action)
{
	return action == "view" || action == "output" || action == "subscribe";
}

bool AuthorizationEngine::isLegacyReadAction(const std::string &action)
{
	// "run" is an execution, not a read: the pre-ACL others-read share bit must
	// never by itself allow running an application (packaged task apps such as
	// py-exec/py-task would otherwise be an authenticated RCE). Grant runs
	// explicitly, e.g. via the built-in "task-runner" role.
	return isReadAction(action);
}

AuthorizationEngine &AuthorizationEngine::instance()
{
	static AuthorizationEngine engine;
	return engine;
}

std::shared_ptr<const AuthorizationEngine::CompiledSnapshot> AuthorizationEngine::snapshot() const
{
	nlohmann::json policyRoot;
	std::uint64_t revision = 0;
	std::uint64_t generation = 0;
	try
	{
		auto &store = TenancyStore::instance();
		store.initialize();
		policyRoot = store.policySnapshotJson();
		revision = policyRoot.at("revision").get<std::uint64_t>();
		generation = policyRoot.contains("generation") ? policyRoot.at("generation").get<std::uint64_t>() : 0;
	}
	catch (const std::exception &e)
	{
		LOG_ERR << "AuthorizationEngine::snapshot() failed to load tenancy policy: " << e.what();
		auto invalid = std::make_shared<CompiledSnapshot>();
		invalid->valid = false;
		return invalid;
	}

	{
		std::lock_guard<std::mutex> guard(m_cacheMutex);
		if (m_cached && m_cachedRevision == revision && m_cachedGeneration == generation)
			return m_cached;
	}

	auto built = std::make_shared<CompiledSnapshot>();
	built->revision = revision;
	const auto parseRule = [](const nlohmann::json &rule)
	{
		CompiledRule compiled;
		for (const auto &resource : rule.at("resources"))
			compiled.resources.insert(resource.get<std::string>());
		for (const auto &action : rule.at("actions"))
			compiled.actions.insert(action.get<std::string>());
		if (rule.contains("resourceNames") && rule.at("resourceNames").is_array())
			for (const auto &name : rule.at("resourceNames"))
				compiled.resourceNames.insert(name.get<std::string>());
		return compiled;
	};
	try
	{
		for (const auto &namespaceDef : policyRoot.at("namespaces"))
			built->namespaces.insert(namespaceDef.at("name").get<std::string>());
		for (const auto &group : policyRoot.at("groups"))
		{
			const auto groupName = group.at("name").get<std::string>();
			for (const auto &member : group.at("members"))
				built->groupMembers[member.get<std::string>()].insert(groupName);
		}

		std::map<std::string, std::vector<CompiledRule>> roleRules;
		for (const auto &role : policyRoot.at("roles"))
		{
			std::vector<CompiledRule> rules;
			for (const auto &rule : role.at("rules"))
				rules.push_back(parseRule(rule));
			roleRules[role.at("name").get<std::string>()] = std::move(rules);
		}

		for (const auto &bindingDef : policyRoot.at("bindings"))
		{
			CompiledBinding binding;
			binding.id = bindingDef.at("id").get<std::string>();
			binding.namespaceName = bindingDef.contains("namespace") && bindingDef.at("namespace").is_string()
										? bindingDef.at("namespace").get<std::string>()
										: "";
			binding.deny = bindingDef.at("effect").get<std::string>() == "deny";
			for (const auto &subject : bindingDef.at("subjects"))
			{
				CompiledSubject compiledSubject;
				compiledSubject.kind = subject.at("kind").get<std::string>();
				compiledSubject.name = subject.at("name").get<std::string>();
				binding.subjects.push_back(std::move(compiledSubject));
			}
			if (bindingDef.contains("resourceNames") && bindingDef.at("resourceNames").is_array())
				for (const auto &name : bindingDef.at("resourceNames"))
					binding.resourceNames.insert(name.get<std::string>());
			if (bindingDef.contains("role") && bindingDef.at("role").is_string())
			{
				const auto found = roleRules.find(bindingDef.at("role").get<std::string>());
				if (found == roleRules.end())
					throw std::runtime_error("binding references unknown role: " +
											 bindingDef.at("role").get<std::string>());
				binding.rules = found->second;
			}
			else
			{
				CompiledRule rule;
				for (const auto &resource : bindingDef.at("resources"))
					rule.resources.insert(resource.get<std::string>());
				for (const auto &action : bindingDef.at("actions"))
					rule.actions.insert(action.get<std::string>());
				binding.rules.push_back(std::move(rule));
			}
			built->bindings.push_back(std::move(binding));
		}
	}
	catch (const std::exception &e)
	{
		LOG_ERR << "AuthorizationEngine::snapshot() failed to compile tenancy policy: " << e.what();
		built->valid = false;
		built->bindings.clear();
	}

	{
		std::lock_guard<std::mutex> guard(m_cacheMutex);
		m_cached = built;
		m_cachedRevision = revision;
		m_cachedGeneration = generation;
	}
	return built;
}

AuthorizationEngine::SubjectContext AuthorizationEngine::resolveSubjectContext(
	const std::string &principalId,
	const std::function<std::shared_ptr<AuthorizationPrincipal>(const std::string &)> &principalLookup,
	const std::function<std::set<std::string>(const std::string &)> &permissionsLookup)
{
	SubjectContext resolved;
	resolved.active = false;
	if (principalId.empty())
		return resolved;
	const auto principal = principalLookup ? principalLookup(principalId) : nullptr;
	if (!principal || !principal->active())
		return resolved;
	if (permissionsLookup)
		resolved.permissions = permissionsLookup(principalId);
	resolved.active = true;
	return resolved;
}

AuthorizationDecision AuthorizationEngine::decide(const Request &request) const
{
	std::lock_guard<std::recursive_mutex> guard(ReplicationSnapshot::mutex());
	return decideWithPolicy(request, snapshot());
}

AuthorizationDecision AuthorizationEngine::decideWithPolicy(const Request &request,
															const std::shared_ptr<const CompiledSnapshot> &policy) const
{
	const static char fname[] = "AuthorizationEngine::decideWithPolicy() ";
	AuthorizationDecision decision;
	decision.revision = policy->revision;

	SubjectContext resolved;
	resolved.active = false;
	const SubjectContext *context = request.context;
	const bool resolveViaSecurity = context == nullptr;
	if (resolveViaSecurity)
	{
		try
		{
			const auto security = Security::instance();
			resolved = resolveSubjectContext(
				request.principalId,
				[&security](const std::string &id) { return security->principal(id); },
				[&security](const std::string &id) { return security->permissions(id); });
		}
		catch (const std::exception &)
		{
			resolved = SubjectContext();
			resolved.active = false;
		}
		// Temporary compatibility: synthetic workflow controllers are not
		// provisioned as principals, so they have no Security record.
		if (Utility::startWith(request.principalId, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX))
			resolved.active = true;
		if (resolved.active)
		{
			const auto found = policy->groupMembers.find(request.principalId);
			if (found != policy->groupMembers.end())
				resolved.groups = found->second;
		}
		context = &resolved;
	}

	if (request.principalId.empty() || !context->active)
	{
		decision.reason = "principal_inactive";
		return decision;
	}

	if (request.resourceType != "apps")
	{
		decision.reason = "default_deny";
		return decision;
	}
	if (!isKnownAction(request.resourceType, request.action))
	{
		decision.reason = "default_deny";
		return decision;
	}
	if (!request.namespaceName.empty() && policy->valid &&
		policy->namespaces.count(request.namespaceName) == 0)
	{
		decision.reason = "namespace_not_found";
		return decision;
	}

	// Administrator bypass; deny bindings do not override it.
	if (context->permissions.count(PERMISSION_KEY_app_manage_all) != 0)
	{
		decision.allow = true;
		decision.reason = "admin_manage_all";
		LOG_INF << fname << "admin bypass allow: principal <" << request.principalId << "> action <"
				<< request.action << "> resource <" << request.resourceType << "/" << request.namespaceName
				<< "/" << request.resourceName << "> reason <" << decision.reason << "> revision <"
				<< decision.revision << ">";
		return decision;
	}
	if (context->permissions.count(PERMISSION_KEY_view_all_app) != 0 && isReadAction(request.action))
	{
		decision.allow = true;
		decision.reason = "admin_view_all";
		LOG_INF << fname << "admin bypass allow: principal <" << request.principalId << "> action <"
				<< request.action << "> resource <" << request.resourceType << "/" << request.namespaceName
				<< "/" << request.resourceName << "> reason <" << decision.reason << "> revision <"
				<< decision.revision << ">";
		return decision;
	}

	// Fail closed when the policy snapshot could not be compiled.
	if (!policy->valid)
	{
		decision.reason = "default_deny";
		return decision;
	}

	// Json-level twin of this matcher over the compiled subjects: TenancyStore::subjectMatches.
	const auto subjectMatches = [&request, context](const CompiledBinding &binding)
	{
		for (const auto &subject : binding.subjects)
		{
			if (subject.kind == "principal" || subject.kind == "service")
			{
				if (subject.name == request.principalId)
					return true;
			}
			else if (subject.kind == "group" && context->groups.count(subject.name) != 0)
			{
				return true;
			}
		}
		return false;
	};
	const auto bindingMatches = [&request, &subjectMatches](const CompiledBinding &binding, bool deny)
	{
		if (binding.deny != deny)
			return false;
		if (!binding.namespaceName.empty() && binding.namespaceName != request.namespaceName)
			return false;
		if (!subjectMatches(binding))
			return false;
		if (!binding.resourceNames.empty() && binding.resourceNames.count(request.resourceName) == 0)
			return false;
		for (const auto &rule : binding.rules)
		{
			if (rule.resources.count(request.resourceType) == 0)
				continue;
			if (rule.actions.count(request.action) == 0)
				continue;
			if (!rule.resourceNames.empty() && rule.resourceNames.count(request.resourceName) == 0)
				continue;
			return true;
		}
		return false;
	};

	// Explicit deny bindings (cluster-wide and this namespace) win over owner and allow.
	for (const auto &binding : policy->bindings)
	{
		if (bindingMatches(binding, true))
		{
			decision.reason = "explicit_deny";
			return decision;
		}
	}

	if (request.namespaceName == "default" && !request.concreteResource &&
		!request.legacyGlobalPermission.empty() &&
		context->permissions.count(request.legacyGlobalPermission) != 0)
	{
		decision.allow = true;
		decision.reason = "legacy_global";
		return decision;
	}

	if (!request.ownerPrincipalId.empty() && request.ownerPrincipalId == request.principalId)
	{
		decision.allow = true;
		decision.reason = "owner";
		return decision;
	}

	for (const auto &binding : policy->bindings)
	{
		if (bindingMatches(binding, false))
		{
			decision.allow = true;
			decision.reason = "explicit_allow";
			return decision;
		}
	}

	// Legacy App share bits apply only to the default namespace and a concrete app.
	if (request.namespaceName == "default")
	{
		if (request.concreteResource && request.ownerPrincipalId.empty())
		{
			decision.allow = true;
			decision.reason = "legacy_ownerless";
			return decision;
		}
		// Temporary compatibility: the workflow controller keeps read access until
		// workflow scoping lands and binds it to its namespace.
		if (request.resourceType == "apps" &&
			Utility::startWith(request.principalId, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX) &&
			(request.action == "view" || request.action == "output" || request.action == "subscribe"))
		{
			decision.allow = true;
			decision.reason = "workflow_controller";
			return decision;
		}
		if (request.concreteResource)
		{
			if (request.legacyPermission == 0)
			{
				decision.allow = true;
				decision.reason = "legacy_share";
				return decision;
			}
			const int other = request.legacyPermission > 0 ? (request.legacyPermission / 10) % 10 : -1;
			if (other == 2 && isLegacyReadAction(request.action))
			{
				decision.allow = true;
				decision.reason = "legacy_share";
				return decision;
			}
			if (other == 3)
			{
				decision.allow = true;
				decision.reason = "legacy_share";
				return decision;
			}
		}
	}

	decision.reason = "default_deny";
	return decision;
}

nlohmann::json AuthorizationEngine::explain(const Request &request) const
{
	const auto policy = snapshot();
	const auto decision = decideWithPolicy(request, policy);
	nlohmann::json result;
	result["allow"] = decision.allow;
	result["reason"] = decision.reason;
	result["revision"] = decision.revision;
	result["effective_actions"] = nlohmann::json::array();
	for (const auto &action : actionsForResource(request.resourceType))
	{
		Request probe = request;
		probe.action = action;
		if (decideWithPolicy(probe, policy).allow)
			result["effective_actions"].push_back(action);
	}
	return result;
}

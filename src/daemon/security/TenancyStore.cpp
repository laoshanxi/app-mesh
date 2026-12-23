#include "TenancyStore.h"

#include "../../common/DateTime.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "AuthorizationEngine.h"
#include "ReplicationSnapshot.h"
#include "Security.h"

#include <algorithm>
#include <chrono>
#include <limits>
#include <stdexcept>

namespace
{
	constexpr const char *TENANCY_CONFIG_FILE = "tenancy.yaml";
	constexpr const char *TENANCY_REPLICA_FILE = "replica-tenancy.yaml";
	constexpr const char *TENANCY_API_VERSION = "appmesh.io/v1";
	constexpr const char *BUILTIN_NAMESPACE_EPOCH = "1970-01-01T00:00:00Z";

	std::string requiredString(const nlohmann::json &obj, const char *field)
	{
		if (!obj.contains(field) || !obj.at(field).is_string())
			throw std::invalid_argument(std::string(field) + " must be a string");
		const auto value = obj.at(field).get<std::string>();
		if (value.empty())
			throw std::invalid_argument(std::string(field) + " must not be empty");
		return value;
	}

	std::vector<std::string> uniqueStrings(const std::vector<std::string> &values)
	{
		std::vector<std::string> result;
		std::set<std::string> seen;
		for (const auto &value : values)
			if (seen.insert(value).second)
				result.push_back(value);
		return result;
	}

	void validateResourceName(const std::string &name)
	{
		if (name.find_first_of("*?[](){}|^$+\\") != std::string::npos)
			throw std::invalid_argument("resourceNames must be exact names without wildcards or regex: " + name);
	}

	std::vector<std::string> readResourceNames(const nlohmann::json &obj)
	{
		if (!obj.contains("resourceNames") || obj.at("resourceNames").is_null())
			return std::vector<std::string>();
		const auto names = uniqueStrings(
			JSON::readStringArray<std::vector<std::string>>(obj.at("resourceNames"), "resourceNames", true));
		for (const auto &name : names)
			validateResourceName(name);
		return names;
	}

	const std::set<std::string> &appsActions()
	{
		static const std::set<std::string> actions = []()
		{
			const auto &list = AuthorizationEngine::actionsForResource("apps");
			return std::set<std::string>(list.begin(), list.end());
		}();
		return actions;
	}

	const std::set<std::string> &actionsForResource(const std::string &resource)
	{
		if (resource == "apps")
			return appsActions();
		throw std::invalid_argument("unknown resource type: " + resource);
	}

	const std::set<std::string> &rootFields()
	{
		static const std::set<std::string> fields{"apiVersion", "revision", "namespaces", "roles", "bindings",
												  "groups"};
		return fields;
	}

	const std::set<std::string> &namespaceFields()
	{
		static const std::set<std::string> fields{"name", "description", "labels", "created_at", "uid"};
		return fields;
	}

	const std::set<std::string> &roleFields()
	{
		static const std::set<std::string> fields{"name", "builtin", "rules"};
		return fields;
	}

	const std::set<std::string> &groupFields()
	{
		static const std::set<std::string> fields{"name", "members"};
		return fields;
	}

	const std::set<std::string> &ruleFields()
	{
		static const std::set<std::string> fields{"resources", "actions", "resourceNames"};
		return fields;
	}

	const std::set<std::string> &bindingFields()
	{
		static const std::set<std::string> fields{"id", "namespace", "effect", "role", "actions", "resources",
												  "resourceNames", "subjects"};
		return fields;
	}

	const std::set<std::string> &subjectFields()
	{
		static const std::set<std::string> fields{"kind", "name"};
		return fields;
	}

	nlohmann::json normalizeRuleLists(const nlohmann::json &rule, const std::set<std::string> *allowedFields)
	{
		if (!rule.is_object())
			throw std::invalid_argument("rule must be an object");
		if (allowedFields)
			JSON::rejectUnknownFields(rule, *allowedFields, "rule");
		if (!rule.contains("resources") || rule.at("resources").is_null())
			throw std::invalid_argument("rule requires resources");
		if (!rule.contains("actions") || rule.at("actions").is_null())
			throw std::invalid_argument("rule requires actions");
		const auto resources =
			uniqueStrings(JSON::readStringArray<std::vector<std::string>>(rule.at("resources"), "resources", true));
		const auto actions =
			uniqueStrings(JSON::readStringArray<std::vector<std::string>>(rule.at("actions"), "actions", true));
		for (const auto &resource : resources)
			if (resource != "apps")
				throw std::invalid_argument("unknown resource type: " + resource);
		for (const auto &action : actions)
		{
			bool known = false;
			for (const auto &resource : resources)
				if (actionsForResource(resource).count(action) != 0)
					known = true;
			if (!known)
				throw std::invalid_argument("unknown action: " + action);
		}
		nlohmann::json normalized;
		normalized["resources"] = JSON::toJsonArray(resources);
		normalized["actions"] = JSON::toJsonArray(actions);
		const auto resourceNames = readResourceNames(rule);
		if (!resourceNames.empty())
			normalized["resourceNames"] = JSON::toJsonArray(resourceNames);
		return normalized;
	}

	nlohmann::json normalizeRules(const nlohmann::json &rules)
	{
		if (!rules.is_array())
			throw std::invalid_argument("role rules must be an array");
		if (rules.empty())
			throw std::invalid_argument("role rules must not be empty");
		nlohmann::json normalized = nlohmann::json::array();
		for (const auto &rule : rules)
			normalized.push_back(normalizeRuleLists(rule, &ruleFields()));
		return normalized;
	}

	nlohmann::json makeRule(std::initializer_list<const char *> resources, const std::vector<std::string> &actions)
	{
		nlohmann::json rule;
		nlohmann::json resourceArray = nlohmann::json::array();
		for (const auto resource : resources)
			resourceArray.push_back(resource);
		rule["resources"] = std::move(resourceArray);
		rule["actions"] = JSON::toJsonArray(actions);
		return rule;
	}

	nlohmann::json makeRule(std::initializer_list<const char *> resources, std::initializer_list<const char *> actions)
	{
		return makeRule(resources, std::vector<std::string>(actions.begin(), actions.end()));
	}

	nlohmann::json makeRule(std::initializer_list<const char *> resources, std::initializer_list<const char *> actions,
							std::initializer_list<const char *> resourceNames)
	{
		auto rule = makeRule(resources, actions);
		nlohmann::json nameArray = nlohmann::json::array();
		for (const auto name : resourceNames)
			nameArray.push_back(name);
		rule["resourceNames"] = std::move(nameArray);
		return rule;
	}

	nlohmann::json makeRoleDef(std::vector<nlohmann::json> rules)
	{
		nlohmann::json def;
		nlohmann::json ruleArray = nlohmann::json::array();
		for (auto &rule : rules)
			ruleArray.push_back(std::move(rule));
		def["rules"] = std::move(ruleArray);
		return def;
	}

	const std::map<std::string, nlohmann::json> &builtinRoles()
	{
		static const std::map<std::string, nlohmann::json> roles = []()
		{
			std::map<std::string, nlohmann::json> result;
			const auto allApps = []()
			{
				return makeRule({"apps"}, AuthorizationEngine::actionsForResource("apps"));
			};
			result["namespace-admin"] = makeRoleDef({allApps()});
			result["app-editor"] = makeRoleDef({allApps()});
			result["app-operator"] = makeRoleDef({makeRule({"apps"}, {"view", "output", "subscribe", "run", "task", "control"})});
			result["app-viewer"] = makeRoleDef({makeRule({"apps"}, {"view", "output", "subscribe"})});
			// Run and task the packaged task applications only. The legacy others-read
			// share bit no longer implies "run" (an execution, not a read), so this is
			// the explicit, revocable grant that keeps py-exec/py-task convenient:
			//   appm auth grant --role task-runner --principal <principal>
			result["task-runner"] = makeRoleDef(
				{makeRule({"apps"}, {"view", "output", "subscribe", "run", "task"}, {"py-exec", "py-task"})});
			return result;
		}();
		return roles;
	}

	bool isBuiltinRole(const std::string &name) { return builtinRoles().count(name) != 0; }

	std::uint64_t readRevision(const nlohmann::json &value)
	{
		if (!value.is_number_integer() && !value.is_number_unsigned())
			throw std::invalid_argument("revision must be a non-negative integer");
		if (value.is_number_integer() && value.get<std::int64_t>() < 0)
			throw std::invalid_argument("revision must be a non-negative integer");
		return value.get<std::uint64_t>();
	}

	nlohmann::json namespaceView(const std::string &name, const nlohmann::json &stored)
	{
		nlohmann::json view = stored;
		view["name"] = name;
		return view;
	}
} // namespace

TenancyStore &TenancyStore::instance()
{
	static TenancyStore store;
	return store;
}

TenancyStore::Data TenancyStore::defaultData()
{
	Data data;
	// No created_at: the built-ins normalize to BUILTIN_NAMESPACE_EPOCH so every
	// fresh install derives identical content (and uid) and a new replica can
	// accept the owner's first snapshot instead of forking on revision 0.
	nlohmann::json labels = nlohmann::json::object();
	nlohmann::json def;
	def["description"] = "Built-in namespace";
	def["labels"] = labels;
	data.namespaces["default"] = normalizeNamespaceDef("default", def);
	def["description"] = "System namespace";
	data.namespaces["system"] = normalizeNamespaceDef("system", def);
	return data;
}

void TenancyStore::initialize()
{
	const static char fname[] = "TenancyStore::initialize() ";
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto replicationSource = Utility::getenvTrimmed(AuthReplication::ENV_FROM);
	m_replicaMode = !replicationSource.empty();
	m_readOnly = m_replicaMode || Utility::getenvTrimmed(AUTH_ROLE_ENV) == "follower";
	m_replicaCacheFile = Utility::getWorkConfigFilePath(TENANCY_REPLICA_FILE);
	if (m_initialized)
		return;
	try
	{
		const auto recovered = m_replicaMode ? ReplicationSnapshot::recoveredSection("Tenancy") : nlohmann::json();
		if (!recovered.is_null())
		{
			m_data = parseSnapshot(recovered);
			commitLocked(m_data);
			LOG_WAR << fname << "recovered tenancy policy from the replication transaction journal";
		}
		else if (m_replicaMode && Utility::isFileExist(m_replicaCacheFile))
		{
			const auto root = Utility::yamlToJson(YAML::LoadFile(m_replicaCacheFile));
			m_data = parseSnapshot(root);
			LOG_INF << fname << "loaded the replicated tenancy policy cache <" << m_replicaCacheFile << ">";
		}
		else if (!m_replicaMode)
		{
			const auto file = Utility::getConfigFilePath(TENANCY_CONFIG_FILE);
			if (Utility::isFileExist(file))
			{
				const auto root = Utility::yamlToJson(YAML::LoadFile(file));
				m_data = parseSnapshot(root);
				LOG_INF << fname << "loaded tenancy policy <" << file << ">";
			}
			else
			{
				m_data = defaultData();
			}
		}
		else
		{
			m_data = defaultData();
		}
	}
	catch (const std::exception &e)
	{
		LOG_ERR << fname << "tenancy policy is invalid: " << e.what();
		throw;
	}
	m_initialized = true;
}

std::uint64_t TenancyStore::revision() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	return m_data.revision;
}

bool TenancyStore::isReplicaMode() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	return m_readOnly;
}

void TenancyStore::requireWritableLocked() const
{
	if (m_readOnly)
		throw AuthorizationException(
			"this node has a read-only follower tenancy policy; apply the change on the owner node");
}

void TenancyStore::requireWritable() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
}

nlohmann::json TenancyStore::normalizeNamespaceDef(const std::string &name, const nlohmann::json &def)
{
	if (!def.is_object())
		throw std::invalid_argument("namespace definition must be an object");
	JSON::rejectUnknownFields(def, namespaceFields(), "namespace");
	if (def.contains("name") && !def.at("name").is_null())
	{
		if (!def.at("name").is_string() || def.at("name").get<std::string>() != name)
			throw std::invalid_argument("namespace name does not match key: " + name);
	}
	nlohmann::json labels = nlohmann::json::object();
	if (def.contains("labels") && !def.at("labels").is_null())
	{
		if (!def.at("labels").is_object())
			throw std::invalid_argument("namespace labels must be an object");
		for (const auto &label : def.at("labels").items())
		{
			if (label.key().empty())
				throw std::invalid_argument("namespace label key must not be empty");
			if (!label.value().is_string())
				throw std::invalid_argument("namespace label values must be strings");
			labels[label.key()] = label.value().get<std::string>();
		}
	}
	nlohmann::json normalized;
	normalized["description"] = JSON::optionalString(def, "description");
	normalized["labels"] = std::move(labels);
	normalized["created_at"] = JSON::optionalString(def, "created_at");
	// Legacy or replicated built-ins may lack a timestamp; epoch keeps uid and replay stable.
	if ((name == "default" || name == "system") && normalized["created_at"].get<std::string>().empty())
		normalized["created_at"] = BUILTIN_NAMESPACE_EPOCH;
	const auto uid = JSON::optionalString(def, "uid");
	normalized["uid"] = uid.empty()
							? Utility::sha256Hex(name + '\0' + normalized["created_at"].get<std::string>()).substr(0, 16)
							: uid;
	return normalized;
}

nlohmann::json TenancyStore::normalizeRoleDef(const nlohmann::json &def)
{
	if (!def.is_object())
		throw std::invalid_argument("role definition must be an object");
	JSON::rejectUnknownFields(def, roleFields(), "role");
	if (!def.contains("rules"))
		throw std::invalid_argument("role definition requires rules");
	nlohmann::json normalized;
	normalized["rules"] = normalizeRules(def.at("rules"));
	return normalized;
}

nlohmann::json TenancyStore::normalizeBindingDef(const std::string &id, const nlohmann::json &def, const Data &data)
{
	if (!isValidBindingId(id))
		throw std::invalid_argument("invalid binding id: " + id);
	if (!def.is_object())
		throw std::invalid_argument("binding definition must be an object");
	JSON::rejectUnknownFields(def, bindingFields(), "binding");
	if (def.contains("id") && !def.at("id").is_null())
	{
		if (!def.at("id").is_string() || def.at("id").get<std::string>() != id)
			throw std::invalid_argument("binding id does not match argument: " + id);
	}
	const auto effect = requiredString(def, "effect");
	if (effect != "allow" && effect != "deny")
		throw std::invalid_argument("binding effect must be allow or deny");
	const auto namespaceName = JSON::optionalString(def, "namespace");
	if (!namespaceName.empty())
	{
		if (!isValidNamespaceName(namespaceName))
			throw std::invalid_argument("invalid namespace name: " + namespaceName);
		if (data.namespaces.count(namespaceName) == 0)
			throw std::invalid_argument("namespace does not exist: " + namespaceName);
	}
	nlohmann::json normalized;
	normalized["id"] = id;
	normalized["namespace"] = namespaceName;
	normalized["effect"] = effect;

	const bool hasRole = def.contains("role") && !def.at("role").is_null();
	const bool hasActions = def.contains("actions") && !def.at("actions").is_null();
	const bool hasResources = def.contains("resources") && !def.at("resources").is_null();
	if (hasRole && (hasActions || hasResources))
		throw std::invalid_argument("binding must specify either role or inline actions/resources");
	if (hasRole)
	{
		const auto role = requiredString(def, "role");
		if (!isBuiltinRole(role) && data.roles.count(role) == 0)
			throw std::invalid_argument("role does not exist: " + role);
		normalized["role"] = role;
	}
	else
	{
		if (!hasActions || !hasResources)
			throw std::invalid_argument("binding requires role or inline actions and resources");
		const auto lists = normalizeRuleLists(def, nullptr);
		normalized["actions"] = lists.at("actions");
		normalized["resources"] = lists.at("resources");
	}

	if (!def.contains("subjects") || !def.at("subjects").is_array() || def.at("subjects").empty())
		throw std::invalid_argument("binding requires a non-empty subjects array");
	nlohmann::json subjects = nlohmann::json::array();
	std::set<std::string> seenSubjects;
	for (const auto &subject : def.at("subjects"))
	{
		if (!subject.is_object())
			throw std::invalid_argument("binding subject must be an object");
		JSON::rejectUnknownFields(subject, subjectFields(), "subject");
		const auto kind = requiredString(subject, "kind");
		if (kind != "principal" && kind != "group" && kind != "service")
			throw std::invalid_argument("unknown subject kind: " + kind);
		const auto name = requiredString(subject, "name");
		const auto key = kind + '\0' + name;
		if (!seenSubjects.insert(key).second)
			continue;
		nlohmann::json entry;
		entry["kind"] = kind;
		entry["name"] = name;
		subjects.push_back(std::move(entry));
	}
	normalized["subjects"] = std::move(subjects);
	const auto resourceNames = readResourceNames(def);
	if (!resourceNames.empty())
		normalized["resourceNames"] = JSON::toJsonArray(resourceNames);
	return normalized;
}

nlohmann::json TenancyStore::normalizeGroupDef(const nlohmann::json &def)
{
	if (!def.is_object())
		throw std::invalid_argument("group definition must be an object");
	JSON::rejectUnknownFields(def, groupFields(), "group");
	if (!def.contains("members") || !def.at("members").is_array())
		throw std::invalid_argument("group definition requires a members array");
	auto members = JSON::readStringArray<std::vector<std::string>>(def.at("members"), "members", false);
	std::sort(members.begin(), members.end());
	members.erase(std::unique(members.begin(), members.end()), members.end());
	nlohmann::json normalized;
	normalized["members"] = JSON::toJsonArray(members);
	return normalized;
}

TenancyStore::Data TenancyStore::parseSnapshot(const nlohmann::json &root)
{
	if (!root.is_object())
		throw std::invalid_argument("tenancy policy must be an object");
	JSON::rejectUnknownFields(root, rootFields(), "tenancy policy");
	if (!root.contains("apiVersion") || !root.at("apiVersion").is_string() ||
		root.at("apiVersion").get<std::string>() != TENANCY_API_VERSION)
		throw std::invalid_argument(std::string("tenancy policy apiVersion must be ") + TENANCY_API_VERSION);
	if (!root.contains("revision"))
		throw std::invalid_argument("tenancy policy requires revision");
	Data data;
	data.revision = readRevision(root.at("revision"));

	if (root.contains("namespaces") && !root.at("namespaces").is_null())
	{
		if (!root.at("namespaces").is_object())
			throw std::invalid_argument("tenancy namespaces must be an object");
		for (const auto &entry : root.at("namespaces").items())
		{
			const auto &name = entry.key();
			if (!isValidNamespaceName(name))
				throw std::invalid_argument("invalid namespace name: " + name);
			data.namespaces[name] = normalizeNamespaceDef(name, entry.value());
		}
	}
	if (data.namespaces.count("default") == 0)
	{
		nlohmann::json def;
		def["description"] = "Built-in namespace";
		def["labels"] = nlohmann::json::object();
		data.namespaces["default"] = normalizeNamespaceDef("default", def);
	}
	if (data.namespaces.count("system") == 0)
	{
		nlohmann::json def;
		def["description"] = "System namespace";
		def["labels"] = nlohmann::json::object();
		data.namespaces["system"] = normalizeNamespaceDef("system", def);
	}

	if (root.contains("roles") && !root.at("roles").is_null())
	{
		if (!root.at("roles").is_object())
			throw std::invalid_argument("tenancy roles must be an object");
		for (const auto &entry : root.at("roles").items())
		{
			const auto &name = entry.key();
			if (!isValidRoleName(name))
				throw std::invalid_argument("invalid role name: " + name);
			if (isBuiltinRole(name))
				throw std::invalid_argument("built-in role cannot be overridden: " + name);
			data.roles[name] = normalizeRoleDef(entry.value());
		}
	}

	if (root.contains("bindings") && !root.at("bindings").is_null())
	{
		if (!root.at("bindings").is_array())
			throw std::invalid_argument("tenancy bindings must be an array");
		for (const auto &entry : root.at("bindings"))
		{
			if (!entry.is_object() || !entry.contains("id") || !entry.at("id").is_string())
				throw std::invalid_argument("binding requires a string id");
			const auto id = entry.at("id").get<std::string>();
			if (data.bindings.count(id) != 0)
				throw std::invalid_argument("duplicate binding id: " + id);
			data.bindings[id] = normalizeBindingDef(id, entry, data);
		}
	}

	if (root.contains("groups") && !root.at("groups").is_null())
	{
		if (!root.at("groups").is_object())
			throw std::invalid_argument("tenancy groups must be an object");
		for (const auto &entry : root.at("groups").items())
		{
			const auto &name = entry.key();
			if (!isValidRoleName(name))
				throw std::invalid_argument("invalid group name: " + name);
			data.groups[name] = normalizeGroupDef(entry.value());
		}
	}
	return data;
}

nlohmann::json TenancyStore::snapshotJson(const Data &data)
{
	nlohmann::json root;
	root["apiVersion"] = TENANCY_API_VERSION;
	root["revision"] = data.revision;

	nlohmann::json namespaces = nlohmann::json::object();
	for (const auto &entry : data.namespaces)
		namespaces[entry.first] = entry.second;
	root["namespaces"] = std::move(namespaces);

	nlohmann::json roles = nlohmann::json::object();
	for (const auto &entry : data.roles)
	{
		nlohmann::json roleEntry = nlohmann::json::object();
		roleEntry["rules"] = entry.second.at("rules");
		roles[entry.first] = std::move(roleEntry);
	}
	root["roles"] = std::move(roles);

	nlohmann::json bindings = nlohmann::json::array();
	for (const auto &entry : data.bindings)
		bindings.push_back(entry.second);
	root["bindings"] = std::move(bindings);

	nlohmann::json groups = nlohmann::json::object();
	for (const auto &entry : data.groups)
	{
		nlohmann::json groupEntry = nlohmann::json::object();
		groupEntry["members"] = entry.second.at("members");
		groups[entry.first] = std::move(groupEntry);
	}
	root["groups"] = std::move(groups);
	return root;
}

bool TenancyStore::commitLocked(const Data &next)
{
	if (JSON::dump(snapshotJson(next)) == JSON::dump(snapshotJson(m_data)))
		return false;
	Data previous = m_data;
	m_data = next;
	try
	{
		saveLocked();
	}
	catch (...)
	{
		m_data = std::move(previous);
		throw;
	}
	++m_generation;
	return true;
}

void TenancyStore::saveLocked() const
{
	const auto root = snapshotJson(m_data);
	const auto path =
		m_replicaMode ? m_replicaCacheFile : Utility::getConfigFilePath(TENANCY_CONFIG_FILE, true);
	if (m_replicaMode)
		Utility::createDirectory(fs::path(path).parent_path().string());
	Utility::writeFileAtomic(path, Utility::jsonToYaml(root), 0600, "tenancy configuration");
}

nlohmann::json TenancyStore::replicationSnapshotJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	return snapshotJson(m_data);
}

nlohmann::json TenancyStore::policySnapshotJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	nlohmann::json root;
	root["revision"] = m_data.revision;
	root["generation"] = m_generation;
	root["namespaces"] = namespacesJson();
	root["roles"] = rolesJson();
	root["bindings"] = bindingsJson("", true);
	root["groups"] = groupsJson();
	return root;
}

nlohmann::json TenancyStore::replicationStatusJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	nlohmann::json status;
	status["revision"] = m_data.revision;
	status["generation"] = m_generation;
	status["owner_revision"] = m_data.revision;
	status["content_hash"] = Utility::sha256Hex(JSON::dump(snapshotJson(m_data)));
	status["read_only"] = m_readOnly;
	status["replication_configured"] = m_replicaMode;
	status["initial_sync_complete"] = !m_replicaMode || m_replicaSynchronized;
	status["replication_source"] = Utility::getenvTrimmed(AuthReplication::ENV_FROM);
	return status;
}

void TenancyStore::validateReplicatedSnapshot(const nlohmann::json &root) const
{
	parseSnapshot(root);
}

bool TenancyStore::applyReplicatedSnapshot(const nlohmann::json &root)
{
	const static char fname[] = "TenancyStore::applyReplicatedSnapshot() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	auto incoming = parseSnapshot(root);
	// Compare content without revision: identical content is a no-op even when
	// the incoming revision is older or equal (for example after an
	// equal-revision bump or a restore retry).
	const auto contentSnapshot = [](const Data &data)
	{
		Data copy = data;
		copy.revision = 0;
		return JSON::dump(snapshotJson(copy));
	};
	const bool contentSame = contentSnapshot(incoming) == contentSnapshot(m_data);
	if (contentSame)
	{
		if (incoming.revision <= m_data.revision)
			return false;
	}
	else if (incoming.revision <= m_data.revision)
	{
		LOG_ERR << fname << "rejected replicated tenancy snapshot: incoming revision <" << incoming.revision
				<< "> does not advance current revision <" << m_data.revision << "> with different content; incoming hash <"
				<< Utility::sha256Hex(JSON::dump(snapshotJson(incoming))) << "> current hash <"
				<< Utility::sha256Hex(JSON::dump(snapshotJson(m_data))) << ">";
		throw ConflictException("replicated tenancy revision conflict; restore the owner with a new revision");
	}
	const bool changed = commitLocked(incoming);
	m_replicaSynchronized = true;
	if (changed)
		LOG_INF << fname << "applied tenancy snapshot revision <" << incoming.revision << "> with "
				<< incoming.namespaces.size() << " namespaces, " << incoming.roles.size() << " roles, "
				<< incoming.bindings.size() << " bindings, " << incoming.groups.size() << " groups";
	return changed;
}

bool TenancyStore::restoreReplicatedSnapshot(const nlohmann::json &root)
{
	const static char fname[] = "TenancyStore::restoreReplicatedSnapshot() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	auto previous = parseSnapshot(root);
	const bool changed = commitLocked(previous);
	if (changed)
		LOG_WAR << fname << "restored tenancy snapshot revision <" << previous.revision
				<< "> after a failed replication apply";
	return changed;
}

bool TenancyStore::namespaceExists(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	return m_data.namespaces.count(name) != 0;
}

bool TenancyStore::namespaceWorkloadsAllowed(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	return !m_replicaMode || m_replicaSynchronized || name == "default" || name == "system";
}

nlohmann::json TenancyStore::namespacesJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	nlohmann::json result = nlohmann::json::array();
	for (const auto &entry : m_data.namespaces)
		result.push_back(namespaceView(entry.first, entry.second));
	return result;
}

nlohmann::json TenancyStore::namespaceJson(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto found = m_data.namespaces.find(name);
	if (found == m_data.namespaces.end())
		throw NotFoundException("namespace not found");
	return namespaceView(name, found->second);
}

void TenancyStore::createNamespace(const nlohmann::json &def)
{
	const static char fname[] = "TenancyStore::createNamespace() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (!def.is_object())
		throw std::invalid_argument("namespace definition must be an object");
	if (!def.contains("name") || !def.at("name").is_string())
		throw std::invalid_argument("namespace definition requires a name");
	const auto name = def.at("name").get<std::string>();
	if (!isValidNamespaceName(name))
		throw std::invalid_argument("invalid namespace name: " + name);
	if (name == "default" || name == "system")
		throw std::invalid_argument("namespace is reserved: " + name);
	if (m_data.namespaces.count(name) != 0)
		throw std::invalid_argument("namespace already exists: " + name);
	nlohmann::json stored = normalizeNamespaceDef(name, def);
	// Truncate to whole seconds: formatRFC3339Time appends a fraction for
	// sub-second precision, which the stored timestamps never carry.
	stored["created_at"] = DateTime::formatRFC3339Time(
		std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::system_clock::now()));
	// Mint a fresh generation identity per creation: a name-derived uid would
	// repeat across delete+recreate and let orphaned Apps pass the uid check.
	stored["uid"] = Utility::shortID();
	Data next = m_data;
	next.namespaces[name] = std::move(stored);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "created namespace <" << name << ">";
}

void TenancyStore::deleteNamespace(const std::string &name, bool force)
{
	const static char fname[] = "TenancyStore::deleteNamespace() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (name == "default" || name == "system")
		throw std::invalid_argument("built-in namespace cannot be deleted: " + name);
	if (m_data.namespaces.count(name) == 0)
		throw NotFoundException("namespace not found");
	bool hasContent = false;
	for (const auto &entry : m_data.bindings)
		if (entry.second.at("namespace").get<std::string>() == name)
			hasContent = true;
	if (!force && hasContent)
		throw std::invalid_argument("namespace is not empty: " + name);

	Data next = m_data;
	if (force)
	{
		for (auto it = next.bindings.begin(); it != next.bindings.end();)
		{
			if (it->second.at("namespace").get<std::string>() == name)
				it = next.bindings.erase(it);
			else
				++it;
		}
	}
	next.namespaces.erase(name);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "deleted namespace <" << name << "> (force=" << (force ? "true" : "false") << ")";
}

nlohmann::json TenancyStore::rolesJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	nlohmann::json result = nlohmann::json::array();
	for (const auto &entry : builtinRoles())
	{
		nlohmann::json view;
		view["name"] = entry.first;
		view["builtin"] = true;
		view["rules"] = entry.second.at("rules");
		result.push_back(std::move(view));
	}
	for (const auto &entry : m_data.roles)
	{
		nlohmann::json view;
		view["name"] = entry.first;
		view["builtin"] = false;
		view["rules"] = entry.second.at("rules");
		result.push_back(std::move(view));
	}
	return result;
}

nlohmann::json TenancyStore::roleJson(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto builtin = builtinRoles().find(name);
	if (builtin != builtinRoles().end())
	{
		nlohmann::json view;
		view["name"] = name;
		view["builtin"] = true;
		view["rules"] = builtin->second.at("rules");
		return view;
	}
	const auto found = m_data.roles.find(name);
	if (found == m_data.roles.end())
		throw NotFoundException("role not found");
	nlohmann::json view;
	view["name"] = name;
	view["builtin"] = false;
	view["rules"] = found->second.at("rules");
	return view;
}

void TenancyStore::putRole(const std::string &name, const nlohmann::json &def)
{
	const static char fname[] = "TenancyStore::putRole() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (!isValidRoleName(name))
		throw std::invalid_argument("invalid role name: " + name);
	if (isBuiltinRole(name))
		throw std::invalid_argument("built-in role cannot be overridden: " + name);
	auto normalized = normalizeRoleDef(def);
	Data next = m_data;
	next.roles[name] = std::move(normalized);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "stored role <" << name << ">";
}

void TenancyStore::deleteRole(const std::string &name)
{
	const static char fname[] = "TenancyStore::deleteRole() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (isBuiltinRole(name))
		throw std::invalid_argument("built-in role cannot be deleted: " + name);
	if (m_data.roles.count(name) == 0)
		throw NotFoundException("role not found");
	const auto roleInUse = [&name](const std::pair<const std::string, nlohmann::json> &entry)
	{ return entry.second.contains("role") && entry.second.at("role").get<std::string>() == name; };
	if (std::any_of(m_data.bindings.begin(), m_data.bindings.end(), roleInUse))
		throw std::invalid_argument("role is still bound to a binding: " + name);
	Data next = m_data;
	next.roles.erase(name);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "deleted role <" << name << ">";
}

nlohmann::json TenancyStore::bindingsJson(const std::string &namespaceName, bool allNamespaces) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	nlohmann::json result = nlohmann::json::array();
	for (const auto &entry : m_data.bindings)
	{
		if (!allNamespaces)
		{
			const auto bindingNamespace = entry.second.at("namespace").get<std::string>();
			if (namespaceName.empty() ? !bindingNamespace.empty() : bindingNamespace != namespaceName)
				continue;
		}
		result.push_back(entry.second);
	}
	return result;
}

nlohmann::json TenancyStore::bindingJson(const std::string &id) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto found = m_data.bindings.find(id);
	if (found == m_data.bindings.end())
		throw NotFoundException("binding not found");
	return found->second;
}

void TenancyStore::putBinding(const std::string &id, const nlohmann::json &def)
{
	const static char fname[] = "TenancyStore::putBinding() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	auto normalized = normalizeBindingDef(id, def, m_data);
	const auto existing = m_data.bindings.find(id);
	if (existing != m_data.bindings.end() &&
		existing->second.at("namespace").get<std::string>() != normalized.at("namespace").get<std::string>())
		throw std::invalid_argument("binding id is already used in another namespace: " + id);
	Data next = m_data;
	next.bindings[id] = std::move(normalized);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "stored binding <" << id << ">";
}

void TenancyStore::deleteBinding(const std::string &id)
{
	const static char fname[] = "TenancyStore::deleteBinding() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (m_data.bindings.count(id) == 0)
		throw NotFoundException("binding not found");
	Data next = m_data;
	next.bindings.erase(id);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "deleted binding <" << id << ">";
}

nlohmann::json TenancyStore::groupsJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	nlohmann::json result = nlohmann::json::array();
	for (const auto &entry : m_data.groups)
	{
		nlohmann::json view;
		view["name"] = entry.first;
		view["members"] = entry.second.at("members");
		result.push_back(std::move(view));
	}
	return result;
}

nlohmann::json TenancyStore::groupJson(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto found = m_data.groups.find(name);
	if (found == m_data.groups.end())
		throw NotFoundException("group not found");
	nlohmann::json view;
	view["name"] = name;
	view["members"] = found->second.at("members");
	return view;
}

void TenancyStore::putGroup(const std::string &name, const nlohmann::json &def)
{
	const static char fname[] = "TenancyStore::putGroup() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (!isValidRoleName(name))
		throw std::invalid_argument("invalid group name: " + name);
	auto normalized = normalizeGroupDef(def);
	Data next = m_data;
	next.groups[name] = std::move(normalized);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "stored group <" << name << ">";
}

void TenancyStore::deleteGroup(const std::string &name)
{
	const static char fname[] = "TenancyStore::deleteGroup() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (m_data.groups.count(name) == 0)
		throw NotFoundException("group not found");
	const auto groupReferenced = [&name](const nlohmann::json &subject)
	{ return subject.value("kind", std::string()) == "group" && subject.value("name", std::string()) == name; };
	const auto groupInUse = [&groupReferenced](const std::pair<const std::string, nlohmann::json> &entry)
	{
		const auto &subjects = entry.second.at("subjects");
		return std::any_of(subjects.begin(), subjects.end(), groupReferenced);
	};
	if (std::any_of(m_data.bindings.begin(), m_data.bindings.end(), groupInUse))
		throw std::invalid_argument("group is still bound: " + name);
	Data next = m_data;
	next.groups.erase(name);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "deleted group <" << name << ">";
}

bool TenancyStore::applyPolicyChanges(const std::vector<PolicyChange> &changes)
{
	return applyPolicyChanges(changes, std::numeric_limits<std::uint64_t>::max());
}

bool TenancyStore::applyPolicyChanges(const std::vector<PolicyChange> &changes, std::uint64_t expectedRevision)
{
	const static char fname[] = "TenancyStore::applyPolicyChanges() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (expectedRevision != std::numeric_limits<std::uint64_t>::max() && m_data.revision != expectedRevision)
		throw ConflictException("policy revision changed during validation; retry the apply");
	if (changes.empty())
		return false;
	Data next = m_data;
	for (const auto &change : changes)
	{
		switch (change.kind)
		{
		case PolicyChange::Kind::Namespace:
		{
			if (!change.definition.is_object() || !change.definition.contains("name") ||
				!change.definition.at("name").is_string())
				throw std::invalid_argument("namespace definition requires a name");
			const auto name = change.definition.at("name").get<std::string>();
			if (!isValidNamespaceName(name))
				throw std::invalid_argument("invalid namespace name: " + name);
			if (name == "default" || name == "system")
				throw std::invalid_argument("namespace is reserved: " + name);
			if (next.namespaces.count(name) != 0)
				throw std::invalid_argument("namespace already exists: " + name);
			nlohmann::json stored = normalizeNamespaceDef(name, change.definition);
			stored["created_at"] = DateTime::formatRFC3339Time(
				std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::system_clock::now()));
			stored["uid"] = Utility::shortID();
			next.namespaces[name] = std::move(stored);
			break;
		}
		case PolicyChange::Kind::Role:
			if (!isValidRoleName(change.name))
				throw std::invalid_argument("invalid role name: " + change.name);
			if (isBuiltinRole(change.name))
				throw std::invalid_argument("built-in role cannot be overridden: " + change.name);
			next.roles[change.name] = normalizeRoleDef(change.definition);
			break;
		case PolicyChange::Kind::RoleBinding:
		{
			auto normalized = normalizeBindingDef(change.name, change.definition, next);
			const auto existing = next.bindings.find(change.name);
			if (existing != next.bindings.end() &&
				existing->second.at("namespace").get<std::string>() != normalized.at("namespace").get<std::string>())
				throw std::invalid_argument("binding id is already used in another namespace: " + change.name);
			next.bindings[change.name] = std::move(normalized);
			break;
		}
		case PolicyChange::Kind::Group:
			if (!isValidRoleName(change.name))
				throw std::invalid_argument("invalid group name: " + change.name);
			next.groups[change.name] = normalizeGroupDef(change.definition);
			break;
		}
	}
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "applied " << changes.size() << " policy change(s) as revision <" << next.revision << ">";
	return true;
}

bool TenancyStore::subjectMatches(const nlohmann::json &subjects, const std::string &principalId,
								  const std::set<std::string> &groups)
{
	if (!subjects.is_array())
		return false;
	for (const auto &subject : subjects)
	{
		const auto kind = subject.value("kind", std::string());
		const auto name = subject.value("name", std::string());
		if (((kind == "principal" || kind == "service") && name == principalId) ||
			(kind == "group" && groups.count(name) != 0))
			return true;
	}
	return false;
}

bool TenancyStore::hasNamespaceAdminBinding(const std::string &principalId, const std::string &namespaceName) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	std::set<std::string> groups;
	for (const auto &entry : m_data.groups)
		for (const auto &member : entry.second.at("members"))
			if (member.get<std::string>() == principalId)
				groups.insert(entry.first);
	for (const auto &entry : m_data.bindings)
	{
		const auto &binding = entry.second;
		if (binding.at("namespace").get<std::string>() != namespaceName ||
			binding.at("effect").get<std::string>() != "allow" ||
			binding.value("role", std::string()) != "namespace-admin")
			continue;
		if (binding.contains("resourceNames") && binding.at("resourceNames").is_array() &&
			!binding.at("resourceNames").empty())
			continue;
		if (subjectMatches(binding.at("subjects"), principalId, groups))
			return true;
	}
	return false;
}

std::set<std::string> TenancyStore::groupsForPrincipal(const std::string &principalId) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	std::set<std::string> result;
	for (const auto &entry : m_data.groups)
	{
		for (const auto &member : entry.second.at("members"))
		{
			if (member.get<std::string>() == principalId)
			{
				result.insert(entry.first);
				break;
			}
		}
	}
	return result;
}

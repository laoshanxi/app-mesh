#include "TenancyStore.h"

#include "../../common/DateTime.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "AuthReplicationTokens.h"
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

	std::string requiredString(const Json::Value &obj, const char *field)
	{
		if (!obj.isMember(field) || !obj[field].isString())
			throw std::invalid_argument(std::string(field) + " must be a string");
		const auto value = obj[field].asString();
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

	std::vector<std::string> readResourceNames(const Json::Value &obj)
	{
		if (!obj.isMember("resourceNames") || obj["resourceNames"].isNull())
			return {};
		const auto names =
			uniqueStrings(JSON::readStringArray<std::vector<std::string>>(obj["resourceNames"], "resourceNames", true));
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

	Json::Value normalizeRuleLists(const Json::Value &rule, const std::set<std::string> *allowedFields)
	{
		if (!rule.isObject())
			throw std::invalid_argument("rule must be an object");
		if (allowedFields)
			JSON::rejectUnknownFields(rule, *allowedFields, "rule");
		if (!rule.isMember("resources") || rule["resources"].isNull())
			throw std::invalid_argument("rule requires resources");
		if (!rule.isMember("actions") || rule["actions"].isNull())
			throw std::invalid_argument("rule requires actions");
		const auto resources =
			uniqueStrings(JSON::readStringArray<std::vector<std::string>>(rule["resources"], "resources", true));
		const auto actions =
			uniqueStrings(JSON::readStringArray<std::vector<std::string>>(rule["actions"], "actions", true));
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
		Json::Value normalized;
		normalized["resources"] = JSON::toJsonArray(resources);
		normalized["actions"] = JSON::toJsonArray(actions);
		const auto resourceNames = readResourceNames(rule);
		if (!resourceNames.empty())
			normalized["resourceNames"] = JSON::toJsonArray(resourceNames);
		return normalized;
	}

	Json::Value normalizeRules(const Json::Value &rules)
	{
		if (!rules.isArray())
			throw std::invalid_argument("role rules must be an array");
		if (rules.empty())
			throw std::invalid_argument("role rules must not be empty");
		Json::Value normalized(Json::arrayValue);
		for (const auto &rule : rules)
			normalized.append(normalizeRuleLists(rule, &ruleFields()));
		return normalized;
	}

	Json::Value makeRule(std::initializer_list<const char *> resources, const std::vector<std::string> &actions)
	{
		Json::Value rule;
		Json::Value resourceArray(Json::arrayValue);
		for (const auto resource : resources)
			resourceArray.append(resource);
		rule["resources"] = std::move(resourceArray);
		rule["actions"] = JSON::toJsonArray(actions);
		return rule;
	}

	Json::Value makeRule(std::initializer_list<const char *> resources, std::initializer_list<const char *> actions)
	{
		return makeRule(resources, std::vector<std::string>(actions.begin(), actions.end()));
	}

	Json::Value makeRule(std::initializer_list<const char *> resources, std::initializer_list<const char *> actions,
						 std::initializer_list<const char *> resourceNames)
	{
		auto rule = makeRule(resources, actions);
		Json::Value nameArray(Json::arrayValue);
		for (const auto name : resourceNames)
			nameArray.append(name);
		rule["resourceNames"] = std::move(nameArray);
		return rule;
	}

	Json::Value makeRoleDef(std::vector<Json::Value> rules)
	{
		Json::Value def;
		Json::Value ruleArray(Json::arrayValue);
		for (auto &rule : rules)
			ruleArray.append(std::move(rule));
		def["rules"] = std::move(ruleArray);
		return def;
	}

	const std::map<std::string, Json::Value> &builtinRoles()
	{
		static const std::map<std::string, Json::Value> roles = []()
		{
			std::map<std::string, Json::Value> result;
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

	std::uint64_t readRevision(const Json::Value &value)
	{
		if (!value.isInt64() && !value.isUInt64())
			throw std::invalid_argument("revision must be a non-negative integer");
		if (value.isInt64() && value.asInt64() < 0)
			throw std::invalid_argument("revision must be a non-negative integer");
		return value.asUInt64();
	}

	Json::Value namespaceView(const std::string &name, const Json::Value &stored)
	{
		Json::Value view = stored;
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
	Json::Value labels(Json::objectValue);
	Json::Value def;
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
		const auto recovered = m_replicaMode ? ReplicationSnapshot::recoveredSection("Tenancy") : Json::Value();
		if (!recovered.isNull())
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

Json::Value TenancyStore::normalizeNamespaceDef(const std::string &name, const Json::Value &def)
{
	if (!def.isObject())
		throw std::invalid_argument("namespace definition must be an object");
	JSON::rejectUnknownFields(def, namespaceFields(), "namespace");
	if (def.isMember("name") && !def["name"].isNull())
	{
		if (!def["name"].isString() || def["name"].asString() != name)
			throw std::invalid_argument("namespace name does not match key: " + name);
	}
	Json::Value labels(Json::objectValue);
	if (def.isMember("labels") && !def["labels"].isNull())
	{
		if (!def["labels"].isObject())
			throw std::invalid_argument("namespace labels must be an object");
		for (const auto &key : def["labels"].getMemberNames())
		{
			if (key.empty())
				throw std::invalid_argument("namespace label key must not be empty");
			if (!def["labels"][key].isString())
				throw std::invalid_argument("namespace label values must be strings");
			labels[key] = def["labels"][key].asString();
		}
	}
	Json::Value normalized;
	normalized["description"] = JSON::optionalString(def, "description");
	normalized["labels"] = std::move(labels);
	normalized["created_at"] = JSON::optionalString(def, "created_at");
	// Legacy or replicated built-ins may lack a timestamp; epoch keeps uid and replay stable.
	if ((name == "default" || name == "system") && normalized["created_at"].asString().empty())
		normalized["created_at"] = BUILTIN_NAMESPACE_EPOCH;
	const auto uid = JSON::optionalString(def, "uid");
	normalized["uid"] = uid.empty()
							? Utility::sha256Hex(name + '\0' + normalized["created_at"].asString()).substr(0, 16)
							: uid;
	return normalized;
}

Json::Value TenancyStore::normalizeRoleDef(const Json::Value &def)
{
	if (!def.isObject())
		throw std::invalid_argument("role definition must be an object");
	JSON::rejectUnknownFields(def, roleFields(), "role");
	if (!def.isMember("rules"))
		throw std::invalid_argument("role definition requires rules");
	Json::Value normalized;
	normalized["rules"] = normalizeRules(def["rules"]);
	return normalized;
}

Json::Value TenancyStore::normalizeBindingDef(const std::string &id, const Json::Value &def, const Data &data)
{
	if (!isValidBindingId(id))
		throw std::invalid_argument("invalid binding id: " + id);
	if (!def.isObject())
		throw std::invalid_argument("binding definition must be an object");
	JSON::rejectUnknownFields(def, bindingFields(), "binding");
	if (def.isMember("id") && !def["id"].isNull())
	{
		if (!def["id"].isString() || def["id"].asString() != id)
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
	Json::Value normalized;
	normalized["id"] = id;
	normalized["namespace"] = namespaceName;
	normalized["effect"] = effect;

	const bool hasRole = def.isMember("role") && !def["role"].isNull();
	const bool hasActions = def.isMember("actions") && !def["actions"].isNull();
	const bool hasResources = def.isMember("resources") && !def["resources"].isNull();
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
		normalized["actions"] = lists["actions"];
		normalized["resources"] = lists["resources"];
	}

	if (!def.isMember("subjects") || !def["subjects"].isArray() || def["subjects"].empty())
		throw std::invalid_argument("binding requires a non-empty subjects array");
	Json::Value subjects(Json::arrayValue);
	std::set<std::string> seenSubjects;
	for (const auto &subject : def["subjects"])
	{
		if (!subject.isObject())
			throw std::invalid_argument("binding subject must be an object");
		JSON::rejectUnknownFields(subject, subjectFields(), "subject");
		const auto kind = requiredString(subject, "kind");
		if (kind != "principal" && kind != "group" && kind != "service")
			throw std::invalid_argument("unknown subject kind: " + kind);
		const auto name = requiredString(subject, "name");
		const auto key = kind + '\0' + name;
		if (!seenSubjects.insert(key).second)
			continue;
		Json::Value entry;
		entry["kind"] = kind;
		entry["name"] = name;
		subjects.append(std::move(entry));
	}
	normalized["subjects"] = std::move(subjects);
	const auto resourceNames = readResourceNames(def);
	if (!resourceNames.empty())
		normalized["resourceNames"] = JSON::toJsonArray(resourceNames);
	return normalized;
}

Json::Value TenancyStore::normalizeGroupDef(const Json::Value &def)
{
	if (!def.isObject())
		throw std::invalid_argument("group definition must be an object");
	JSON::rejectUnknownFields(def, groupFields(), "group");
	if (!def.isMember("members") || !def["members"].isArray())
		throw std::invalid_argument("group definition requires a members array");
	auto members = JSON::readStringArray<std::vector<std::string>>(def["members"], "members", false);
	std::sort(members.begin(), members.end());
	members.erase(std::unique(members.begin(), members.end()), members.end());
	Json::Value normalized;
	normalized["members"] = JSON::toJsonArray(members);
	return normalized;
}

TenancyStore::Data TenancyStore::parseSnapshot(const Json::Value &root)
{
	if (!root.isObject())
		throw std::invalid_argument("tenancy policy must be an object");
	JSON::rejectUnknownFields(root, rootFields(), "tenancy policy");
	if (!root.isMember("apiVersion") || !root["apiVersion"].isString() ||
		root["apiVersion"].asString() != TENANCY_API_VERSION)
		throw std::invalid_argument(std::string("tenancy policy apiVersion must be ") + TENANCY_API_VERSION);
	if (!root.isMember("revision"))
		throw std::invalid_argument("tenancy policy requires revision");
	Data data;
	data.revision = readRevision(root["revision"]);

	if (root.isMember("namespaces") && !root["namespaces"].isNull())
	{
		if (!root["namespaces"].isObject())
			throw std::invalid_argument("tenancy namespaces must be an object");
		for (const auto &name : root["namespaces"].getMemberNames())
		{
			if (!isValidNamespaceName(name))
				throw std::invalid_argument("invalid namespace name: " + name);
			data.namespaces[name] = normalizeNamespaceDef(name, root["namespaces"][name]);
		}
	}
	if (data.namespaces.count("default") == 0)
	{
		Json::Value def;
		def["description"] = "Built-in namespace";
		def["labels"] = Json::Value(Json::objectValue);
		data.namespaces["default"] = normalizeNamespaceDef("default", def);
	}
	if (data.namespaces.count("system") == 0)
	{
		Json::Value def;
		def["description"] = "System namespace";
		def["labels"] = Json::Value(Json::objectValue);
		data.namespaces["system"] = normalizeNamespaceDef("system", def);
	}

	if (root.isMember("roles") && !root["roles"].isNull())
	{
		if (!root["roles"].isObject())
			throw std::invalid_argument("tenancy roles must be an object");
		for (const auto &name : root["roles"].getMemberNames())
		{
			if (!isValidRoleName(name))
				throw std::invalid_argument("invalid role name: " + name);
			if (isBuiltinRole(name))
				throw std::invalid_argument("built-in role cannot be overridden: " + name);
			data.roles[name] = normalizeRoleDef(root["roles"][name]);
		}
	}

	if (root.isMember("bindings") && !root["bindings"].isNull())
	{
		if (!root["bindings"].isArray())
			throw std::invalid_argument("tenancy bindings must be an array");
		for (const auto &entry : root["bindings"])
		{
			if (!entry.isObject() || !entry.isMember("id") || !entry["id"].isString())
				throw std::invalid_argument("binding requires a string id");
			const auto id = entry["id"].asString();
			if (data.bindings.count(id) != 0)
				throw std::invalid_argument("duplicate binding id: " + id);
			data.bindings[id] = normalizeBindingDef(id, entry, data);
		}
	}

	if (root.isMember("groups") && !root["groups"].isNull())
	{
		if (!root["groups"].isObject())
			throw std::invalid_argument("tenancy groups must be an object");
		for (const auto &name : root["groups"].getMemberNames())
		{
			if (!isValidRoleName(name))
				throw std::invalid_argument("invalid group name: " + name);
			data.groups[name] = normalizeGroupDef(root["groups"][name]);
		}
	}
	return data;
}

Json::Value TenancyStore::snapshotJson(const Data &data)
{
	Json::Value root(Json::objectValue);
	root["apiVersion"] = TENANCY_API_VERSION;
	root["revision"] = Json::UInt64(data.revision);

	Json::Value namespaces(Json::objectValue);
	for (const auto &[name, def] : data.namespaces)
		namespaces[name] = def;
	root["namespaces"] = std::move(namespaces);

	Json::Value roles(Json::objectValue);
	for (const auto &[name, def] : data.roles)
	{
		Json::Value entry(Json::objectValue);
		entry["rules"] = def["rules"];
		roles[name] = std::move(entry);
	}
	root["roles"] = std::move(roles);

	Json::Value bindings(Json::arrayValue);
	for (const auto &[id, def] : data.bindings)
		bindings.append(def);
	root["bindings"] = std::move(bindings);

	Json::Value groups(Json::objectValue);
	for (const auto &[name, def] : data.groups)
	{
		Json::Value entry(Json::objectValue);
		entry["members"] = def["members"];
		groups[name] = std::move(entry);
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

Json::Value TenancyStore::replicationSnapshotJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	return snapshotJson(m_data);
}

Json::Value TenancyStore::policySnapshotJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	Json::Value root(Json::objectValue);
	root["revision"] = Json::UInt64(m_data.revision);
	root["generation"] = Json::UInt64(m_generation);
	root["namespaces"] = namespacesJson();
	root["roles"] = rolesJson();
	root["bindings"] = bindingsJson("", true);
	root["groups"] = groupsJson();
	return root;
}

Json::Value TenancyStore::replicationStatusJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	Json::Value status;
	status["revision"] = Json::UInt64(m_data.revision);
	status["generation"] = Json::UInt64(m_generation);
	status["owner_revision"] = Json::UInt64(m_data.revision);
	status["content_hash"] = Utility::sha256Hex(JSON::dump(snapshotJson(m_data)));
	status["read_only"] = m_readOnly;
	status["replication_configured"] = m_replicaMode;
	status["initial_sync_complete"] = !m_replicaMode || m_replicaSynchronized;
	status["replication_source"] = Utility::getenvTrimmed(AuthReplication::ENV_FROM);
	return status;
}

void TenancyStore::validateReplicatedSnapshot(const Json::Value &root) const
{
	parseSnapshot(root);
}

bool TenancyStore::applyReplicatedSnapshot(const Json::Value &root)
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

bool TenancyStore::restoreReplicatedSnapshot(const Json::Value &root)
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

Json::Value TenancyStore::namespacesJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	Json::Value result(Json::arrayValue);
	for (const auto &[name, def] : m_data.namespaces)
		result.append(namespaceView(name, def));
	return result;
}

Json::Value TenancyStore::namespaceJson(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto found = m_data.namespaces.find(name);
	if (found == m_data.namespaces.end())
		throw NotFoundException("namespace not found");
	return namespaceView(name, found->second);
}

void TenancyStore::createNamespace(const Json::Value &def)
{
	const static char fname[] = "TenancyStore::createNamespace() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	if (!def.isObject())
		throw std::invalid_argument("namespace definition must be an object");
	if (!def.isMember("name") || !def["name"].isString())
		throw std::invalid_argument("namespace definition requires a name");
	const auto name = def["name"].asString();
	if (!isValidNamespaceName(name))
		throw std::invalid_argument("invalid namespace name: " + name);
	if (name == "default" || name == "system")
		throw std::invalid_argument("namespace is reserved: " + name);
	if (m_data.namespaces.count(name) != 0)
		throw std::invalid_argument("namespace already exists: " + name);
	Json::Value stored = normalizeNamespaceDef(name, def);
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
	for (const auto &[id, binding] : m_data.bindings)
		if (binding["namespace"].asString() == name)
			hasContent = true;
	if (!force && hasContent)
		throw std::invalid_argument("namespace is not empty: " + name);

	Data next = m_data;
	if (force)
	{
		for (auto it = next.bindings.begin(); it != next.bindings.end();)
		{
			if (it->second["namespace"].asString() == name)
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

Json::Value TenancyStore::rolesJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	Json::Value result(Json::arrayValue);
	for (const auto &[name, def] : builtinRoles())
	{
		Json::Value view;
		view["name"] = name;
		view["builtin"] = true;
		view["rules"] = def["rules"];
		result.append(std::move(view));
	}
	for (const auto &[name, def] : m_data.roles)
	{
		Json::Value view;
		view["name"] = name;
		view["builtin"] = false;
		view["rules"] = def["rules"];
		result.append(std::move(view));
	}
	return result;
}

Json::Value TenancyStore::roleJson(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	if (const auto builtin = builtinRoles().find(name); builtin != builtinRoles().end())
	{
		Json::Value view;
		view["name"] = name;
		view["builtin"] = true;
		view["rules"] = builtin->second["rules"];
		return view;
	}
	const auto found = m_data.roles.find(name);
	if (found == m_data.roles.end())
		throw NotFoundException("role not found");
	Json::Value view;
	view["name"] = name;
	view["builtin"] = false;
	view["rules"] = found->second["rules"];
	return view;
}

void TenancyStore::putRole(const std::string &name, const Json::Value &def)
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
	const auto roleInUse = [&name](const auto &entry)
	{ return entry.second.isMember("role") && entry.second["role"].asString() == name; };
	if (std::any_of(m_data.bindings.begin(), m_data.bindings.end(), roleInUse))
		throw std::invalid_argument("role is still bound to a binding: " + name);
	Data next = m_data;
	next.roles.erase(name);
	next.revision = m_data.revision + 1;
	commitLocked(next);
	LOG_INF << fname << "deleted role <" << name << ">";
}

Json::Value TenancyStore::bindingsJson(const std::string &namespaceName, bool allNamespaces) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	Json::Value result(Json::arrayValue);
	for (const auto &[id, binding] : m_data.bindings)
	{
		if (!allNamespaces)
		{
			const auto bindingNamespace = binding["namespace"].asString();
			if (namespaceName.empty() ? !bindingNamespace.empty() : bindingNamespace != namespaceName)
				continue;
		}
		result.append(binding);
	}
	return result;
}

Json::Value TenancyStore::bindingJson(const std::string &id) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto found = m_data.bindings.find(id);
	if (found == m_data.bindings.end())
		throw NotFoundException("binding not found");
	return found->second;
}

void TenancyStore::putBinding(const std::string &id, const Json::Value &def)
{
	const static char fname[] = "TenancyStore::putBinding() ";
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	requireWritableLocked();
	auto normalized = normalizeBindingDef(id, def, m_data);
	const auto existing = m_data.bindings.find(id);
	if (existing != m_data.bindings.end() &&
		existing->second["namespace"].asString() != normalized["namespace"].asString())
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

Json::Value TenancyStore::groupsJson() const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	Json::Value result(Json::arrayValue);
	for (const auto &[name, def] : m_data.groups)
	{
		Json::Value view;
		view["name"] = name;
		view["members"] = def["members"];
		result.append(std::move(view));
	}
	return result;
}

Json::Value TenancyStore::groupJson(const std::string &name) const
{
	const_cast<TenancyStore *>(this)->initialize();
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard<std::recursive_mutex> guard(m_mutex);
	const auto found = m_data.groups.find(name);
	if (found == m_data.groups.end())
		throw NotFoundException("group not found");
	Json::Value view;
	view["name"] = name;
	view["members"] = found->second["members"];
	return view;
}

void TenancyStore::putGroup(const std::string &name, const Json::Value &def)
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
	const auto groupReferenced = [&name](const Json::Value &subject)
	{ return subject.get("kind", "").asString() == "group" && subject.get("name", "").asString() == name; };
	const auto groupInUse = [&groupReferenced](const auto &entry)
	{
		const auto &subjects = entry.second["subjects"];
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
			if (!change.definition.isObject() || !change.definition.isMember("name") ||
				!change.definition["name"].isString())
				throw std::invalid_argument("namespace definition requires a name");
			const auto name = change.definition["name"].asString();
			if (!isValidNamespaceName(name))
				throw std::invalid_argument("invalid namespace name: " + name);
			if (name == "default" || name == "system")
				throw std::invalid_argument("namespace is reserved: " + name);
			if (next.namespaces.count(name) != 0)
				throw std::invalid_argument("namespace already exists: " + name);
			Json::Value stored = normalizeNamespaceDef(name, change.definition);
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
				existing->second["namespace"].asString() != normalized["namespace"].asString())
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

bool TenancyStore::subjectMatches(const Json::Value &subjects, const std::string &principalId,
								  const std::set<std::string> &groups)
{
	if (!subjects.isArray())
		return false;
	for (const auto &subject : subjects)
	{
		const auto kind = subject.get("kind", "").asString();
		const auto name = subject.get("name", "").asString();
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
	for (const auto &[name, group] : m_data.groups)
		for (const auto &member : group["members"])
			if (member.asString() == principalId)
				groups.insert(name);
	for (const auto &[id, binding] : m_data.bindings)
	{
		if (binding["namespace"].asString() != namespaceName || binding["effect"].asString() != "allow" ||
			binding.get("role", "").asString() != "namespace-admin")
			continue;
		if (binding.isMember("resourceNames") && binding["resourceNames"].isArray() && !binding["resourceNames"].empty())
			continue;
		if (subjectMatches(binding["subjects"], principalId, groups))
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
	for (const auto &[name, def] : m_data.groups)
	{
		for (const auto &member : def["members"])
		{
			if (member.asString() == principalId)
			{
				result.insert(name);
				break;
			}
		}
	}
	return result;
}

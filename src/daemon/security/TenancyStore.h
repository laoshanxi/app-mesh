#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <json/json.h>

/// Persists to work/config/tenancy.yaml (0600, atomic replace); a replica serves the owner's snapshot read-only.
class TenancyStore
{
public:
	static TenancyStore &instance();

	/// Idempotent load; ensures the default namespace exists and creates the file on the first mutation.
	void initialize();
	std::uint64_t revision() const;
	bool isReplicaMode() const;
	void requireWritable() const;
	Json::Value replicationSnapshotJson() const;
	/// Policy data compiled by AuthorizationEngine plus revision and cache generation under one lock.
	Json::Value policySnapshotJson() const;
	Json::Value replicationStatusJson() const;
	/// Identical content (ignoring revision) is a no-op; throws on invalid input and leaves the policy untouched.
	/// In replica mode an older revision is rejected only when the content differs.
	bool applyReplicatedSnapshot(const Json::Value &root);
	void validateReplicatedSnapshot(const Json::Value &root) const;
	/// Restore a captured snapshot (content and owner revision) after a failed coordinated apply;
	/// bypasses the monotonic revision guard. Advances the cache generation to invalidate compiled snapshots.
	bool restoreReplicatedSnapshot(const Json::Value &root);

	struct PolicyChange
	{
		enum class Kind
		{
			Namespace,
			Role,
			RoleBinding,
			Group
		};
		Kind kind = Kind::Namespace;
		std::string name;
		std::string namespaceName;
		Json::Value definition;
	};
	/// Validate every change against a working copy and commit them together with one revision bump;
	/// throws without touching the current policy on failure.
	bool applyPolicyChanges(const std::vector<PolicyChange> &changes);
	bool applyPolicyChanges(const std::vector<PolicyChange> &changes, std::uint64_t expectedRevision);

	bool namespaceExists(const std::string &name) const;
	bool namespaceWorkloadsAllowed(const std::string &name) const;
	Json::Value namespacesJson() const;
	Json::Value namespaceJson(const std::string &name) const;
	void createNamespace(const Json::Value &def);
	void deleteNamespace(const std::string &name, bool force);

	Json::Value rolesJson() const;
	Json::Value roleJson(const std::string &name) const;
	void putRole(const std::string &name, const Json::Value &def);
	void deleteRole(const std::string &name);

	/// namespaceName non-empty: that namespace; allNamespaces=true: every binding; else cluster-wide bindings.
	Json::Value bindingsJson(const std::string &namespaceName, bool allNamespaces = false) const;
	Json::Value bindingJson(const std::string &id) const;
	void putBinding(const std::string &id, const Json::Value &def);
	void deleteBinding(const std::string &id);

	Json::Value groupsJson() const;
	Json::Value groupJson(const std::string &name) const;
	void putGroup(const std::string &name, const Json::Value &def);
	void deleteGroup(const std::string &name);
	std::set<std::string> groupsForPrincipal(const std::string &principalId) const;
	bool hasNamespaceAdminBinding(const std::string &principalId, const std::string &namespaceName) const;
	/// Json subject matching: principal/service by name, group by caller's groups; mirrors decideWithPolicy.
	static bool subjectMatches(const Json::Value &subjects, const std::string &principalId,
							   const std::set<std::string> &groups);

private:
	struct Data
	{
		std::uint64_t revision = 0;
		std::map<std::string, Json::Value> namespaces;
		std::map<std::string, Json::Value> roles;
		std::map<std::string, Json::Value> bindings;
		std::map<std::string, Json::Value> groups;
	};

	static Data parseSnapshot(const Json::Value &root);
	static Json::Value snapshotJson(const Data &data);
	static Json::Value normalizeNamespaceDef(const std::string &name, const Json::Value &def);
	static Json::Value normalizeRoleDef(const Json::Value &def);
	static Json::Value normalizeBindingDef(const std::string &id, const Json::Value &def, const Data &data);
	static Json::Value normalizeGroupDef(const Json::Value &def);
	static Data defaultData();

	void requireWritableLocked() const;
	void saveLocked() const;
	bool commitLocked(const Data &next);

	mutable std::recursive_mutex m_mutex;
	Data m_data;
	std::uint64_t m_generation = 0;
	bool m_initialized = false;
	bool m_replicaMode = false;
	bool m_readOnly = false;
	bool m_replicaSynchronized = false;
	std::string m_replicaCacheFile;
};

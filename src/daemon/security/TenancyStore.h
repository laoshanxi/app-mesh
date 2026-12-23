#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

/// Namespace, role, binding, and group policy store.
/// Persists to work/config/tenancy.yaml (0600, atomic replace); a replica
/// serves the owner's replicated snapshot read-only.
class TenancyStore
{
public:
	static TenancyStore &instance();

	/// Idempotent load; ensures the built-in default namespace exists and
	/// creates the file lazily on the first mutation.
	void initialize();
	std::uint64_t revision() const;
	bool isReplicaMode() const;
	/// Reject a local mutation when the node is a replication follower.
	void requireWritable() const;
	nlohmann::json replicationSnapshotJson() const;
	/// All policy data that AuthorizationEngine compiles (namespaces, roles,
	/// bindings, groups) plus revision and cache generation, read under one lock.
	nlohmann::json policySnapshotJson() const;
	nlohmann::json replicationStatusJson() const;
	/// Validate before commit; store the snapshot revision and persist.
	/// Identical content (ignoring revision) is a no-op. In replica mode an
	/// older revision is rejected only when the content differs.
	/// Throws on invalid input and leaves the current policy untouched.
	bool applyReplicatedSnapshot(const nlohmann::json &root);
	void validateReplicatedSnapshot(const nlohmann::json &root) const;
	/// Restore a previously captured snapshot (content and owner revision) after
	/// a failed coordinated apply; bypasses the monotonic revision guard and is
	/// internal to replication. Advances the cache generation so compiled
	/// snapshots invalidate even when the revision repeats.
	bool restoreReplicatedSnapshot(const nlohmann::json &root);

	struct PolicyChange
	{
		enum class Kind
		{
			Namespace,
			Role,
			RoleBinding,
			Group
		};
		Kind kind;
		std::string name;
		std::string namespaceName;
		nlohmann::json definition;
		PolicyChange() : kind(Kind::Namespace) {}
	};
	/// Validate every change against a working copy and commit them together with
	/// one revision bump. Throws without touching the current policy on failure.
	bool applyPolicyChanges(const std::vector<PolicyChange> &changes);
	bool applyPolicyChanges(const std::vector<PolicyChange> &changes, std::uint64_t expectedRevision);

	bool namespaceExists(const std::string &name) const;
	bool namespaceWorkloadsAllowed(const std::string &name) const;
	nlohmann::json namespacesJson() const;
	nlohmann::json namespaceJson(const std::string &name) const;
	void createNamespace(const nlohmann::json &def);
	void deleteNamespace(const std::string &name, bool force);

	nlohmann::json rolesJson() const;
	nlohmann::json roleJson(const std::string &name) const;
	void putRole(const std::string &name, const nlohmann::json &def);
	void deleteRole(const std::string &name);

	/// namespaceName non-empty: that namespace; allNamespaces=true: every
	/// binding; empty and allNamespaces=false: cluster-wide bindings.
	nlohmann::json bindingsJson(const std::string &namespaceName, bool allNamespaces = false) const;
	nlohmann::json bindingJson(const std::string &id) const;
	void putBinding(const std::string &id, const nlohmann::json &def);
	void deleteBinding(const std::string &id);

	nlohmann::json groupsJson() const;
	nlohmann::json groupJson(const std::string &name) const;
	void putGroup(const std::string &name, const nlohmann::json &def);
	void deleteGroup(const std::string &name);
	std::set<std::string> groupsForPrincipal(const std::string &principalId) const;
	bool hasNamespaceAdminBinding(const std::string &principalId, const std::string &namespaceName) const;
	/// Shared Json subject matching: a principal/service subject matches by name,
	/// a group subject matches the caller's group set. Mirrors the compiled
	/// matcher in AuthorizationEngine::decideWithPolicy.
	static bool subjectMatches(const nlohmann::json &subjects, const std::string &principalId,
							   const std::set<std::string> &groups);

private:
	struct Data
	{
		std::uint64_t revision;
		std::map<std::string, nlohmann::json> namespaces;
		std::map<std::string, nlohmann::json> roles;
		std::map<std::string, nlohmann::json> bindings;
		std::map<std::string, nlohmann::json> groups;
		Data() : revision(0) {}
	};

	static Data parseSnapshot(const nlohmann::json &root);
	static nlohmann::json snapshotJson(const Data &data);
	static nlohmann::json normalizeNamespaceDef(const std::string &name, const nlohmann::json &def);
	static nlohmann::json normalizeRoleDef(const nlohmann::json &def);
	static nlohmann::json normalizeBindingDef(const std::string &id, const nlohmann::json &def, const Data &data);
	static nlohmann::json normalizeGroupDef(const nlohmann::json &def);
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

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>

#include <json/json.h>

#include "Principal.h"

/// Auth-stack deployment env names; the single spelling (also read by the daemon startup banner and the launchers).
inline constexpr const char *AUTH_MODE_ENV = "APPMESH_AUTH_MODE";
inline constexpr const char *AUTH_ROLE_ENV = "APPMESH_AUTH_ROLE";

class AuthorizationPrincipal
{
public:
	AuthorizationPrincipal(std::string principalId, Principal::Kind kind, std::string issuer, std::string subject);

	const std::string &id() const;
	const std::string &issuer() const;
	const std::string &subject() const;
	Principal::Kind kind() const;
	const std::string &status() const;
	const std::string &executionUser() const;
	/// Administrator override of the node sandbox mode: off | write | strict; empty inherits.
	const std::string &sandboxMode() const;
	const std::set<std::string> &roles() const;
	bool active() const;

	void updateClaims(const Principal &principal);
	void updatePolicy(const Json::Value &json);
	Json::Value asJson() const;
	/// Verified identity view from this record, keeping the claims captured at last verification.
	Principal asPrincipal() const;

private:
	std::string m_id;
	Principal::Kind m_kind;
	std::string m_issuer;
	std::string m_subject;
	std::string m_displayName;
	std::string m_email;
	std::string m_connectorId;
	std::string m_status;
	std::string m_executionUser;
	std::string m_sandboxMode;
	std::set<std::string> m_roles;
};

/// Password-free authorization store keyed by stable Principal ID.
class AuthorizationStore
{
public:
	AuthorizationStore();

	void init();
	std::shared_ptr<AuthorizationPrincipal> resolve(const Principal &principal);
	std::shared_ptr<AuthorizationPrincipal> enrollFirstAdmin(const Principal &principal);
	std::shared_ptr<AuthorizationPrincipal> get(const std::string &principalId) const;
	std::set<std::string> permissions(const std::string &principalId) const;
	std::set<std::string> allPermissions() const;
	bool builtinAuthentication() const;
	Json::Value firstAdminEnrollment() const;

	Json::Value principalsJson() const;
	Json::Value rolesJson() const;
	void updatePrincipal(const std::string &principalId, const Json::Value &definition);
	void deletePrincipal(const std::string &principalId);
	void updateRole(const std::string &role, const Json::Value &permissions);
	void deleteRole(const std::string &role);
	void save() const;

	/// Request-signing API keys; the secret is returned once and stored in the authorization file (0600).
	Json::Value issueApiKey(const std::string &principalId);
	Json::Value apiKeysJson(const std::string &principalId, bool all) const;
	/// Owner or a manage-all caller (PERMISSION_KEY_principal_update) may revoke; false when the key is missing.
	bool deleteApiKey(const std::string &keyId, const std::string &requestingPrincipalId, bool manageAll);
	bool apiKeySecret(const std::string &keyId, std::string &principalId, std::string &secret) const;

	/// Policy snapshot for the cluster replication endpoint; API key secrets are plaintext so followers can verify HMACs.
	/// Token-authenticated; cluster deployments serve it over TLS.
	Json::Value replicationSnapshotJson() const;
	/// Replace the policy from a replicated owner snapshot; validates before committing, returns true when changed.
	bool applyReplicatedPolicy(const Json::Value &root);
	void validateReplicatedPolicy(const Json::Value &root) const;

	static const std::string &systemPrincipalId();
	static const std::string &anonymousPrincipalId();
	static bool migrateLegacyAdministratorPolicy(Json::Value &root);

private:
	struct ApiKey
	{
		std::string keyId;
		std::string principalId;
		std::string secret;
		std::int64_t createdAt = 0;
	};
	struct PolicyData
	{
		std::string provisioningMode;
		std::string firstAdminRole;
		std::string firstAdminSubject;
		bool firstAdminEnrolled = false;
		std::map<std::string, std::set<std::string>> roles;
		std::map<std::string, std::shared_ptr<AuthorizationPrincipal>> principals;
		std::map<std::string, ApiKey> apiKeys;
	};
	enum class ApiKeySecretEncoding
	{
		Protected, ///< At rest: SecretProtector ciphertext bound to this node's key.
		Plaintext  ///< Replication wire snapshot: the usable secret.
	};
	/// Parsed policy snapshot; parsePolicy() throws on invalid input without touching member state.
	static PolicyData parsePolicy(const Json::Value &root, ApiKeySecretEncoding encoding);
	static Json::Value policyToJson(const PolicyData &data);
	void commitPolicyLocked(const PolicyData &data);
	/// Single-writer guard: a replica serves the owner's policy read-only.
	void requireWritablePolicyLocked() const;

	void load(const Json::Value &root);
	void initializeFirstAdminEnrollment();
	bool hasFirstAdminLocked() const;
	void validateRoles(const std::set<std::string> &roles) const;
	/// Active principals bound to the first-administrator role; caller must hold m_mutex.
	std::size_t activeFirstAdminCountLocked() const;
	/// Adopt on-disk policy edits made after load; caller must hold m_mutex, unreadable files only log.
	/// Adopting keeps the next saveLocked() from overwriting them from stale memory.
	void mergeDiskPolicyLocked();
	void saveLocked() const;
	static Principal::Kind parseKind(const std::string &kind);

	mutable std::recursive_mutex m_mutex;
	std::map<std::string, std::shared_ptr<AuthorizationPrincipal>> m_principals;
	std::map<std::string, std::set<std::string>> m_roles;
	std::map<std::string, ApiKey> m_apiKeys;
	std::string m_provisioningMode;
	std::string m_firstAdminRole;
	std::string m_firstAdminSubject;
	bool m_firstAdminEnrolled;
	bool m_firstAdminEnrollmentEnabled;
	bool m_builtinAuthentication;
	/// Replica mode: serves the owner's replicated policy read-only, cached under work/auth/replication/.
	/// Local policy edits are rejected so the owner stays the single writer.
	bool m_replicaMode = false;
	std::string m_replicaCacheFile;
};

// src/daemon/rest/handler/SecurityHandler.h
#pragma once

#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "../../security/AuthReplicationTokens.h"
#include "../RestBase.h"
#include "../RestRouter.h"

// Route templates registered by SecurityHandler.
// 1. Authentication
constexpr auto REST_PATH_AUTH_CONFIG = "/appmesh/auth/config";
constexpr auto REST_PATH_PROTECTED_RESOURCE_METADATA = "/.well-known/oauth-protected-resource";
constexpr auto REST_PATH_ENROLL_FIRST_ADMIN = "/appmesh/auth/enroll-first-admin";

// 2. Principals, roles, permissions, API keys
constexpr auto REST_PATH_PRINCIPAL_SELF = "/appmesh/principals/self";
constexpr auto REST_PATH_SEC_ROLE_VIEW_ALL = "/appmesh/roles";
constexpr auto REST_PATH_SEC_ROLE_UPDATE = "/appmesh/roles/{role}";
constexpr auto REST_PATH_SEC_ROLE_DELETE = "/appmesh/roles/{role}";
constexpr auto REST_PATH_PRINCIPAL_PERMISSIONS = "/appmesh/principals/self/permissions";
constexpr auto REST_PATH_SEC_PERM_VIEW_ALL = "/appmesh/permissions";
constexpr auto REST_PATH_PRINCIPALS = "/appmesh/principals";
constexpr auto REST_PATH_PRINCIPAL = "/appmesh/principals/{principal}";
constexpr auto REST_PATH_SEC_API_KEYS = "/appmesh/security/apikeys";
constexpr auto REST_PATH_SEC_API_KEY = "/appmesh/security/apikeys/{key}";

// 3. Cluster authorization replication: the owner serves its policy snapshot to
// followers authenticated by the shared replication token (no principal).
constexpr auto REST_PATH_AUTH_REPLICATION_POLICY = "/appmesh/auth/replication/policy";
constexpr auto REST_PATH_AUTH_REPLICATION_STATUS = "/appmesh/security/replication/status";
// Cluster node list learned from replication pulls; served locally by every node.
constexpr auto REST_PATH_CLUSTER_NODES = "/appmesh/cluster/nodes";

/// Security domain routes: auth metadata, first-admin enrollment, principals,
/// roles, permissions, API keys, and the cluster authorization replication
/// endpoints.
class SecurityHandler : public RestBase
{
public:
	explicit SecurityHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

private:
	void apiAuthConfig(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiProtectedResourceMetadata(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiEnrollFirstAdmin(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiPrincipalSelf(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiPrincipalPermissionsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiPrincipalsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiPrincipalUpdate(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiPrincipalDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiRolesView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiRoleUpdate(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiRoleDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiPermissionsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiApiKeysView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiApiKeyIssue(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiApiKeyDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiAuthReplicationPolicy(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAuthReplicationStatus(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiClusterNodes(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	/// Vault-sourced replication accept list (unlabeled set match) for
	/// apiAuthReplicationPolicy; labeled reads pace in m_replicationLabelCache.
	struct VaultTokenCache
	{
		std::mutex mutex;
		// Last successful Vault read; it serves both the re-read spacing and
		// the unlabeled verify backstop, since a refresh writes it for both.
		std::chrono::steady_clock::time_point lastVaultRead;
		std::string address;
		std::string tokenFile;
		std::vector<AuthReplication::AcceptedToken> tokens;
		bool valid = false;
	};
	VaultTokenCache m_vaultTokenCache;
	AuthReplication::ReplicationLabelCache m_replicationLabelCache;
};

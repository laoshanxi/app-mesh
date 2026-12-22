// src/daemon/rest/SecurityHandler.h
#pragma once

#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "../../security/AuthReplicationTokens.h"
#include "../RestBase.h"
#include "../RestRouter.h"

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

#pragma once

#include "AuthorizationStore.h"
#include "OidcTokenVerifier.h"
#include "Security.h"

class SecurityOidc : public Security
{
public:
	void initialize() override;
	void prewarmAuthentication() override;
	Principal authenticate(const std::string &token) override;
	std::shared_ptr<AuthorizationPrincipal> enrollFirstAdmin(const std::string &bearerToken) override;
	std::shared_ptr<AuthorizationPrincipal> enrollFirstAdminPinned(const std::string &principalId) override;
	std::shared_ptr<AuthorizationPrincipal> principal(const std::string &principalId) const override;
	std::set<std::string> permissions(const std::string &principalId) const override;
	std::set<std::string> allPermissions() const override;

	Json::Value authConfig() const override;
	Json::Value protectedResourceMetadata() const override;
	Json::Value principalsJson() const override;
	Json::Value rolesJson() const override;
	void updatePrincipal(const std::string &principalId, const Json::Value &definition) override;
	void deletePrincipal(const std::string &principalId) override;
	void updateRole(const std::string &role, const Json::Value &permissions) override;
	void deleteRole(const std::string &role) override;
	Json::Value issueApiKey(const std::string &principalId) override;
	Json::Value apiKeysJson(const std::string &principalId, bool all) const override;
	bool deleteApiKey(const std::string &keyId, const std::string &requestingPrincipalId, bool manageAll) override;
	bool apiKeySecret(const std::string &keyId, std::string &principalId, std::string &secret) const override;
	Json::Value replicationPolicySnapshot() const override;
	bool applyReplicatedPolicy(const Json::Value &policy) override;
	static bool isForbiddenAccessTokenPermission(const std::string &permission);

private:
	OidcTokenVerifier m_verifier;
	AuthorizationStore m_authorization;
};

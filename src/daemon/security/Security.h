#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>

#include <json/json.h>

#include "AuthorizationStore.h"
#include "Principal.h"

class AuthenticationUnavailableException : public std::runtime_error
{
public:
	explicit AuthenticationUnavailableException(const std::string &message) : std::runtime_error(message) {}
};

class AuthorizationException : public std::runtime_error
{
public:
	explicit AuthorizationException(const std::string &message) : std::runtime_error(message) {}
};

class Security
{
public:
	Security() = default;
	virtual ~Security() = default;
	virtual void initialize() = 0;
	virtual void prewarmAuthentication() = 0;
	virtual Principal authenticate(const std::string &token) = 0;
	virtual std::shared_ptr<AuthorizationPrincipal> enrollFirstAdmin(const std::string &bearerToken) = 0;
	virtual std::shared_ptr<AuthorizationPrincipal> enrollFirstAdminPinned(const std::string &principalId) = 0;
	virtual std::shared_ptr<AuthorizationPrincipal> principal(const std::string &principalId) const = 0;
	virtual std::set<std::string> permissions(const std::string &principalId) const = 0;
	virtual std::set<std::string> allPermissions() const = 0;

	virtual Json::Value authConfig() const = 0;
	virtual Json::Value protectedResourceMetadata() const = 0;
	virtual Json::Value principalsJson() const = 0;
	virtual Json::Value rolesJson() const = 0;
	virtual void updatePrincipal(const std::string &principalId, const Json::Value &definition) = 0;
	virtual void deletePrincipal(const std::string &principalId) = 0;
	virtual void updateRole(const std::string &role, const Json::Value &permissions) = 0;
	virtual void deleteRole(const std::string &role) = 0;
	/// Request-signing API key; the secret is returned once and looked up per request by key id.
	virtual Json::Value issueApiKey(const std::string &principalId) = 0;
	virtual Json::Value apiKeysJson(const std::string &principalId, bool all) const = 0;
	virtual bool deleteApiKey(const std::string &keyId, const std::string &requestingPrincipalId, bool manageAll) = 0;
	virtual bool apiKeySecret(const std::string &keyId, std::string &principalId, std::string &secret) const = 0;
	virtual Json::Value replicationPolicySnapshot() const = 0;
	/// Returns true when the policy changed; throws on an invalid snapshot.
	virtual bool applyReplicatedPolicy(const Json::Value &policy) = 0;

	static void init();
	static std::shared_ptr<Security> instance();
	static Principal authenticateBearerAuthorization(const std::string &authorization);
	/// Validated bearer token of an Authorization header; throws shared scheme/shape errors.
	static std::string validatedBearerToken(const std::string &authorization);
	/// Callback that revalidates a local access token per delivery; empty unless the header carries one.
	static std::function<bool()> accessTokenRevalidator(const std::string &authorization);
	static void requirePermission(const std::string &principalId, const std::string &permission);
	/// Principal ID bound to credential-less requests when anonymous access is enabled; empty otherwise.
	static std::string anonymousPrincipalId();

private:
	Security(const Security &) = delete;
	Security &operator=(const Security &) = delete;
	Security(Security &&) = delete;
	Security &operator=(Security &&) = delete;

	static std::shared_ptr<Security> m_instance;
	static std::recursive_mutex m_mutex;
};

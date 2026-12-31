#include "SecurityOidc.h"
#include "../Configuration.h"
#include "AccessTokenStore.h"
#include "ReplicationSnapshot.h"
#include "SecretProtector.h"
#include "TenancyStore.h"

void SecurityOidc::initialize()
{
	// Provision and validate the node-local encryption key before loading authorization or recovering apps; unsafe key material is fatal.
	SecretProtector::instance().initialize();
	m_authorization.init();
	m_verifier.init();
}

void SecurityOidc::prewarmAuthentication() { m_verifier.prewarm(); }

Principal SecurityOidc::authenticate(const std::string &token)
{
	if (AccessTokenStore::isAccessToken(token))
	{
		if (!m_authorization.builtinAuthentication())
			throw std::domain_error("access token is invalid or expired");
		const auto principalId = AccessTokenStore().resolve(token);
		try
		{
			const auto record = m_authorization.get(principalId);
			if (!record->active())
				throw std::domain_error("access token is invalid or expired");
			auto verified = record->asPrincipal();
			m_authorization.resolve(verified);
			const auto granted = m_authorization.permissions(principalId);
			for (const auto &permission : granted)
				if (isForbiddenAccessTokenPermission(permission))
					throw std::domain_error("access token is invalid or expired");
			return verified;
		}
		catch (const NotFoundException &)
		{
			throw std::domain_error("access token is invalid or expired");
		}
		catch (const AuthorizationException &)
		{
			throw std::domain_error("access token is invalid or expired");
		}
	}
	auto verified = m_verifier.verify(token);
	m_authorization.resolve(verified);
	return verified;
}

std::shared_ptr<AuthorizationPrincipal> SecurityOidc::enrollFirstAdmin(const std::string &bearerToken)
{
	return m_authorization.enrollFirstAdmin(m_verifier.verify(bearerToken));
}

std::shared_ptr<AuthorizationPrincipal> SecurityOidc::enrollFirstAdminPinned(const std::string &principalId)
{
	// The WebSocket upgrade already verified the Dex bearer and resolved this principal into the store.
	return m_authorization.enrollFirstAdmin(m_authorization.get(principalId)->asPrincipal());
}

std::shared_ptr<AuthorizationPrincipal> SecurityOidc::principal(const std::string &principalId) const
{
	return m_authorization.get(principalId);
}

std::set<std::string> SecurityOidc::permissions(const std::string &principalId) const
{
	return m_authorization.permissions(principalId);
}

std::set<std::string> SecurityOidc::allPermissions() const { return m_authorization.allPermissions(); }

Json::Value SecurityOidc::authConfig() const
{
	auto config = m_verifier.publicConfig();
	config["first_admin_enrollment"] = m_authorization.firstAdminEnrollment();
	config["anonymous_access"] = !Configuration::instance()->anonymousRoles().empty();
	return config;
}
Json::Value SecurityOidc::protectedResourceMetadata() const { return m_verifier.protectedResourceMetadata(); }
Json::Value SecurityOidc::principalsJson() const { return m_authorization.principalsJson(); }
Json::Value SecurityOidc::rolesJson() const { return m_authorization.rolesJson(); }

void SecurityOidc::updatePrincipal(const std::string &principalId, const Json::Value &definition)
{
	m_authorization.updatePrincipal(principalId, definition);
}

void SecurityOidc::deletePrincipal(const std::string &principalId) { m_authorization.deletePrincipal(principalId); }

void SecurityOidc::updateRole(const std::string &role, const Json::Value &permissions)
{
	m_authorization.updateRole(role, permissions);
}

void SecurityOidc::deleteRole(const std::string &role) { m_authorization.deleteRole(role); }

Json::Value SecurityOidc::issueApiKey(const std::string &principalId) { return m_authorization.issueApiKey(principalId); }

Json::Value SecurityOidc::apiKeysJson(const std::string &principalId, bool all) const
{
	return m_authorization.apiKeysJson(principalId, all);
}

bool SecurityOidc::deleteApiKey(const std::string &keyId, const std::string &requestingPrincipalId, bool manageAll)
{
	return m_authorization.deleteApiKey(keyId, requestingPrincipalId, manageAll);
}

bool SecurityOidc::apiKeySecret(const std::string &keyId, std::string &principalId, std::string &secret) const
{
	return m_authorization.apiKeySecret(keyId, principalId, secret);
}

Json::Value SecurityOidc::replicationPolicySnapshot() const
{
	return ReplicationSnapshot::capture(m_authorization, TenancyStore::instance());
}

bool SecurityOidc::applyReplicatedPolicy(const Json::Value &policy)
{
	return ReplicationSnapshot::apply(m_authorization, TenancyStore::instance(), policy);
}

bool SecurityOidc::isForbiddenAccessTokenPermission(const std::string &permission)
{
	static const std::set<std::string> forbidden{
		PERMISSION_KEY_app_manage_all,
		PERMISSION_KEY_config_set,
		PERMISSION_KEY_host_forward,
		PERMISSION_KEY_file_download,
		PERMISSION_KEY_file_upload,
		PERMISSION_KEY_file_delete,
		PERMISSION_KEY_principal_update,
		PERMISSION_KEY_principal_delete,
		PERMISSION_KEY_role_update,
		PERMISSION_KEY_role_delete,
		PERMISSION_KEY_policy_set,
		PERMISSION_KEY_namespace_set,
		PERMISSION_KEY_workflow_admin,
		PERMISSION_KEY_workflow_secret,
		PERMISSION_KEY_run_task,
		PERMISSION_KEY_label_set,
		PERMISSION_KEY_label_delete,
		PERMISSION_KEY_run_app_async,
		PERMISSION_KEY_config_view,
		PERMISSION_KEY_principal_list,
		PERMISSION_KEY_role_view,
		PERMISSION_KEY_policy_view,
		PERMISSION_KEY_permission_list,
		PERMISSION_KEY_view_all_app,
		PERMISSION_KEY_app_subscribe,
		PERMISSION_KEY_label_view,
	};
	return forbidden.count(permission) != 0;
}

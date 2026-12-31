#include "AuthorizationStore.h"

#include "../../common/Password.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "../Configuration.h"
#include "../application/Application.h"
#include "AuthReplicationTokens.h"
#include "AuthReplicator.h"
#include "ReplicationSnapshot.h"
#include "SecretProtector.h"
#include "Security.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <stdexcept>

namespace
{
	const std::string SYSTEM_PRINCIPAL_ID = "system:appmesh";
	const std::string ANONYMOUS_PRINCIPAL_ID = "system:anonymous";
	const char *BUILTIN_AUTH_MODE = "builtin";
	const char *EXTERNAL_AUTH_MODE = "external";
	const char *AUTH_STACK_CONFIG_FILE = "auth-stack.yaml";
	// Dex static-password subject from the packaged admin userID; public identity metadata, not a credential.
	const char *DEFAULT_FIRST_ADMIN_SUBJECT = "CiQyZDFjOGMzOC0zODk4LTRjODktYTc4Yi0zY2FhNDJmMjAzYzESBWxvY2Fs";
	// Request-signing API keys per principal; the owner must revoke one before issuing more.
	constexpr std::size_t MAX_API_KEYS_PER_PRINCIPAL = 10;

	// Every permission identifier the policy accepts; role updates validate against this set
	// so a typo cannot silently grant nothing or replicate to followers as a dead entry.
	const std::set<std::string> &knownPermissions()
	{
		static const std::set<std::string> permissions{
			PERMISSION_KEY_view_app,
			PERMISSION_KEY_view_app_output,
			PERMISSION_KEY_view_all_app,
			PERMISSION_KEY_view_host_resource,
			PERMISSION_KEY_app_reg,
			PERMISSION_KEY_app_control,
			PERMISSION_KEY_app_delete,
			PERMISSION_KEY_app_manage_all,
			PERMISSION_KEY_run_app_async,
			PERMISSION_KEY_run_app_sync,
			PERMISSION_KEY_run_task,
			PERMISSION_KEY_file_download,
			PERMISSION_KEY_file_upload,
			PERMISSION_KEY_file_delete,
			PERMISSION_KEY_host_forward,
			PERMISSION_KEY_label_view,
			PERMISSION_KEY_label_set,
			PERMISSION_KEY_label_delete,
			PERMISSION_KEY_config_view,
			PERMISSION_KEY_config_set,
			PERMISSION_KEY_principal_update,
			PERMISSION_KEY_principal_delete,
			PERMISSION_KEY_principal_list,
			PERMISSION_KEY_role_update,
			PERMISSION_KEY_role_delete,
			PERMISSION_KEY_role_view,
			PERMISSION_KEY_permission_list,
			PERMISSION_KEY_app_subscribe,
			PERMISSION_KEY_workflow_admin,
			PERMISSION_KEY_namespace_set,
			PERMISSION_KEY_policy_view,
			PERMISSION_KEY_policy_set,
			PERMISSION_KEY_docker_image_view,
			PERMISSION_KEY_docker_image_pull,
			PERMISSION_KEY_docker_image_delete,
		};
		return permissions;
	}

	void validateRolePermissions(const std::set<std::string> &permissions)
	{
		for (const auto &permission : permissions)
			if (knownPermissions().count(permission) == 0)
				throw std::invalid_argument("unknown permission identifier: " + permission);
	}

	std::string resolveAuthRole()
	{
		auto role = Utility::getenv(AUTH_ROLE_ENV);
		if (role.empty())
		{
			const auto file = Utility::getConfigFilePath(AUTH_STACK_CONFIG_FILE);
			const auto root = Utility::yamlToJson(YAML::LoadFile(file));
			if (!root.isMember("AuthStack") || !root["AuthStack"].isObject())
				throw std::invalid_argument("auth-stack.yaml must contain an AuthStack object");
			role = GET_JSON_STR_VALUE(root["AuthStack"], "role");
		}
		if (role != "standalone" && role != "owner" && role != "follower")
			throw std::invalid_argument("AuthStack.role must be standalone, owner, or follower");
		return role;
	}

	const char *PROTECTED_SECRET_PREFIX = "sp1:";

	// Encryption context bound to the key id, so a ciphertext moved between entries does not decrypt.
	std::string apiKeySecretContext(const std::string &keyId) { return std::string("api_key") + '\0' + keyId; }

	std::string readStoredSecret(const std::string &keyId, const std::string &stored)
	{
		if (!Utility::startWith(stored, PROTECTED_SECRET_PREFIX))
			throw std::invalid_argument("api key secret is not encrypted");
		return SecretProtector::instance().unprotect(stored, apiKeySecretContext(keyId));
	}

	std::set<std::string> readStringSet(const Json::Value &value, const char *field)
	{
		return JSON::readStringArray<std::set<std::string>>(value, field);
	}
}

AuthorizationPrincipal::AuthorizationPrincipal(std::string principalId, Principal::Kind kind, std::string issuer,
											   std::string subject)
	: m_id(std::move(principalId)), m_kind(kind), m_issuer(std::move(issuer)), m_subject(std::move(subject)),
	  m_status("active")
{
	if (m_id.empty() || m_issuer.empty() || m_subject.empty())
		throw std::invalid_argument("authorization principal requires id, issuer, and subject");
}

const std::string &AuthorizationPrincipal::id() const { return m_id; }
const std::string &AuthorizationPrincipal::issuer() const { return m_issuer; }
const std::string &AuthorizationPrincipal::subject() const { return m_subject; }
Principal::Kind AuthorizationPrincipal::kind() const { return m_kind; }
const std::string &AuthorizationPrincipal::status() const { return m_status; }
const std::string &AuthorizationPrincipal::executionUser() const { return m_executionUser; }
const std::string &AuthorizationPrincipal::sandboxMode() const { return m_sandboxMode; }
const std::set<std::string> &AuthorizationPrincipal::roles() const { return m_roles; }
bool AuthorizationPrincipal::active() const { return m_status == "active"; }

void AuthorizationPrincipal::updateClaims(const Principal &principal)
{
	if (m_issuer != principal.issuer() || m_subject != principal.subject())
		throw AuthorizationException("principal binding does not match token issuer and subject");
	m_displayName = principal.displayName();
	m_email = principal.email();
	m_connectorId = principal.connectorId();
}

void AuthorizationPrincipal::updatePolicy(const Json::Value &json)
{
	// Strict reads: asString() would coerce wrong-typed scalars (42 -> "42").
	if (json.isMember("status"))
	{
		const auto status = Utility::jsonStringField(json, "status");
		if (status != "active" && status != "disabled" && status != "tombstoned")
			throw std::invalid_argument("principal status must be active, disabled, or tombstoned");
		m_status = status;
	}
	if (json.isMember("execution_user"))
		m_executionUser = Utility::jsonStringField(json, "execution_user");
	if (json.isMember("roles"))
		m_roles = readStringSet(json["roles"], "roles");
	if (json.isMember("sandbox"))
	{
		if (!json["sandbox"].isObject())
			throw std::invalid_argument("principal sandbox must be an object");
		// An empty mode returns the principal to the node default.
		m_sandboxMode = json["sandbox"].isMember("mode") ? Utility::jsonStringField(json["sandbox"], "mode") : std::string();
		if (m_sandboxMode != "off" && m_sandboxMode != "write" && m_sandboxMode != "strict" && !m_sandboxMode.empty())
			throw std::invalid_argument("principal sandbox.mode must be off, write, or strict");
	}
	if (json.isMember("display_name"))
		m_displayName = Utility::jsonStringField(json, "display_name");
	if (json.isMember("email"))
		m_email = Utility::jsonStringField(json, "email");
	if (json.isMember("connector_id"))
		m_connectorId = Utility::jsonStringField(json, "connector_id");
}

Json::Value AuthorizationPrincipal::asJson() const
{
	Json::Value result;
	result["principal_id"] = m_id;
	result["kind"] = Principal::kindName(m_kind);
	result["issuer"] = m_issuer;
	result["subject"] = m_subject;
	result["display_name"] = m_displayName;
	result["email"] = m_email;
	result["connector_id"] = m_connectorId;
	result["status"] = m_status;
	result["execution_user"] = m_executionUser;
	if (!m_sandboxMode.empty())
		result["sandbox"]["mode"] = m_sandboxMode;
	result["roles"] = JSON::toJsonArray(m_roles);
	return result;
}

Principal AuthorizationPrincipal::asPrincipal() const
{
	Principal principal(m_issuer, m_subject, m_kind);
	principal.displayName(m_displayName);
	principal.email(m_email);
	principal.connectorId(m_connectorId);
	return principal;
}

AuthorizationStore::AuthorizationStore()
	: m_provisioningMode("explicit-or-minimal"), m_firstAdminRole("appmesh-admin"), m_firstAdminEnrolled(false),
	  m_firstAdminEnrollmentEnabled(false), m_builtinAuthentication(false)
{
}

void AuthorizationStore::init()
{
	const static char fname[] = "AuthorizationStore::init() ";
	// Replica mode decides where the policy loads from and persists to; establish it before the first load.
	const auto replicationSource = Utility::getenvTrimmed(AuthReplication::ENV_FROM);
	if (!replicationSource.empty())
	{
		m_replicaMode = true;
		// Follower-local accelerator, never a hand-edited policy file; work/auth/replication/ is mounted read-only.
		m_replicaCacheFile = Utility::getWorkConfigFilePath("replica-policy.yaml");
	}

	Json::Value root;
	bool loaded = false;
	bool recoveredJournal = false;
	if (m_replicaMode)
	{
		const auto recovered = ReplicationSnapshot::recoveredSection("Authorization");
		if (!recovered.isNull())
		{
			root["Authorization"] = recovered;
			commitPolicyLocked(parsePolicy(root, ApiKeySecretEncoding::Plaintext));
			saveLocked();
			loaded = true;
			recoveredJournal = true;
		}
	}
	if (!loaded && m_replicaMode && Utility::isFileExist(m_replicaCacheFile))
	{
		// Load the last synced snapshot so a restart authorizes immediately; the schedule loop refreshes from the owner right after boot.
		try
		{
			root = Utility::yamlToJson(YAML::LoadFile(m_replicaCacheFile));
			loaded = true;
			LOG_INF << fname << "loaded the replicated authorization policy cache <" << m_replicaCacheFile << ">";
		}
		catch (const std::exception &e)
		{
			LOG_WAR << fname << "replicated policy cache <" << m_replicaCacheFile << "> is unreadable: " << e.what();
		}
	}
	if (!loaded)
	{
		const auto file = Utility::getConfigFilePath(APPMESH_AUTHORIZATION_CONFIG_FILE);
		try
		{
			root = Utility::yamlToJson(YAML::LoadFile(file));
		}
		catch (const std::exception &e)
		{
			// An unreadable runtime policy (bad mode/owner after a manual copy) must not crash-loop the node.
			LOG_ERR << fname << "authorization policy <" << file << "> is not readable: " << e.what()
					<< "; falling back to the packaged policy. Fix the file (check its YAML syntax and its mode "
					   "(0600) and owner), or rename or remove it, or let cluster replication replace it.";
			const auto packaged =
				(fs::path(Utility::getHomeDir()) / APPMESH_WORK_CONFIG_DIR / APPMESH_AUTHORIZATION_CONFIG_FILE).string();
			root = Utility::yamlToJson(YAML::LoadFile(packaged));
		}
	}
	if (!recoveredJournal)
	{
		const bool migrated = !m_replicaMode && migrateLegacyAdministratorPolicy(root);
		Configuration::overrideConfigWithEnv(root, false);
		load(root);
		if (migrated)
		{
			std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
			std::lock_guard guard(m_mutex);
			saveLocked();
			LOG_INF << fname << "upgraded the legacy appmesh-admin role with namespace and policy permissions";
		}
	}
	initializeFirstAdminEnrollment();

	const auto anonymousRoles = Configuration::instance()->anonymousRoles();
	if (!anonymousRoles.empty() && resolveAuthRole() == "follower")
		throw std::invalid_argument(
			"REST.AnonymousRoles cannot be enabled on a follower node; unauthenticated access is not replicated");
	{
		std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
		std::lock_guard guard(m_mutex);
		m_principals.erase(ANONYMOUS_PRINCIPAL_ID); // stale disk copies lose; the config below decides
		if (!anonymousRoles.empty())
		{
			validateRoles(anonymousRoles);
			auto anonymous = std::make_shared<AuthorizationPrincipal>(ANONYMOUS_PRINCIPAL_ID, Principal::Kind::System,
																	  "appmesh-internal", "anonymous");
			Json::Value policy;
			policy["roles"] = JSON::toJsonArray(anonymousRoles);
			anonymous->updatePolicy(policy);
			m_principals[ANONYMOUS_PRINCIPAL_ID] = std::move(anonymous);
			LOG_INF << fname << "seeded anonymous principal <" << ANONYMOUS_PRINCIPAL_ID << "> with roles "
					<< JSON::dump(JSON::toJsonArray(anonymousRoles));
		}
	}
}

std::shared_ptr<AuthorizationPrincipal> AuthorizationStore::resolve(const Principal &principal)
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	auto found = m_principals.find(principal.id());
	if (found == m_principals.end())
	{
		if (m_provisioningMode == "explicit")
			throw AuthorizationException("OIDC principal is not provisioned in App Mesh");
		if (!m_replicaMode)
		{
			// An external writer (appmesh-auth.sh add-user) may have bound this subject on disk after
			// the policy loaded; adopt those bindings before a role-less auto-provision overwrites them.
			mergeDiskPolicyLocked();
			found = m_principals.find(principal.id());
		}
	}
	if (found == m_principals.end())
	{
		auto record = std::make_shared<AuthorizationPrincipal>(principal.id(), principal.kind(), principal.issuer(),
															   principal.subject());
		record->updateClaims(principal);
		Json::Value policy;
		policy["roles"] = Json::Value(Json::arrayValue);
		record->updatePolicy(policy);
		m_principals[principal.id()] = std::move(record);
		if (!m_replicaMode)
		{
			// On a policy-owning node the first sight persists the role-less record;
			// a replica keeps it in memory only: the owner snapshot is the policy.
			try
			{
				saveLocked();
			}
			catch (...)
			{
				m_principals.erase(principal.id());
				throw;
			}
		}
		found = m_principals.find(principal.id());
		// First sight of this principal: pull the owner's binding for it promptly instead of waiting
		// out the replication interval (no-op when replication is not configured).
		AuthReplicator::instance().notifyPolicyMiss();
	}
	else
	{
		found->second->updateClaims(principal);
	}
	if (!found->second->active())
		throw AuthorizationException("App Mesh principal is not active");
	return found->second;
}

std::shared_ptr<AuthorizationPrincipal> AuthorizationStore::enrollFirstAdmin(const Principal &principal)
{
	const static char fname[] = "AuthorizationStore::enrollFirstAdmin() ";
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	if (!m_firstAdminEnrollmentEnabled)
		throw AuthorizationException("first-admin enrollment is not available");
	if (principal.kind() != Principal::Kind::User)
		throw AuthorizationException("only a verified user principal can enroll as first administrator");
	if (principal.subject() != m_firstAdminSubject)
		throw AuthorizationException("verified principal is not the packaged bootstrap administrator");

	mergeDiskPolicyLocked();
	auto found = m_principals.find(principal.id());
	if (found != m_principals.end() && !found->second->active())
		throw AuthorizationException("App Mesh principal is not active");
	if (m_firstAdminEnrolled || hasFirstAdminLocked())
	{
		// A retry after the role was committed but before the CLI session was saved is safe and
		// should succeed for the same immutable Principal only.
		if (found != m_principals.end() && found->second->roles().count(m_firstAdminRole) != 0)
			return found->second;
		throw AuthorizationException("first-admin enrollment is not available");
	}

	auto candidate = found == m_principals.end()
						 ? std::make_shared<AuthorizationPrincipal>(principal.id(), principal.kind(), principal.issuer(),
																	principal.subject())
						 : std::make_shared<AuthorizationPrincipal>(*found->second);
	candidate->updateClaims(principal);
	auto roles = candidate->roles();
	roles.insert(m_firstAdminRole);
	Json::Value firstAdminPolicy;
	firstAdminPolicy["roles"] = Json::Value(Json::arrayValue);
	for (const auto &role : roles)
		firstAdminPolicy["roles"].append(role);
	candidate->updatePolicy(firstAdminPolicy);

	const auto previous = found == m_principals.end() ? nullptr : found->second;
	const bool previouslyEnrolled = m_firstAdminEnrolled;
	m_principals[principal.id()] = candidate;
	m_firstAdminEnrolled = true;
	try
	{
		saveLocked();
	}
	catch (...)
	{
		if (previous)
			m_principals[principal.id()] = previous;
		else
			m_principals.erase(principal.id());
		m_firstAdminEnrolled = previouslyEnrolled;
		throw;
	}

	LOG_INF << fname << "enrolled principal <" << principal.id() << "> into the first-administrator role <"
			<< m_firstAdminRole << ">";
	return candidate;
}

std::shared_ptr<AuthorizationPrincipal> AuthorizationStore::get(const std::string &principalId) const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	auto found = m_principals.find(principalId);
	if (found == m_principals.end())
		throw NotFoundException("principal not found");
	return found->second;
}

std::set<std::string> AuthorizationStore::permissions(const std::string &principalId) const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	const auto principal = get(principalId);
	if (!principal->active())
		throw AuthorizationException("App Mesh principal is not active");
	std::set<std::string> result;
	for (const auto &role : principal->roles())
	{
		if (auto found = m_roles.find(role); found != m_roles.end())
			result.insert(found->second.begin(), found->second.end());
	}
	// app-view-all is a superset of app-view: expanding it here keeps every app-view-gated route
	// (the owner-filtered application list) open to cluster-wide viewers such as monitoring roles.
	if (result.count(PERMISSION_KEY_view_all_app) != 0)
		result.insert(PERMISSION_KEY_view_app);
	return result;
}

std::set<std::string> AuthorizationStore::allPermissions() const { return knownPermissions(); }

bool AuthorizationStore::builtinAuthentication() const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	return m_builtinAuthentication;
}

Json::Value AuthorizationStore::firstAdminEnrollment() const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	const bool available = m_firstAdminEnrollmentEnabled && !m_firstAdminEnrolled && !hasFirstAdminLocked();
	Json::Value result;
	result["available"] = available;
	if (available)
		result["subject"] = m_firstAdminSubject;
	return result;
}

Json::Value AuthorizationStore::principalsJson() const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	Json::Value result = Json::Value(Json::objectValue);
	for (const auto &[id, principal] : m_principals)
		result[id] = principal->asJson();
	return result;
}

Json::Value AuthorizationStore::rolesJson() const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	Json::Value result = Json::Value(Json::objectValue);
	for (const auto &[name, role] : m_roles)
		result[name] = JSON::toJsonArray(role);
	return result;
}

void AuthorizationStore::updatePrincipal(const std::string &principalId, const Json::Value &definition)
{
	const static char fname[] = "AuthorizationStore::updatePrincipal() ";
	if (!definition.isObject())
		throw std::invalid_argument("principal definition must be an object");
	if (definition.isMember("status") && definition["status"].isString() && definition["status"].asString() == "tombstoned")
	{
		throw AuthorizationException("use the Principal DELETE operation to create a tombstone after ownership checks");
	}
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	if (principalId == SYSTEM_PRINCIPAL_ID)
		throw AuthorizationException("the App Mesh system principal cannot be changed through the authorization API");
	if (principalId == ANONYMOUS_PRINCIPAL_ID)
		throw AuthorizationException(
			"the anonymous principal is derived from REST.AnonymousRoles and cannot be changed through the "
			"authorization API");
	requireWritablePolicyLocked();

	mergeDiskPolicyLocked();
	auto found = m_principals.find(principalId);

	std::shared_ptr<AuthorizationPrincipal> candidate;
	if (found == m_principals.end())
	{
		const auto kind = parseKind(GET_JSON_STR_VALUE(definition, "kind"));
		const auto issuer = GET_JSON_STR_VALUE(definition, "issuer");
		const auto subject = GET_JSON_STR_VALUE(definition, "subject");
		if (kind == Principal::Kind::System)
			throw AuthorizationException("system principals cannot be created through the authorization API");
		if (principalId != Principal::stableId(issuer, subject))
			throw std::invalid_argument("OIDC principal key '" + principalId +
										"' must equal the stable (issuer, subject) identifier '" +
										Principal::stableId(issuer, subject) + "'");
		candidate = std::make_shared<AuthorizationPrincipal>(principalId, kind, issuer, subject);
	}
	else
	{
		candidate = std::make_shared<AuthorizationPrincipal>(*found->second);
		if (definition.isMember("kind") && parseKind(GET_JSON_STR_VALUE(definition, "kind")) != candidate->kind())
			throw std::invalid_argument("principal kind is immutable");
		if (definition.isMember("issuer") && GET_JSON_STR_VALUE(definition, "issuer") != candidate->issuer())
			throw std::invalid_argument("principal issuer is immutable");
		if (definition.isMember("subject") && GET_JSON_STR_VALUE(definition, "subject") != candidate->subject())
			throw std::invalid_argument("principal subject is immutable");
		// Without an explicit status an update to a tombstoned principal would answer success
		// while it stays unusable; reviving is a deliberate act.
		if (found->second->status() == "tombstoned" && !definition.isMember("status"))
			throw std::invalid_argument(
				"principal is tombstoned; set \"status\": \"active\" to restore it (\"disabled\" keeps it inert)");
	}
	candidate->updatePolicy(definition);
	validateRoles(candidate->roles());

	const auto previous = found == m_principals.end() ? nullptr : found->second;
	// The last active first-administrator binding must not be removed or deactivated: without it
	// the policy can no longer be repaired through the API at all.
	if (previous && previous->active() && previous->roles().count(m_firstAdminRole) != 0 &&
		!(candidate->active() && candidate->roles().count(m_firstAdminRole) != 0) && activeFirstAdminCountLocked() <= 1)
	{
		throw AuthorizationException("cannot remove the last active first-administrator binding; assign the role to "
									 "another active principal first");
	}
	const bool previouslyEnrolled = m_firstAdminEnrolled;
	if (candidate->roles().count(m_firstAdminRole) != 0)
		m_firstAdminEnrolled = true;
	m_principals[principalId] = candidate;
	try
	{
		saveLocked();
	}
	catch (...)
	{
		if (previous)
			m_principals[principalId] = previous;
		else
			m_principals.erase(principalId);
		m_firstAdminEnrolled = previouslyEnrolled;
		throw;
	}
	LOG_INF << fname << (previous ? "updated" : "created") << " principal <" << principalId
			<< "> roles: " << JSON::dump(JSON::toJsonArray(candidate->roles()));
}

void AuthorizationStore::deletePrincipal(const std::string &principalId)
{
	const static char fname[] = "AuthorizationStore::deletePrincipal() ";
	const auto config = Configuration::instance();
	std::unique_lock<std::recursive_mutex> applicationMutation;
	if (config)
		applicationMutation = config->lockAppMutation();

	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	if (principalId == SYSTEM_PRINCIPAL_ID)
		throw AuthorizationException("the App Mesh system principal cannot be deleted");
	if (principalId == ANONYMOUS_PRINCIPAL_ID)
		throw AuthorizationException("the anonymous principal is derived from REST.AnonymousRoles and cannot be deleted");
	requireWritablePolicyLocked();
	mergeDiskPolicyLocked();
	auto found = m_principals.find(principalId);
	if (found == m_principals.end())
		throw NotFoundException("principal not found");
	if (found->second->status() == "tombstoned")
		throw NotFoundException("active principal not found");
	if (found->second->active() && found->second->roles().count(m_firstAdminRole) != 0 && activeFirstAdminCountLocked() <= 1)
	{
		throw AuthorizationException("cannot delete the last active first-administrator; assign the role to another "
									 "active principal first");
	}

	if (config)
	{
		for (const auto &app : config->getApps())
		{
			if (app && app->getOwnerPrincipalId() == principalId)
			{
				throw AuthorizationException("principal owns application <" + app->getName() +
											 ">; transfer the application owner first (PUT /appmesh/apps/<name> with "
											 "owner_principal_id, requires the " +
											 std::string(PERMISSION_KEY_app_manage_all) +
											 " permission) or delete the application");
			}
		}
	}

	// Keep the issuer/subject binding as a durable tombstone: erasing it would let provisioning
	// recreate the subject as a new Principal; the API keys are credentials of a removed identity.
	std::map<std::string, ApiKey> removedKeys;
	for (auto it = m_apiKeys.begin(); it != m_apiKeys.end();)
	{
		if (it->second.principalId == principalId)
		{
			removedKeys.emplace(it->first, it->second);
			it = m_apiKeys.erase(it);
		}
		else
			++it;
	}
	const auto previous = found->second;
	auto tombstone = std::make_shared<AuthorizationPrincipal>(*previous);
	Json::Value tombstonePolicy;
	tombstonePolicy["status"] = "tombstoned";
	tombstonePolicy["execution_user"] = "";
	tombstonePolicy["roles"] = Json::Value(Json::arrayValue);
	tombstone->updatePolicy(tombstonePolicy);
	m_principals[principalId] = std::move(tombstone);
	try
	{
		saveLocked();
	}
	catch (...)
	{
		m_principals[principalId] = previous;
		for (const auto &[keyId, key] : removedKeys)
			m_apiKeys.emplace(keyId, key);
		throw;
	}
	Application::removePrincipalWorkspaces(principalId);
	LOG_INF << fname << "tombstoned principal <" << principalId << "> and revoked its <" << removedKeys.size()
			<< "> API key(s)";
}

void AuthorizationStore::updateRole(const std::string &role, const Json::Value &permissions)
{
	const static char fname[] = "AuthorizationStore::updateRole() ";
	if (!isValidRoleName(role))
		throw std::invalid_argument("role name must be 1-128 characters using only letters, digits, '_' or '-'");
	const auto parsed = readStringSet(permissions, "role permissions");
	validateRolePermissions(parsed);
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	requireWritablePolicyLocked();
	mergeDiskPolicyLocked();
	auto found = m_roles.find(role);
	const bool existed = found != m_roles.end();
	if (existed && role == m_firstAdminRole)
	{
		// Emptying or stripping the first-administrator role below the ability to repair the policy
		// locks every administrator out of the cluster; the delete path refuses it for the same reason.
		for (const char *permission : {PERMISSION_KEY_role_update, PERMISSION_KEY_principal_update})
		{
			if (parsed.count(permission) == 0)
				throw AuthorizationException(std::string("the first-administrator role must keep the <") + permission +
											 "> permission; assign another administrator before reducing it");
		}
	}
	std::set<std::string> previous;
	if (existed)
		previous = std::move(found->second);
	m_roles[role] = parsed;
	try
	{
		saveLocked();
	}
	catch (...)
	{
		if (existed)
			m_roles[role] = std::move(previous);
		else
			m_roles.erase(role);
		throw;
	}
	LOG_INF << fname << (existed ? "updated" : "created") << " role <" << role
			<< "> permissions: " << JSON::dump(JSON::toJsonArray(parsed));
}

void AuthorizationStore::deleteRole(const std::string &role)
{
	const static char fname[] = "AuthorizationStore::deleteRole() ";
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	if (role == m_firstAdminRole)
		throw AuthorizationException("the first-administrator role cannot be deleted");
	requireWritablePolicyLocked();
	mergeDiskPolicyLocked();
	auto found = m_roles.find(role);
	if (found == m_roles.end())
		throw NotFoundException("role not found");
	for (const auto &principal : m_principals)
		if (principal.second->roles().count(role) != 0)
			throw AuthorizationException("role is still bound to a principal");
	auto previous = std::move(found->second);
	m_roles.erase(found);
	try
	{
		saveLocked();
	}
	catch (...)
	{
		m_roles[role] = std::move(previous);
		throw;
	}
	LOG_INF << fname << "deleted role <" << role << ">";
}

void AuthorizationStore::save() const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	saveLocked();
}

Json::Value AuthorizationStore::issueApiKey(const std::string &principalId)
{
	const static char fname[] = "AuthorizationStore::issueApiKey() ";
	if (principalId == SYSTEM_PRINCIPAL_ID)
		throw AuthorizationException("API keys are not issued for the App Mesh system principal; sign requests with a "
									 "user or service principal's key");
	if (principalId == ANONYMOUS_PRINCIPAL_ID)
		throw AuthorizationException(
			"API keys are not issued for the anonymous principal; anonymous requests authenticate without a key");
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	requireWritablePolicyLocked();
	mergeDiskPolicyLocked();
	auto found = m_principals.find(principalId);
	if (found == m_principals.end() || !found->second->active())
		throw NotFoundException("active principal not found");
	std::size_t owned = 0;
	for (const auto &entry : m_apiKeys)
		if (entry.second.principalId == principalId)
			++owned;
	if (owned >= MAX_API_KEYS_PER_PRINCIPAL)
		throw AuthorizationException("principal already holds the maximum of " + std::to_string(MAX_API_KEYS_PER_PRINCIPAL) +
									 " API keys; revoke one first");

	ApiKey key;
	key.principalId = principalId;
	key.secret = generatePassword(48, true, true, true, true);
	key.createdAt =
		std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
	do
	{
		key.keyId = "ak-" + generatePassword(12, true, false, true, false);
	} while (m_apiKeys.count(key.keyId) != 0);
	m_apiKeys[key.keyId] = key;
	try
	{
		saveLocked();
	}
	catch (...)
	{
		m_apiKeys.erase(key.keyId);
		throw;
	}
	LOG_INF << fname << "issued API key <" << key.keyId << "> for principal <" << principalId << ">";

	// The secret is returned exactly once; apiKeysJson never includes it.
	Json::Value result;
	result["key_id"] = key.keyId;
	result["principal"] = key.principalId;
	result["secret"] = key.secret;
	result["created_at"] = key.createdAt;
	return result;
}

Json::Value AuthorizationStore::apiKeysJson(const std::string &principalId, bool all) const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	Json::Value list(Json::arrayValue);
	for (const auto &entry : m_apiKeys)
	{
		if (!all && entry.second.principalId != principalId)
			continue;
		Json::Value item;
		item["key_id"] = entry.first;
		item["principal"] = entry.second.principalId;
		item["created_at"] = entry.second.createdAt;
		list.append(std::move(item));
	}
	return list;
}

bool AuthorizationStore::deleteApiKey(const std::string &keyId, const std::string &requestingPrincipalId, bool manageAll)
{
	const static char fname[] = "AuthorizationStore::deleteApiKey() ";
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	requireWritablePolicyLocked();
	mergeDiskPolicyLocked();
	auto found = m_apiKeys.find(keyId);
	if (found == m_apiKeys.end())
		return false;
	if (!manageAll && found->second.principalId != requestingPrincipalId)
		throw AuthorizationException("an API key can only be revoked by its owner or with the " +
									 std::string(PERMISSION_KEY_principal_update) + " permission");
	auto removed = std::move(found->second);
	m_apiKeys.erase(found);
	try
	{
		saveLocked();
	}
	catch (...)
	{
		m_apiKeys[keyId] = std::move(removed);
		throw;
	}
	LOG_INF << fname << "revoked API key <" << keyId << "> at the request of <" << requestingPrincipalId << ">";
	return true;
}

bool AuthorizationStore::apiKeySecret(const std::string &keyId, std::string &principalId, std::string &secret) const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	auto found = m_apiKeys.find(keyId);
	if (found == m_apiKeys.end())
		return false;
	// The key's validity is bound to its owner's status: disabling the principal revokes its keys
	// (verification fails closed) without the delete-level cascade, and a dangling owner never signs.
	auto owner = m_principals.find(found->second.principalId);
	if (owner == m_principals.end() || !owner->second->active())
		return false;
	principalId = found->second.principalId;
	secret = found->second.secret;
	return true;
}

Json::Value AuthorizationStore::replicationSnapshotJson() const
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	PolicyData current;
	current.provisioningMode = m_provisioningMode;
	current.firstAdminRole = m_firstAdminRole;
	current.firstAdminSubject = m_firstAdminSubject;
	current.firstAdminEnrolled = m_firstAdminEnrolled;
	current.roles = m_roles;
	current.principals = m_principals;
	current.apiKeys = m_apiKeys;
	return policyToJson(current);
}

bool AuthorizationStore::applyReplicatedPolicy(const Json::Value &root)
{
	const static char fname[] = "AuthorizationStore::applyReplicatedPolicy() ";
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	const auto incoming = parsePolicy(root, ApiKeySecretEncoding::Plaintext);

	// Single-writer replication: the owner snapshot wins over follower-local auto-provisioned
	// records; it carries only scalar policy state, so serialized equality is a sound change test.
	PolicyData current;
	current.provisioningMode = m_provisioningMode;
	current.firstAdminRole = m_firstAdminRole;
	current.firstAdminSubject = m_firstAdminSubject;
	current.firstAdminEnrolled = m_firstAdminEnrolled;
	current.roles = m_roles;
	current.principals = m_principals;
	current.apiKeys = m_apiKeys;

	if (JSON::dump(policyToJson(incoming)) == JSON::dump(policyToJson(current)))
		return false;
	commitPolicyLocked(incoming);
	try
	{
		saveLocked();
	}
	catch (...)
	{
		commitPolicyLocked(current);
		try
		{
			saveLocked();
		}
		catch (const std::exception &rollbackError)
		{
			LOG_ERR << fname << "failed to restore the previous authorization cache after a persistence failure: "
					<< rollbackError.what();
		}
		throw;
	}
	LOG_INF << fname << "applied replicated policy: " << incoming.principals.size() << " principals, "
			<< incoming.roles.size() << " roles";
	return true;
}

void AuthorizationStore::validateReplicatedPolicy(const Json::Value &root) const
{
	parsePolicy(root, ApiKeySecretEncoding::Plaintext);
}

const std::string &AuthorizationStore::systemPrincipalId() { return SYSTEM_PRINCIPAL_ID; }

const std::string &AuthorizationStore::anonymousPrincipalId() { return ANONYMOUS_PRINCIPAL_ID; }

bool AuthorizationStore::migrateLegacyAdministratorPolicy(Json::Value &root)
{
	if (!root.isObject() || !root.isMember("Authorization") || !root["Authorization"].isObject())
		return false;
	auto &authorization = root["Authorization"];
	if (authorization.get("first_admin_role", "appmesh-admin").asString() != "appmesh-admin" ||
		!authorization.isMember("roles") || !authorization["roles"].isObject() ||
		!authorization["roles"].isMember("appmesh-admin"))
		return false;
	auto permissions = readStringSet(authorization["roles"]["appmesh-admin"], "role permissions");
	for (const char *required : {PERMISSION_KEY_app_manage_all, PERMISSION_KEY_role_update, PERMISSION_KEY_principal_update})
		if (permissions.count(required) == 0)
			return false;
	bool changed = false;
	for (const char *permission : {PERMISSION_KEY_namespace_set, PERMISSION_KEY_policy_view, PERMISSION_KEY_policy_set})
		changed = permissions.insert(permission).second || changed;
	if (changed)
		authorization["roles"]["appmesh-admin"] = JSON::toJsonArray(permissions);
	return changed;
}

AuthorizationStore::PolicyData AuthorizationStore::parsePolicy(const Json::Value &root, ApiKeySecretEncoding encoding)
{
	if (!root.isMember("Authorization") || !root["Authorization"].isObject())
		throw std::invalid_argument("authorization.yaml must contain an Authorization object");
	const auto &authorization = root["Authorization"];
	PolicyData data;
	data.provisioningMode = GET_JSON_STR_VALUE(authorization, "provisioning");
	if (data.provisioningMode.empty())
		data.provisioningMode = "explicit-or-minimal";
	if (data.provisioningMode != "explicit" && data.provisioningMode != "explicit-or-minimal")
		throw std::invalid_argument("Authorization.provisioning must be explicit or explicit-or-minimal");
	data.firstAdminRole = GET_JSON_STR_VALUE(authorization, "first_admin_role");
	if (data.firstAdminRole.empty())
		data.firstAdminRole = GET_JSON_STR_VALUE(authorization, "bootstrap_admin_role");
	if (data.firstAdminRole.empty())
		data.firstAdminRole = "appmesh-admin";
	data.firstAdminSubject = GET_JSON_STR_VALUE(authorization, "first_admin_subject");
	if (data.firstAdminSubject.empty())
		data.firstAdminSubject = DEFAULT_FIRST_ADMIN_SUBJECT;
	data.firstAdminEnrolled = GET_JSON_BOOL_VALUE(authorization, "first_admin_enrolled");

	if (authorization.isMember("roles"))
	{
		if (!authorization["roles"].isObject())
			throw std::invalid_argument("Authorization.roles must be an object");
		for (const auto &role : authorization["roles"].getMemberNames())
		{
			auto permissions = readStringSet(authorization["roles"][role], "role permissions");
			validateRolePermissions(permissions);
			data.roles[role] = std::move(permissions);
		}
	}
	if (data.roles.count(data.firstAdminRole) == 0)
		throw std::invalid_argument("first_admin_role is not defined in Authorization.roles");

	if (authorization.isMember("principals"))
	{
		if (!authorization["principals"].isObject())
			throw std::invalid_argument("Authorization.principals must be an object");
		for (const auto &principalId : authorization["principals"].getMemberNames())
		{
			const auto &definition = authorization["principals"][principalId];
			const auto kind = parseKind(GET_JSON_STR_VALUE(definition, "kind"));
			const auto issuer = GET_JSON_STR_VALUE(definition, "issuer");
			const auto subject = GET_JSON_STR_VALUE(definition, "subject");
			if (kind != Principal::Kind::System && principalId != Principal::stableId(issuer, subject))
				throw std::invalid_argument("OIDC principal key '" + principalId +
											"' must equal the stable (issuer, subject) identifier '" +
											Principal::stableId(issuer, subject) +
											"'; re-key principals in Authorization.principals after an issuer URL change");
			auto principal = std::make_shared<AuthorizationPrincipal>(principalId, kind, issuer, subject);
			principal->updatePolicy(definition);
			for (const auto &role : principal->roles())
				if (data.roles.count(role) == 0)
					throw std::invalid_argument("principal references an undefined role: " + role);
			data.principals[principalId] = std::move(principal);
		}
	}
	if (data.principals.count(SYSTEM_PRINCIPAL_ID) == 0)
		data.principals[SYSTEM_PRINCIPAL_ID] = std::make_shared<AuthorizationPrincipal>(
			SYSTEM_PRINCIPAL_ID, Principal::Kind::System, "appmesh-internal", "appmesh");

	if (authorization.isMember("api_keys"))
	{
		if (!authorization["api_keys"].isObject())
			throw std::invalid_argument("Authorization.api_keys must be an object");
		for (const auto &keyId : authorization["api_keys"].getMemberNames())
		{
			const auto &definition = authorization["api_keys"][keyId];
			const auto principalId = GET_JSON_STR_VALUE(definition, "principal");
			std::string secret;
			if (encoding == ApiKeySecretEncoding::Plaintext)
			{
				// Wire snapshot: the owner sends the usable secret because followers must verify
				// request HMACs; saveLocked() encrypts it under this node's key.
				secret = GET_JSON_STR_VALUE(definition, "secret");
			}
			else
			{
				// Locally persisted policy: only ciphertext bound to this node's key is accepted.
				try
				{
					secret = readStoredSecret(keyId, GET_JSON_STR_VALUE(definition, "secret"));
				}
				catch (const std::exception &)
				{
					LOG_WAR << "AuthorizationStore::parsePolicy() dropped request-signing API key <" << keyId
							<< ">: the stored secret is not a readable encrypted secret; restore the "
							   "SecretProtector master key or reissue the key";
					continue;
				}
			}
			// Dangling keys (principal removed by an external policy edit) are dropped with a
			// warning instead of failing the whole policy load.
			if (principalId.empty() || secret.empty() || data.principals.count(principalId) == 0)
			{
				LOG_WAR << "AuthorizationStore::parsePolicy() dropped request-signing API key <" << keyId
						<< ">: principal is missing or the secret is empty";
				continue;
			}
			ApiKey key{keyId, principalId, std::move(secret), GET_JSON_INT64_VALUE(definition, "created_at")};
			data.apiKeys[keyId] = std::move(key);
		}
	}
	return data;
}

Json::Value AuthorizationStore::policyToJson(const PolicyData &data)
{
	Json::Value authorization;
	authorization["provisioning"] = data.provisioningMode;
	authorization["first_admin_role"] = data.firstAdminRole;
	authorization["first_admin_subject"] = data.firstAdminSubject;
	authorization["first_admin_enrolled"] = data.firstAdminEnrolled;
	Json::Value roles(Json::objectValue);
	for (const auto &[role, permissions] : data.roles)
		roles[role] = JSON::toJsonArray(permissions);
	authorization["roles"] = roles;
	Json::Value principals(Json::objectValue);
	for (const auto &[id, principal] : data.principals)
		principals[id] = principal->asJson();
	authorization["principals"] = principals;
	Json::Value apiKeys(Json::objectValue);
	for (const auto &[keyId, key] : data.apiKeys)
	{
		Json::Value entry;
		entry["principal"] = key.principalId;
		entry["secret"] = key.secret;
		entry["created_at"] = key.createdAt;
		apiKeys[keyId] = std::move(entry);
	}
	authorization["api_keys"] = std::move(apiKeys);
	Json::Value root;
	root["Authorization"] = std::move(authorization);
	return root;
}

void AuthorizationStore::commitPolicyLocked(const PolicyData &data)
{
	m_provisioningMode = data.provisioningMode;
	m_firstAdminRole = data.firstAdminRole;
	m_firstAdminSubject = data.firstAdminSubject;
	m_firstAdminEnrolled = data.firstAdminEnrolled;
	m_roles = data.roles;
	m_principals = data.principals;
	m_apiKeys = data.apiKeys;
}

void AuthorizationStore::requireWritablePolicyLocked() const
{
	if (m_replicaMode)
		throw AuthorizationException(
			"this node replicates the owner's authorization policy; apply the change on the owner node");
}

void AuthorizationStore::load(const Json::Value &root)
{
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	commitPolicyLocked(parsePolicy(root, ApiKeySecretEncoding::Protected));
}

void AuthorizationStore::initializeFirstAdminEnrollment()
{
	const static char fname[] = "AuthorizationStore::initializeFirstAdminEnrollment() ";
	std::lock_guard<std::recursive_mutex> snapshotGuard(ReplicationSnapshot::mutex());
	std::lock_guard guard(m_mutex);
	const auto authMode = Utility::getenv(AUTH_MODE_ENV, BUILTIN_AUTH_MODE);
	if (authMode != BUILTIN_AUTH_MODE && authMode != EXTERNAL_AUTH_MODE)
		throw std::invalid_argument(std::string(AUTH_MODE_ENV) + " must be builtin or external");
	m_builtinAuthentication = authMode == BUILTIN_AUTH_MODE;

	const auto legacyProofPath = SecretProtector::secretsFilePath("first-admin-enrollment-token");
	if (Utility::isFileExist(legacyProofPath))
		Utility::removeFile(legacyProofPath);

	const auto authRole = resolveAuthRole();
	// A replica must never mint a local first-admin into its cache, so the role misconfiguration
	// (standalone/owner on a replicating node) stays inert.
	m_firstAdminEnrollmentEnabled =
		authMode == BUILTIN_AUTH_MODE && (authRole == "standalone" || authRole == "owner") && !m_replicaMode;

	if (!m_replicaMode)
		mergeDiskPolicyLocked();
	const bool inferredEnrollment = hasFirstAdminLocked();
	if (inferredEnrollment && !m_firstAdminEnrolled)
	{
		// Migration safety: a previously provisioned administrator permanently closes the one-time
		// enrollment window even if the old file lacks the durable marker.
		m_firstAdminEnrolled = true;
		if (!m_replicaMode)
			saveLocked();
	}
	if (!m_firstAdminEnrollmentEnabled || m_firstAdminEnrolled)
		return;

	LOG_INF << fname << "first-admin enrollment is available only to the packaged administrator from loopback";
}

bool AuthorizationStore::hasFirstAdminLocked() const
{
	for (const auto &[id, principal] : m_principals)
	{
		if (id != SYSTEM_PRINCIPAL_ID && principal->roles().count(m_firstAdminRole) != 0)
			return true;
	}
	return false;
}

void AuthorizationStore::validateRoles(const std::set<std::string> &roles) const
{
	for (const auto &role : roles)
		if (m_roles.count(role) == 0)
			throw std::invalid_argument("principal references an undefined role: " + role);
}

std::size_t AuthorizationStore::activeFirstAdminCountLocked() const
{
	std::size_t count = 0;
	for (const auto &[id, principal] : m_principals)
	{
		if (id != SYSTEM_PRINCIPAL_ID && principal->active() && principal->roles().count(m_firstAdminRole) != 0)
			++count;
	}
	return count;
}

void AuthorizationStore::mergeDiskPolicyLocked()
{
	const static char fname[] = "AuthorizationStore::mergeDiskPolicyLocked() ";
	try
	{
		const auto file = Utility::getConfigFilePath(APPMESH_AUTHORIZATION_CONFIG_FILE);
		if (!Utility::isFileExist(file))
			return;
		const auto root = Utility::yamlToJson(YAML::LoadFile(file));
		if (!root.isMember("Authorization") || !root["Authorization"].isObject())
			return;
		const auto &authorization = root["Authorization"];

		// Deleted roles/principals were removed from disk by the deleting call's saveLocked(), so
		// disk-only entries are external additions and are adopted; in-memory entries keep their state.
		if (authorization.isMember("roles") && authorization["roles"].isObject())
		{
			for (const auto &role : authorization["roles"].getMemberNames())
			{
				if (m_roles.count(role) == 0)
				{
					auto permissions = readStringSet(authorization["roles"][role], "role permissions");
					validateRolePermissions(permissions);
					m_roles[role] = std::move(permissions);
					LOG_INF << fname << "adopted on-disk role <" << role << ">";
				}
			}
		}
		if (authorization.isMember("principals") && authorization["principals"].isObject())
		{
			for (const auto &principalId : authorization["principals"].getMemberNames())
			{
				if (m_principals.count(principalId) != 0)
					continue;
				const auto &definition = authorization["principals"][principalId];
				const auto kind = parseKind(GET_JSON_STR_VALUE(definition, "kind"));
				const auto issuer = GET_JSON_STR_VALUE(definition, "issuer");
				const auto subject = GET_JSON_STR_VALUE(definition, "subject");
				if (kind != Principal::Kind::System && principalId != Principal::stableId(issuer, subject))
					throw std::invalid_argument("OIDC principal key must equal the stable (issuer, subject) identifier");
				auto principal = std::make_shared<AuthorizationPrincipal>(principalId, kind, issuer, subject);
				principal->updatePolicy(definition);
				validateRoles(principal->roles());
				m_principals[principalId] = std::move(principal);
				LOG_INF << fname << "adopted on-disk principal binding <" << principalId << ">";
			}
		}
		// Same rule for request-signing keys: entries added on disk by an external writer are
		// adopted; in-memory state (and revocations) wins.
		if (authorization.isMember("api_keys") && authorization["api_keys"].isObject())
		{
			for (const auto &keyId : authorization["api_keys"].getMemberNames())
			{
				if (m_apiKeys.count(keyId) != 0)
					continue;
				const auto &definition = authorization["api_keys"][keyId];
				const auto principalId = GET_JSON_STR_VALUE(definition, "principal");
				std::string secret;
				try
				{
					secret = readStoredSecret(keyId, GET_JSON_STR_VALUE(definition, "secret"));
				}
				catch (const std::exception &)
				{
					LOG_WAR << fname << "stored secret of on-disk API key <" << keyId
							<< "> is not a readable encrypted secret; not adopted";
					continue;
				}
				if (principalId.empty() || secret.empty() || m_principals.count(principalId) == 0)
					continue;
				ApiKey key{keyId, principalId, std::move(secret), GET_JSON_INT64_VALUE(definition, "created_at")};
				m_apiKeys[keyId] = std::move(key);
				LOG_INF << fname << "adopted on-disk API key <" << keyId << ">";
			}
		}
	}
	catch (const std::exception &e)
	{
		// The policy file may be concurrently replaced by an external writer; never break
		// authentication or a policy update over a transient read.
		LOG_WAR << fname << "could not merge the on-disk authorization policy: " << e.what();
	}
}

void AuthorizationStore::saveLocked() const
{
	Json::Value authorization;
	authorization["provisioning"] = m_provisioningMode;
	authorization["first_admin_role"] = m_firstAdminRole;
	authorization["first_admin_subject"] = m_firstAdminSubject;
	authorization["first_admin_enrolled"] = m_firstAdminEnrolled;
	authorization["roles"] = rolesJson();
	Json::Value principals = principalsJson();
	// Boot-seeded from REST.AnonymousRoles; runtime state, never policy.
	principals.removeMember(ANONYMOUS_PRINCIPAL_ID);
	authorization["principals"] = std::move(principals);
	Json::Value apiKeys(Json::objectValue);
	for (const auto &[keyId, key] : m_apiKeys)
	{
		Json::Value entry;
		entry["principal"] = key.principalId;
		// At rest: encrypted with this node's key. The replication wire snapshot carries the
		// plaintext secret for follower-side HMAC; the follower re-encrypts it when persisting.
		entry["secret"] = SecretProtector::instance().protect(key.secret, apiKeySecretContext(keyId));
		entry["created_at"] = key.createdAt;
		apiKeys[keyId] = std::move(entry);
	}
	authorization["api_keys"] = std::move(apiKeys);
	Json::Value root;
	root["Authorization"] = std::move(authorization);

	// A replica persists only its synced snapshot cache; the node-local authorization.yaml keeps
	// its own (packaged) content untouched.
	const auto path =
		m_replicaMode ? m_replicaCacheFile : Utility::getConfigFilePath(APPMESH_AUTHORIZATION_CONFIG_FILE, true);
	if (m_replicaMode)
		// The image ships no work/config/; only the non-replica branch creates it.
		Utility::createDirectory(fs::path(path).parent_path().string());
	Utility::writeFileAtomic(path, Utility::jsonToYaml(root), 0600, "authorization configuration");
}

Principal::Kind AuthorizationStore::parseKind(const std::string &kind)
{
	if (kind == "user")
		return Principal::Kind::User;
	if (kind == "service")
		return Principal::Kind::Service;
	if (kind == "system")
		return Principal::Kind::System;
	throw std::invalid_argument("principal kind must be user, service, or system");
}

#include "../../src/common/Utility.h"
#include "../../src/common/json.h"
#include "../../src/daemon/Configuration.h"
#include "../../src/daemon/security/AuthorizationStore.h"
#include "../../src/daemon/security/Principal.h"
#include "../../src/daemon/security/Security.h"
#include <catch.hpp>
#include <cstdlib>
#include <fstream>
#include <string>

namespace
{
	// AuthorizationStore persists under the test binary's home tree (build/); SecretProtector needs an installed Configuration - both mirror the daemon's boot wiring.
	struct ConfigGuard
	{
		ConfigGuard() { Configuration::instance(std::make_shared<Configuration>()); }
		~ConfigGuard() { Configuration::instance(std::make_shared<Configuration>()); }
	};

	constexpr const char *ISSUER = "https://issuer.example";
	constexpr const char *SUBJECT = "subject-store-test";

	Json::Value policyRoot(const std::string &principalId)
	{
		Json::Value root;
		root["Authorization"]["roles"]["appmesh-admin"] = Json::Value(Json::arrayValue);
		Json::Value principal;
		principal["kind"] = "user";
		principal["issuer"] = ISSUER;
		principal["subject"] = SUBJECT;
		root["Authorization"]["principals"][principalId] = principal;
		return root;
	}

	std::string readFile(const std::string &path)
	{
		std::ifstream in(path, std::ios::binary);
		REQUIRE(in);
		return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
	}

	// Follower boot fidelity: replication comes from the env at init() and loads the follower-local replica cache; the guard restores env and removes the cache on exit.
	class ReplicaBoot
	{
	public:
		explicit ReplicaBoot(const std::string &cacheContent)
			: m_hadFrom(std::getenv("APPMESH_AUTH_REPLICATION_FROM") != nullptr),
			  m_hadRole(std::getenv("APPMESH_AUTH_ROLE") != nullptr)
		{
			if (m_hadFrom)
				m_from = std::getenv("APPMESH_AUTH_REPLICATION_FROM");
			if (m_hadRole)
				m_role = std::getenv("APPMESH_AUTH_ROLE");
			setenv("APPMESH_AUTH_REPLICATION_FROM", "https://appmesh-master:6063", 1);
			setenv("APPMESH_AUTH_ROLE", "follower", 1);
			m_cacheFile = Utility::getWorkConfigFilePath("replica-policy.yaml");
			Utility::createDirectory(fs::path(m_cacheFile).parent_path().string());
			std::ofstream out(m_cacheFile, std::ios::binary | std::ios::trunc);
			REQUIRE(out);
			out << cacheContent;
		}
		~ReplicaBoot()
		{
			m_hadFrom ? setenv("APPMESH_AUTH_REPLICATION_FROM", m_from.c_str(), 1)
					  : unsetenv("APPMESH_AUTH_REPLICATION_FROM");
			m_hadRole ? setenv("APPMESH_AUTH_ROLE", m_role.c_str(), 1) : unsetenv("APPMESH_AUTH_ROLE");
			Utility::removeFile(m_cacheFile);
		}
		ReplicaBoot(const ReplicaBoot &) = delete;
		ReplicaBoot &operator=(const ReplicaBoot &) = delete;

	private:
		std::string m_from;
		std::string m_role;
		bool m_hadFrom;
		bool m_hadRole;
		std::string m_cacheFile;
	};
}

TEST_CASE("API keys are bound to their owner's principal status", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto principalId = Principal::stableId(ISSUER, SUBJECT);
	REQUIRE(store.applyReplicatedPolicy(policyRoot(principalId)));

	const auto issued = store.issueApiKey(principalId);
	const auto keyId = issued["key_id"].asString();
	REQUIRE_FALSE(keyId.empty());
	std::string owner, secret;
	REQUIRE(store.apiKeySecret(keyId, owner, secret));
	REQUIRE(owner == principalId);
	REQUIRE_FALSE(secret.empty());

	SECTION("disabling the owner revokes the key: verification fails closed")
	{
		Json::Value disabled;
		disabled["status"] = "disabled";
		store.updatePrincipal(principalId, disabled);
		REQUIRE_FALSE(store.apiKeySecret(keyId, owner, secret));
		// Reviving the owner restores the same key material.
		Json::Value active;
		active["status"] = "active";
		store.updatePrincipal(principalId, active);
		REQUIRE(store.apiKeySecret(keyId, owner, secret));
		REQUIRE(secret == issued["secret"].asString());
	}

	SECTION("revoking deletes the key outright")
	{
		REQUIRE(store.deleteApiKey(keyId, principalId, false));
		REQUIRE_FALSE(store.apiKeySecret(keyId, owner, secret));
	}
}

TEST_CASE("a replicated policy hot-applies to permission checks without a restart", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto principalId = Principal::stableId(ISSUER, SUBJECT);

	// Follower boot without a replica cache: the packaged policy defines roles but no principal binding, like the shipped authorization.yaml.
	Json::Value boot = policyRoot(principalId);
	boot["Authorization"].removeMember("principals");
	REQUIRE(store.applyReplicatedPolicy(boot));

	// First forwarded request ahead of the pull: the principal resolves to a role-less in-memory shadow.
	const Principal verified(ISSUER, SUBJECT, Principal::Kind::User);
	const auto shadow = store.resolve(verified);
	REQUIRE(shadow->roles().empty());
	REQUIRE(store.permissions(principalId).empty());

	// The owner snapshot lands; the very next request must see the binding.
	Json::Value snapshot = policyRoot(principalId);
	Json::Value permissions(Json::arrayValue);
	permissions.append("host-resource-view");
	snapshot["Authorization"]["roles"]["appmesh-admin"] = permissions;
	snapshot["Authorization"]["principals"][principalId]["roles"] = Json::Value(Json::arrayValue);
	snapshot["Authorization"]["principals"][principalId]["roles"].append("appmesh-admin");
	REQUIRE(store.applyReplicatedPolicy(snapshot));
	const auto granted = store.permissions(principalId);
	REQUIRE(granted.count("host-resource-view") == 1);

	// Re-applying an identical snapshot is a no-op change test.
	REQUIRE_FALSE(store.applyReplicatedPolicy(snapshot));
}

// Live follower shape: boot from a pre-enrollment replica cache, the owner enrolls a new principal, the next pull applies it - no restart, no prior resolve of the principal on this node.
TEST_CASE("a follower boot snapshot hot-applies a newly enrolled principal", "[security][authorization][replica]")
{
	ConfigGuard guard;

	// Boot fidelity: replica mode comes from the env at init(), the cache file is the follower-local replica-policy.yaml, and the auth role is follower.
	const char *fromEnv = std::getenv("APPMESH_AUTH_REPLICATION_FROM");
	const char *roleEnv = std::getenv("APPMESH_AUTH_ROLE");
	setenv("APPMESH_AUTH_REPLICATION_FROM", "https://appmesh-master:6063", 1);
	setenv("APPMESH_AUTH_ROLE", "follower", 1);
	const auto cacheFile = Utility::getWorkConfigFilePath("replica-policy.yaml");
	const auto adminId = Principal::stableId(ISSUER, SUBJECT);
	const auto writeBootCache = [&cacheFile]()
	{
		// Pre-enrollment boot snapshot: roles defined, no admin principal bound.
		Json::Value boot;
		boot["Authorization"]["provisioning"] = "explicit-or-minimal";
		boot["Authorization"]["first_admin_role"] = "appmesh-admin";
		boot["Authorization"]["first_admin_enrolled"] = false;
		boot["Authorization"]["roles"]["appmesh-admin"] = Json::Value(Json::arrayValue);
		boot["Authorization"]["roles"]["appmesh-viewer"] = Json::Value(Json::arrayValue);
		boot["Authorization"]["principals"]["system:appmesh"]["kind"] = "system";
		boot["Authorization"]["principals"]["system:appmesh"]["issuer"] = "appmesh-internal";
		boot["Authorization"]["principals"]["system:appmesh"]["subject"] = "appmesh";
		Utility::createDirectory(fs::path(cacheFile).parent_path().string());
		std::ofstream out(cacheFile, std::ios::binary | std::ios::trunc);
		REQUIRE(out);
		out << Utility::jsonToYaml(boot);
	};
	writeBootCache();
	{
		AuthorizationStore store;
		store.init();
		// The boot state: the admin is absent (a check for it fails closed).
		REQUIRE_THROWS_AS(store.get(adminId), NotFoundException);
		REQUIRE_THROWS_AS(store.permissions(adminId), NotFoundException);

		// The owner snapshot lands with the freshly enrolled admin; the next request authenticates and checks without any prior resolve on the follower.
		Json::Value snapshot;
		snapshot["Authorization"]["provisioning"] = "explicit-or-minimal";
		snapshot["Authorization"]["first_admin_role"] = "appmesh-admin";
		snapshot["Authorization"]["first_admin_enrolled"] = true;
		snapshot["Authorization"]["roles"]["appmesh-admin"] = Json::Value(Json::arrayValue);
		snapshot["Authorization"]["roles"]["appmesh-admin"].append("host-resource-view");
		snapshot["Authorization"]["roles"]["appmesh-admin"].append("host-forward");
		snapshot["Authorization"]["roles"]["appmesh-viewer"] = Json::Value(Json::arrayValue);
		snapshot["Authorization"]["principals"]["system:appmesh"]["kind"] = "system";
		snapshot["Authorization"]["principals"]["system:appmesh"]["issuer"] = "appmesh-internal";
		snapshot["Authorization"]["principals"]["system:appmesh"]["subject"] = "appmesh";
		snapshot["Authorization"]["principals"][adminId]["kind"] = "user";
		snapshot["Authorization"]["principals"][adminId]["issuer"] = ISSUER;
		snapshot["Authorization"]["principals"][adminId]["subject"] = SUBJECT;
		snapshot["Authorization"]["principals"][adminId]["roles"] = Json::Value(Json::arrayValue);
		snapshot["Authorization"]["principals"][adminId]["roles"].append("appmesh-admin");
		REQUIRE(store.applyReplicatedPolicy(snapshot));

		const auto granted = store.permissions(adminId);
		REQUIRE(granted.count("host-resource-view") == 1);
		REQUIRE(granted.count("host-forward") == 1);

		// Follow-up authentications of the same request flow resolve the principal afterwards without clobbering the binding.
		const Principal verified(ISSUER, SUBJECT, Principal::Kind::User);
		store.resolve(verified);
		REQUIRE(store.permissions(adminId).count("host-resource-view") == 1);
	}

	{
		// Pre-resolve variant: a 403'd request created the role-less shadow ahead of the pull (notifyPolicyMiss path); the pull must replace it.
		// block 1's replica save overwrote the boot cache
		writeBootCache();
		AuthorizationStore store;
		store.init();
		const Principal verified(ISSUER, SUBJECT, Principal::Kind::User);
		REQUIRE(store.resolve(verified)->roles().empty());

		Json::Value snapshot;
		snapshot["Authorization"]["provisioning"] = "explicit-or-minimal";
		snapshot["Authorization"]["first_admin_role"] = "appmesh-admin";
		snapshot["Authorization"]["first_admin_enrolled"] = true;
		snapshot["Authorization"]["roles"]["appmesh-admin"] = Json::Value(Json::arrayValue);
		snapshot["Authorization"]["roles"]["appmesh-admin"].append("host-resource-view");
		snapshot["Authorization"]["roles"]["appmesh-viewer"] = Json::Value(Json::arrayValue);
		snapshot["Authorization"]["principals"]["system:appmesh"]["kind"] = "system";
		snapshot["Authorization"]["principals"]["system:appmesh"]["issuer"] = "appmesh-internal";
		snapshot["Authorization"]["principals"]["system:appmesh"]["subject"] = "appmesh";
		snapshot["Authorization"]["principals"][adminId]["kind"] = "user";
		snapshot["Authorization"]["principals"][adminId]["issuer"] = ISSUER;
		snapshot["Authorization"]["principals"][adminId]["subject"] = SUBJECT;
		snapshot["Authorization"]["principals"][adminId]["roles"] = Json::Value(Json::arrayValue);
		snapshot["Authorization"]["principals"][adminId]["roles"].append("appmesh-admin");
		REQUIRE(store.applyReplicatedPolicy(snapshot));
		REQUIRE(store.permissions(adminId).count("host-resource-view") == 1);
	}

	fromEnv == nullptr ? unsetenv("APPMESH_AUTH_REPLICATION_FROM") : setenv("APPMESH_AUTH_REPLICATION_FROM", fromEnv, 1);
	roleEnv == nullptr ? unsetenv("APPMESH_AUTH_ROLE") : setenv("APPMESH_AUTH_ROLE", roleEnv, 1);
	Utility::removeFile(cacheFile);
}

TEST_CASE("API keys are never issued for the system principal", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	REQUIRE_THROWS_AS(store.issueApiKey(AuthorizationStore::systemPrincipalId()), AuthorizationException);
}

// The REST run_task gate for the system workflow App admits callers holding the packaged runner role or the workflow-admin permission; pin that both resolve through the same store lookups the gate performs and stay distinct.
TEST_CASE("app-view-all resolves as a superset of app-view", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto viewerId = Principal::stableId(ISSUER, "subject-plain-viewer");
	const auto monitorId = Principal::stableId(ISSUER, "subject-cluster-monitor");

	Json::Value root;
	root["Authorization"]["roles"]["appmesh-admin"] = Json::Value(Json::arrayValue);
	root["Authorization"]["roles"]["plain-viewer"] = Json::Value(Json::arrayValue);
	root["Authorization"]["roles"]["plain-viewer"].append("app-view");
	root["Authorization"]["roles"]["cluster-monitor"] = Json::Value(Json::arrayValue);
	root["Authorization"]["roles"]["cluster-monitor"].append("app-view-all");
	for (const auto &binding : std::vector<std::pair<const char *, const char *>>{
			 {"subject-plain-viewer", "plain-viewer"}, {"subject-cluster-monitor", "cluster-monitor"}})
	{
		Json::Value principal;
		principal["kind"] = "user";
		principal["issuer"] = ISSUER;
		principal["subject"] = binding.first;
		principal["roles"] = Json::Value(Json::arrayValue);
		principal["roles"].append(binding.second);
		root["Authorization"]["principals"][Principal::stableId(ISSUER, binding.first)] = principal;
	}
	REQUIRE(store.applyReplicatedPolicy(root));

	REQUIRE(store.permissions(viewerId).count("app-view") == 1);
	REQUIRE(store.permissions(viewerId).count("app-view-all") == 0);
	// The cluster-wide grant keeps the owner-filtered list route available.
	REQUIRE(store.permissions(monitorId).count("app-view") == 1);
	REQUIRE(store.permissions(monitorId).count("app-view-all") == 1);

	REQUIRE(store.applyReplicatedPolicy(policyRoot(Principal::stableId(ISSUER, SUBJECT))));
}

TEST_CASE("workflow gate roles resolve through the policy store", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto runnerId = Principal::stableId(ISSUER, "subject-wf-runner");
	const auto adminId = Principal::stableId(ISSUER, "subject-wf-admin");

	Json::Value root;
	root["Authorization"]["roles"]["appmesh-workflow-runner"] = Json::Value(Json::arrayValue);
	root["Authorization"]["roles"]["appmesh-workflow-runner"].append("app-reg");
	root["Authorization"]["roles"]["appmesh-workflow-runner"].append("app-run-task");
	root["Authorization"]["roles"]["appmesh-admin"] = Json::Value(Json::arrayValue);
	root["Authorization"]["roles"]["appmesh-admin"].append("workflow-admin");
	struct Binding
	{
		const char *subject;
		const char *role;
	};
	for (const auto &binding :
		 std::vector<Binding>{{"subject-wf-runner", "appmesh-workflow-runner"}, {"subject-wf-admin", "appmesh-admin"}})
	{
		const auto principalId = Principal::stableId(ISSUER, binding.subject);
		Json::Value principal;
		principal["kind"] = "user";
		principal["issuer"] = ISSUER;
		principal["subject"] = binding.subject;
		principal["roles"] = Json::Value(Json::arrayValue);
		principal["roles"].append(binding.role);
		root["Authorization"]["principals"][principalId] = principal;
	}
	REQUIRE(store.applyReplicatedPolicy(root));

	const auto runner = store.get(runnerId);
	REQUIRE(runner->roles().count("appmesh-workflow-runner") == 1);
	const auto runnerPermissions = store.permissions(runnerId);
	REQUIRE(runnerPermissions.count("app-run-task") == 1);
	REQUIRE(runnerPermissions.count("workflow-admin") == 0);

	// Admin: workflow-admin surfaces through the flattened permission set only.
	const auto admin = store.get(adminId);
	REQUIRE(admin->roles().count("appmesh-workflow-runner") == 0);
	REQUIRE(store.permissions(adminId).count("workflow-admin") == 1);

	// A principal absent from the policy throws on both lookups; the gate reads that as "no workflow role" and keeps the owner/EDIT requirement.
	REQUIRE_THROWS(store.get(Principal::stableId(ISSUER, "subject-unknown")));
	REQUIRE_THROWS(store.permissions(Principal::stableId(ISSUER, "subject-unknown")));

	// The store persists under the build tree and later test cases re-apply policyRoot() expecting that base: restore it.
	REQUIRE(store.applyReplicatedPolicy(policyRoot(Principal::stableId(ISSUER, SUBJECT))));
}

TEST_CASE("api key secrets are encrypted at rest and plaintext on the wire", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto principalId = Principal::stableId(ISSUER, SUBJECT);
	REQUIRE(store.applyReplicatedPolicy(policyRoot(principalId)));
	const auto issued = store.issueApiKey(principalId);
	const auto keyId = issued["key_id"].asString();
	const auto plaintext = issued["secret"].asString();

	SECTION("the replication snapshot is the plaintext wire format")
	{
		const auto snapshot = store.replicationSnapshotJson();
		REQUIRE(snapshot["Authorization"]["api_keys"][keyId]["secret"].asString() == plaintext);
	}

	SECTION("the persisted file encrypts the secret at rest")
	{
		store.save();
		const auto path = Utility::getConfigFilePath(APPMESH_AUTHORIZATION_CONFIG_FILE, true);
		const auto onDisk = readFile(path);
		REQUIRE(onDisk.find(plaintext) == std::string::npos);
		REQUIRE(onDisk.find("sp1:") != std::string::npos);
	}

	SECTION("a plaintext secret in the persisted policy is dropped at boot")
	{
		// Plaintext is the wire format; at rest only ciphertext bound to this node's key is accepted, so an unencrypted credential on disk is not adopted.
		Json::Value root = policyRoot(principalId);
		Json::Value entry;
		entry["principal"] = principalId;
		entry["secret"] = "plaintext-secret";
		entry["created_at"] = 1700000000;
		root["Authorization"]["api_keys"]["ak-plain"] = entry;
		ReplicaBoot boot(Utility::jsonToYaml(root));
		AuthorizationStore booted;
		booted.init();
		std::string owner, secret;
		REQUIRE_FALSE(booted.apiKeySecret("ak-plain", owner, secret));
		REQUIRE(booted.get(principalId)->id() == principalId);
	}

	SECTION("an undecryptable stored secret drops that key only")
	{
		Json::Value root = policyRoot(principalId);
		Json::Value entry;
		entry["principal"] = principalId;
		// valid prefix, truncated payload
		entry["secret"] = "sp1:AAAA";
		entry["created_at"] = 1700000000;
		root["Authorization"]["api_keys"]["ak-broken"] = entry;
		ReplicaBoot boot(Utility::jsonToYaml(root));
		AuthorizationStore booted;
		booted.init();
		std::string owner, secret;
		REQUIRE_FALSE(booted.apiKeySecret("ak-broken", owner, secret));
		REQUIRE(booted.get(principalId)->id() == principalId);
	}
}

// Regression: a follower read every wire secret as a corrupted at-rest value - the key was dropped and the pull warned on every cycle.
TEST_CASE("API keys replicate to a follower with a usable secret", "[security][authorization][replica]")
{
	ConfigGuard guard;
	const auto principalId = Principal::stableId(ISSUER, SUBJECT);

	AuthorizationStore owner;
	REQUIRE(owner.applyReplicatedPolicy(policyRoot(principalId)));
	const auto issued = owner.issueApiKey(principalId);
	const auto keyId = issued["key_id"].asString();
	const auto plaintext = issued["secret"].asString();
	const auto snapshot = owner.replicationSnapshotJson();
	REQUIRE(snapshot["Authorization"]["api_keys"][keyId]["secret"].asString() == plaintext);

	std::string cachedText;
	{
		// Boot before the key existed, like a follower that pulls the change.
		ReplicaBoot boot(Utility::jsonToYaml(policyRoot(principalId)));
		AuthorizationStore follower;
		follower.init();

		REQUIRE(follower.applyReplicatedPolicy(snapshot));
		std::string ownerId, secret;
		REQUIRE(follower.apiKeySecret(keyId, ownerId, secret));
		REQUIRE(ownerId == principalId);
		REQUIRE(secret == plaintext);

		// The next identical pull is a no-op: no rewrite, no repeated warning.
		REQUIRE_FALSE(follower.applyReplicatedPolicy(snapshot));

		// The follower re-encrypts the wire secret under its own node key.
		cachedText = readFile(Utility::getWorkConfigFilePath("replica-policy.yaml"));
		REQUIRE(cachedText.find(plaintext) == std::string::npos);
		REQUIRE(cachedText.find("sp1:") != std::string::npos);
	}

	{
		// A restart loads the encrypted replica cache and still verifies the key.
		ReplicaBoot boot(cachedText);
		AuthorizationStore restarted;
		restarted.init();
		std::string ownerId, secret;
		REQUIRE(restarted.apiKeySecret(keyId, ownerId, secret));
		REQUIRE(secret == plaintext);
	}
}

TEST_CASE("A principal sandbox mode overrides the node default and replicates", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto principalId = Principal::stableId(ISSUER, SUBJECT);
	REQUIRE(store.applyReplicatedPolicy(policyRoot(principalId)));
	REQUIRE(store.get(principalId)->sandboxMode().empty());

	SECTION("setting, keeping and clearing the override")
	{
		Json::Value strict;
		strict["sandbox"]["mode"] = "strict";
		store.updatePrincipal(principalId, strict);
		REQUIRE(store.get(principalId)->sandboxMode() == "strict");
		REQUIRE(store.principalsJson()[principalId]["sandbox"]["mode"].asString() == "strict");

		// An update that does not mention the sandbox leaves the override alone.
		Json::Value displayName;
		displayName["display_name"] = "Alice";
		store.updatePrincipal(principalId, displayName);
		REQUIRE(store.get(principalId)->sandboxMode() == "strict");

		Json::Value inherit;
		inherit["sandbox"]["mode"] = "";
		store.updatePrincipal(principalId, inherit);
		REQUIRE(store.get(principalId)->sandboxMode().empty());
		REQUIRE_FALSE(store.principalsJson()[principalId].isMember("sandbox"));
	}

	SECTION("an unknown mode or shape is rejected and changes nothing")
	{
		Json::Value unknown;
		unknown["sandbox"]["mode"] = "enforce";
		REQUIRE_THROWS_AS(store.updatePrincipal(principalId, unknown), std::invalid_argument);

		Json::Value notAnObject;
		notAnObject["sandbox"] = "strict";
		REQUIRE_THROWS_AS(store.updatePrincipal(principalId, notAnObject), std::invalid_argument);
		REQUIRE(store.get(principalId)->sandboxMode().empty());
	}

	SECTION("the replication snapshot carries the mode to a follower")
	{
		Json::Value write;
		write["sandbox"]["mode"] = "write";
		store.updatePrincipal(principalId, write);

		AuthorizationStore follower;
		REQUIRE(follower.applyReplicatedPolicy(store.replicationSnapshotJson()));
		REQUIRE(follower.get(principalId)->sandboxMode() == "write");
	}
}

// The catalog is a fixed definition, not whatever roles happen to grant: an entry no role grants would vanish from the list endpoint and could not be granted again.
TEST_CASE("the permission catalog is independent of role grants", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto adminId = Principal::stableId(ISSUER, "subject-packaged-admin");

	Json::Value empty = policyRoot(adminId);
	empty["Authorization"]["principals"][adminId]["subject"] = "subject-packaged-admin";
	empty["Authorization"]["principals"][adminId]["roles"] = Json::Value(Json::arrayValue);
	store.applyReplicatedPolicy(empty);
	REQUIRE(store.allPermissions().size() == 35);

	// The packaged policy uses only known identifiers and the admin role grants the complete catalog (Authentication.md states the same 35-permission count).
	Json::Value policy =
		Utility::yamlToJson(YAML::LoadFile(std::string(APPMESH_SOURCE_ROOT) + "src/daemon/security/authorization.yaml"));
	Json::Value admin;
	admin["kind"] = "user";
	admin["issuer"] = ISSUER;
	admin["subject"] = "subject-packaged-admin";
	admin["roles"] = Json::Value(Json::arrayValue);
	admin["roles"].append("appmesh-admin");
	policy["Authorization"]["principals"][adminId] = admin;
	store.applyReplicatedPolicy(policy);
	const auto catalog = store.allPermissions();
	REQUIRE(catalog.size() == 35);
	REQUIRE(catalog.count("app-run-async-output") == 0);
	REQUIRE(catalog.count("workflow-secret") == 0);
	REQUIRE(store.permissions(adminId) == catalog);

	store.applyReplicatedPolicy(policyRoot(Principal::stableId(ISSUER, SUBJECT)));
}

// Unknown permission identifiers grant nothing and must fail at every entry point, including policy load and replication, so typos cannot spread.
TEST_CASE("unknown permission identifiers are rejected", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto principalId = Principal::stableId(ISSUER, SUBJECT);

	Json::Value root = policyRoot(principalId);
	root["Authorization"]["roles"]["appmesh-admin"].append("app-typo");
	REQUIRE_THROWS_AS(store.applyReplicatedPolicy(root), std::invalid_argument);

	Json::Value permissions(Json::arrayValue);
	permissions.append("app-typo");
	REQUIRE_THROWS_AS(store.updateRole("custom-role", permissions), std::invalid_argument);
}

TEST_CASE("legacy built-in administrator upgrade is explicit and does not expand custom roles", "[security][authorization]")
{
	Json::Value root = policyRoot(Principal::stableId(ISSUER, SUBJECT));
	for (const char *permission :
		 {PERMISSION_KEY_app_manage_all, PERMISSION_KEY_role_update, PERMISSION_KEY_principal_update})
		root["Authorization"]["roles"]["appmesh-admin"].append(permission);
	REQUIRE(AuthorizationStore::migrateLegacyAdministratorPolicy(root));
	const auto &upgraded = root["Authorization"]["roles"]["appmesh-admin"];
	std::set<std::string> permissions;
	for (const auto &permission : upgraded)
		permissions.insert(permission.asString());
	REQUIRE(permissions.count(PERMISSION_KEY_namespace_set) == 1);
	REQUIRE(permissions.count(PERMISSION_KEY_policy_view) == 1);
	REQUIRE(permissions.count(PERMISSION_KEY_policy_set) == 1);
	REQUIRE_FALSE(AuthorizationStore::migrateLegacyAdministratorPolicy(root));

	Json::Value custom = root;
	custom["Authorization"]["first_admin_role"] = "custom-admin";
	custom["Authorization"]["roles"]["custom-admin"] = custom["Authorization"]["roles"]["appmesh-admin"];
	custom["Authorization"]["roles"].removeMember("appmesh-admin");
	REQUIRE_FALSE(AuthorizationStore::migrateLegacyAdministratorPolicy(custom));
	Json::Value reduced = policyRoot(Principal::stableId(ISSUER, SUBJECT));
	reduced["Authorization"]["roles"]["appmesh-admin"].append(PERMISSION_KEY_app_manage_all);
	REQUIRE_FALSE(AuthorizationStore::migrateLegacyAdministratorPolicy(reduced));
}

TEST_CASE("anonymous access seeds system:anonymous from REST.AnonymousRoles without persisting it",
		  "[security][authorization]")
{
	ConfigGuard guard;

	const char *roleEnv = std::getenv("APPMESH_AUTH_ROLE");
	const char *fromEnv = std::getenv("APPMESH_AUTH_REPLICATION_FROM");
	unsetenv("APPMESH_AUTH_REPLICATION_FROM");
	setenv("APPMESH_AUTH_ROLE", "standalone", 1);

	const auto policyFile = Utility::getWorkConfigFilePath(APPMESH_AUTHORIZATION_CONFIG_FILE);
	const auto writePolicyFile = [&policyFile](const bool withAnonymous = false)
	{
		Json::Value root;
		root["Authorization"]["provisioning"] = "explicit-or-minimal";
		root["Authorization"]["first_admin_role"] = "appmesh-admin";
		root["Authorization"]["roles"]["appmesh-admin"] = Json::Value(Json::arrayValue);
		root["Authorization"]["roles"]["appmesh-viewer"] = Json::Value(Json::arrayValue);
		root["Authorization"]["roles"]["appmesh-viewer"].append("app-view");
		root["Authorization"]["principals"]["system:appmesh"]["kind"] = "system";
		root["Authorization"]["principals"]["system:appmesh"]["issuer"] = "appmesh-internal";
		root["Authorization"]["principals"]["system:appmesh"]["subject"] = "appmesh";
		if (withAnonymous)
		{
			root["Authorization"]["principals"]["system:anonymous"]["kind"] = "system";
			root["Authorization"]["principals"]["system:anonymous"]["issuer"] = "appmesh-internal";
			root["Authorization"]["principals"]["system:anonymous"]["subject"] = "anonymous";
			root["Authorization"]["principals"]["system:anonymous"]["roles"].append("appmesh-admin");
		}
		Utility::createDirectory(fs::path(policyFile).parent_path().string());
		std::ofstream out(policyFile, std::ios::binary | std::ios::trunc);
		REQUIRE(out);
		out << Utility::jsonToYaml(root);
	};
	writePolicyFile();

	const auto anonymousId = AuthorizationStore::anonymousPrincipalId();
	const auto bootWithAnonymousRole = [](const char *role)
	{
		Json::Value boot;
		boot["REST"]["AnonymousRoles"] = Json::Value(Json::arrayValue);
		boot["REST"]["AnonymousRoles"][0] = role;
		Configuration::instance(Configuration::FromJson(boot));
	};

	SECTION("non-empty roles seed the principal, resolve permissions, and stay off disk")
	{
		bootWithAnonymousRole("appmesh-viewer");
		AuthorizationStore store;
		store.init();
		const auto anonymous = store.get(anonymousId);
		REQUIRE(anonymous->kind() == Principal::Kind::System);
		REQUIRE(anonymous->roles().count("appmesh-viewer") == 1);
		REQUIRE(store.permissions(anonymousId).count("app-view") == 1);
		REQUIRE(readFile(policyFile).find(anonymousId) == std::string::npos);
	}

	SECTION("empty roles leave no anonymous principal")
	{
		Configuration::instance(std::make_shared<Configuration>());
		AuthorizationStore store;
		store.init();
		REQUIRE_THROWS_AS(store.get(anonymousId), NotFoundException);
		REQUIRE(readFile(policyFile).find(anonymousId) == std::string::npos);
	}

	SECTION("a policy save during anonymous mode leaves no disk copy")
	{
		bootWithAnonymousRole("appmesh-viewer");
		AuthorizationStore store;
		store.init();
		Json::Value permissions(Json::arrayValue);
		permissions.append("app-view");
		store.updateRole("appmesh-viewer", permissions);
		REQUIRE(readFile(policyFile).find(anonymousId) == std::string::npos);
	}

	SECTION("a stale disk copy is dropped on boot")
	{
		writePolicyFile(true);
		Configuration::instance(std::make_shared<Configuration>());
		AuthorizationStore store;
		store.init();
		REQUIRE_THROWS_AS(store.get(anonymousId), NotFoundException);
	}

	SECTION("an unknown role fails the boot")
	{
		bootWithAnonymousRole("appmesh-no-such-role");
		AuthorizationStore store;
		REQUIRE_THROWS_AS(store.init(), std::invalid_argument);
	}

	SECTION("a follower node refuses anonymous access")
	{
		setenv("APPMESH_AUTH_ROLE", "follower", 1);
		bootWithAnonymousRole("appmesh-viewer");
		AuthorizationStore store;
		REQUIRE_THROWS_AS(store.init(), std::invalid_argument);
	}

	roleEnv == nullptr ? unsetenv("APPMESH_AUTH_ROLE") : setenv("APPMESH_AUTH_ROLE", roleEnv, 1);
	fromEnv == nullptr ? unsetenv("APPMESH_AUTH_REPLICATION_FROM") : setenv("APPMESH_AUTH_REPLICATION_FROM", fromEnv, 1);
	Utility::removeFile(policyFile);
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("the anonymous principal is read-only through the authorization API", "[security][authorization]")
{
	ConfigGuard guard;
	AuthorizationStore store;
	const auto anonymousId = AuthorizationStore::anonymousPrincipalId();
	REQUIRE_THROWS_AS(store.updatePrincipal(anonymousId, Json::Value(Json::objectValue)), AuthorizationException);
	REQUIRE_THROWS_AS(store.deletePrincipal(anonymousId), AuthorizationException);
	REQUIRE_THROWS_AS(store.issueApiKey(anonymousId), AuthorizationException);
}

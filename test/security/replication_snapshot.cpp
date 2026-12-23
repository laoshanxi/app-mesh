#include "../../src/common/Utility.h"
#include "../../src/common/json.h"
#include "../../src/daemon/Configuration.h"
#include "../../src/daemon/security/Security.h"
#include "../../src/daemon/security/AuthorizationStore.h"
#include "../../src/daemon/security/ReplicationSnapshot.h"
#include "../../src/daemon/security/TenancyStore.h"

#include <catch.hpp>
#include <cstdlib>
#include <boost/filesystem.hpp>
#include <fstream>
#include <string>

namespace
{
	class EnvGuard
	{
	public:
		EnvGuard(const char *name, const char *value) : m_name(name), m_hadValue(std::getenv(name) != nullptr)
		{
			if (m_hadValue)
				m_value = std::getenv(name);
			setenv(name, value, 1);
		}
		~EnvGuard()
		{
			m_hadValue ? setenv(m_name.c_str(), m_value.c_str(), 1) : unsetenv(m_name.c_str());
		}
	private:
		std::string m_name;
		std::string m_value;
		bool m_hadValue;
	};

	class FileBackup
	{
	public:
		explicit FileBackup(std::string path) : m_path(std::move(path)), m_backup(m_path + ".test-backup")
		{
			boost::system::error_code error;
			m_existed = boost::filesystem::is_regular_file(m_path);
			if (m_existed)
			{
				boost::filesystem::remove(m_backup, error);
				boost::filesystem::rename(m_path, m_backup, error);
				REQUIRE_FALSE(error);
			}
			else
			{
				boost::filesystem::remove_all(m_path, error);
			}
		}
		~FileBackup()
		{
			boost::system::error_code error;
			boost::filesystem::remove_all(m_path, error);
			if (m_existed)
				boost::filesystem::rename(m_backup, m_path, error);
		}
		const std::string &path() const { return m_path; }
	private:
		std::string m_path;
		std::string m_backup;
		bool m_existed = false;
	};

	nlohmann::json authorizationPolicy()
	{
		nlohmann::json root;
		root["Authorization"]["provisioning"] = "explicit-or-minimal";
		root["Authorization"]["first_admin_role"] = "appmesh-admin";
		root["Authorization"]["roles"]["appmesh-admin"].push_back("host-resource-view");
		root["Authorization"]["principals"]["system:appmesh"]["kind"] = "system";
		root["Authorization"]["principals"]["system:appmesh"]["issuer"] = "appmesh-internal";
		root["Authorization"]["principals"]["system:appmesh"]["subject"] = "appmesh";
		root["Authorization"]["principals"]["system:appmesh"]["status"] = "active";
		return root;
	}

	nlohmann::json tenancyPolicy(std::uint64_t revision)
	{
		nlohmann::json root;
		root["apiVersion"] = "appmesh.io/v1";
		root["revision"] = static_cast<std::uint64_t>(revision);
		root["namespaces"]["team-a"]["description"] = "Team A";
		root["namespaces"]["team-a"]["created_at"] = "2026-01-01T00:00:00Z";
		root["namespaces"]["team-a"]["uid"] = "namespace-generation-a";
		root["roles"] = nlohmann::json::object();
		root["bindings"] = nlohmann::json::array();
		root["groups"] = nlohmann::json::object();
		return root;
	}
	bool roleHas(const AuthorizationStore &store, const char *permission)
	{
		const auto roles = store.rolesJson();
		for (const auto &entry : roles["appmesh-admin"])
			if (entry.get<std::string>() == permission)
				return true;
		return false;
	}
}

TEST_CASE("coordinated replication validates capabilities and applies both stores", "[security][replication]")
{
	Configuration::instance(std::make_shared<Configuration>());
	auto &tenancy = TenancyStore::instance();
	tenancy.initialize();
	AuthorizationStore owner;
	REQUIRE(owner.applyReplicatedPolicy(authorizationPolicy()));
	auto snapshot = ReplicationSnapshot::capture(owner, tenancy);
	REQUIRE(snapshot["snapshot_version"].get<std::int64_t>() == ReplicationSnapshot::VERSION);
	REQUIRE(snapshot["owner_revision"] == snapshot["Tenancy"]["revision"]);
	REQUIRE(snapshot["content_hash"].get<std::string>() == ReplicationSnapshot::contentHash(snapshot));

	snapshot["Tenancy"] = tenancyPolicy(tenancy.revision() + 1);
	snapshot["owner_revision"] = snapshot["Tenancy"]["revision"];
	snapshot["Authorization"]["roles"]["appmesh-admin"].push_back("label-view");
	snapshot["content_hash"] = ReplicationSnapshot::contentHash(snapshot);
	AuthorizationStore follower;
	REQUIRE(follower.applyReplicatedPolicy(authorizationPolicy()));
	REQUIRE(ReplicationSnapshot::apply(follower, tenancy, snapshot));
	REQUIRE(tenancy.namespaceJson("team-a")["uid"].get<std::string>() == "namespace-generation-a");
	INFO(JSON::dump(follower.rolesJson()));
	REQUIRE(roleHas(follower, "label-view"));

	const auto revision = tenancy.revision();
	auto tampered = snapshot;
	tampered["Authorization"]["roles"]["appmesh-admin"].push_back("config-view");
	REQUIRE_THROWS_AS(ReplicationSnapshot::apply(follower, tenancy, tampered), std::invalid_argument);
	REQUIRE(tenancy.revision() == revision);
	auto future = snapshot;
	future["snapshot_version"] = 99;
	REQUIRE_THROWS_AS(ReplicationSnapshot::apply(follower, tenancy, future), std::invalid_argument);
	REQUIRE(tenancy.revision() == revision);
}

TEST_CASE("legacy owner without tenancy retracts cached custom namespaces", "[security][replication]")
{
	Configuration::instance(std::make_shared<Configuration>());
	auto &tenancy = TenancyStore::instance();
	auto initial = tenancyPolicy(tenancy.revision() + 1);
	REQUIRE(tenancy.applyReplicatedSnapshot(initial));
	REQUIRE(tenancy.namespaceExists("team-a"));
	AuthorizationStore follower;
	REQUIRE(follower.applyReplicatedPolicy(authorizationPolicy()));
	const auto legacy = follower.replicationSnapshotJson();
	REQUIRE(ReplicationSnapshot::apply(follower, tenancy, legacy));
	REQUIRE_FALSE(tenancy.namespaceExists("team-a"));
	REQUIRE(tenancy.namespaceExists("default"));
	REQUIRE(tenancy.namespaceExists("system"));
}

TEST_CASE("authorization persistence failure rolls back joint replication", "[security][replication]")
{
	Configuration::instance(std::make_shared<Configuration>());
	auto &tenancy = TenancyStore::instance();
	AuthorizationStore follower;
	REQUIRE(follower.applyReplicatedPolicy(authorizationPolicy()));
	const auto previousTenancy = tenancy.replicationSnapshotJson();
	auto incoming = ReplicationSnapshot::capture(follower, tenancy);
	incoming["Tenancy"] = tenancyPolicy(tenancy.revision() + 1);
	incoming["owner_revision"] = incoming["Tenancy"]["revision"];
	incoming["Authorization"]["roles"]["appmesh-admin"].push_back("label-set");
	incoming["content_hash"] = ReplicationSnapshot::contentHash(incoming);

	FileBackup blocker(Utility::getConfigFilePath("authorization.yaml", true));
	Utility::createDirectory(blocker.path());
	REQUIRE_THROWS(ReplicationSnapshot::apply(follower, tenancy, incoming));
	REQUIRE(JSON::dump(tenancy.replicationSnapshotJson()) == JSON::dump(previousTenancy));
	REQUIRE(!roleHas(follower, "label-set"));
	{
		boost::system::error_code error;
		boost::filesystem::remove_all(blocker.path(), error);
	}
	incoming["Tenancy"]["revision"] = static_cast<std::uint64_t>(tenancy.revision() + 1);
	incoming["owner_revision"] = incoming["Tenancy"]["revision"];
	incoming["content_hash"] = ReplicationSnapshot::contentHash(incoming);
	REQUIRE(ReplicationSnapshot::apply(follower, tenancy, incoming));
	REQUIRE(roleHas(follower, "label-set"));
}

TEST_CASE("manual read-only follower loads tenancy file and replica workload gate opens after sync", "[security][replication]")
{
	const auto previousSingleton = TenancyStore::instance().replicationSnapshotJson();
	EnvGuard source("APPMESH_AUTH_REPLICATION_FROM", "");
	EnvGuard role("APPMESH_AUTH_ROLE", "follower");
	FileBackup tenancyFile(Utility::getConfigFilePath("tenancy.yaml", true));
	{
		std::ofstream out(tenancyFile.path(), std::ios::binary | std::ios::trunc);
		REQUIRE(out);
		out << Utility::jsonToYaml(tenancyPolicy(7));
	}
	TenancyStore manual;
	manual.initialize();
	REQUIRE(manual.isReplicaMode());
	REQUIRE(manual.namespaceExists("team-a"));
	REQUIRE(manual.namespaceWorkloadsAllowed("team-a"));
	REQUIRE_THROWS_AS(manual.requireWritable(), AuthorizationException);
	REQUIRE(manual.namespaceJson("team-a")["uid"].get<std::string>() == "namespace-generation-a");

	Utility::removeFile(Utility::getWorkConfigFilePath("replica-tenancy.yaml"));
	setenv("APPMESH_AUTH_REPLICATION_FROM", "https://owner.example", 1);
	TenancyStore replica;
	replica.initialize();
	REQUIRE_FALSE(replica.namespaceWorkloadsAllowed("team-a"));
	REQUIRE(replica.applyReplicatedSnapshot(tenancyPolicy(8)));
	REQUIRE(replica.namespaceWorkloadsAllowed("team-a"));
	const auto firstUid = replica.namespaceJson("team-a")["uid"].get<std::string>();
	auto recreated = tenancyPolicy(9);
	recreated["namespaces"]["team-a"]["uid"] = "namespace-generation-b";
	REQUIRE(replica.applyReplicatedSnapshot(recreated));
	REQUIRE(replica.namespaceJson("team-a")["uid"].get<std::string>() != firstUid);
	Utility::removeFile(Utility::getWorkConfigFilePath("replica-tenancy.yaml"));
	setenv("APPMESH_AUTH_REPLICATION_FROM", "", 1);
	setenv("APPMESH_AUTH_ROLE", "", 1);
	TenancyStore::instance().restoreReplicatedSnapshot(previousSingleton);
}

TEST_CASE("fresh installs seed deterministic built-ins so the first sync converges", "[security][replication]")
{
	// Regression: defaultData() used to stamp the built-in namespaces with the
	// install's wall-clock time, so two fresh installs derived different uid and
	// content, and a new follower rejected the owner's revision-0 first snapshot
	// as a revision fork instead of converging.
	EnvGuard source("APPMESH_AUTH_REPLICATION_FROM", "");
	EnvGuard role("APPMESH_AUTH_ROLE", "");
	FileBackup tenancyFile(Utility::getConfigFilePath("tenancy.yaml", true));
	FileBackup replicaFile(Utility::getConfigFilePath("replica-tenancy.yaml", true));

	TenancyStore owner;
	owner.initialize();
	TenancyStore follower;
	follower.initialize();
	const auto ownerSnapshot = owner.replicationSnapshotJson();
	REQUIRE(JSON::dump(follower.replicationSnapshotJson()) == JSON::dump(ownerSnapshot));
	REQUIRE(owner.namespaceJson("default")["created_at"].get<std::string>() == "1970-01-01T00:00:00Z");
	REQUIRE(owner.namespaceJson("system")["created_at"].get<std::string>() == "1970-01-01T00:00:00Z");
	// Identical revision-0 content is a no-op, never a conflict.
	REQUIRE_FALSE(follower.applyReplicatedSnapshot(ownerSnapshot));
}

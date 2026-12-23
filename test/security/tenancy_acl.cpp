// test/security/tenancy_acl.cpp
// Tenancy policy store invariants and the resource-level authorization decision
// order: validation before commit, deny > owner > allow, and legacy share bits
// confined to the default namespace.
#include "../../src/common/Utility.h"
#include "../../src/common/json.h"
#include "../../src/daemon/security/AuthorizationEngine.h"
#include "../../src/daemon/security/Security.h"
#include "../../src/daemon/security/TenancyStore.h"
#include <atomic>
#include <catch.hpp>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>

namespace
{
	using Engine = AuthorizationEngine;

	constexpr const char *API_VERSION = "appmesh.io/v1";

	void removeTenancyFiles()
	{
		Utility::removeFile(Utility::getWorkConfigFilePath("tenancy.yaml"));
		Utility::removeFile(Utility::getWorkConfigFilePath("replica-tenancy.yaml"));
	}

	std::string readFile(const std::string &path)
	{
		std::ifstream in(path, std::ios::binary);
		REQUIRE(in);
		return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
	}

	nlohmann::json makePolicy(std::uint64_t revision)
	{
		nlohmann::json root= nlohmann::json::object();
		root["apiVersion"] = API_VERSION;
		root["revision"] = static_cast<std::uint64_t>(revision);
		const nlohmann::json labels= nlohmann::json::object();
		root["namespaces"] = nlohmann::json::object();
		for (const auto &name : {"default", "team-a", "team-b"})
		{
			nlohmann::json def= nlohmann::json::object();
			def["description"] = std::string("Namespace ") + name;
			def["labels"] = labels;
			def["created_at"] = "2026-01-01T00:00:00Z";
			root["namespaces"][name] = def;
		}
		root["roles"] = nlohmann::json::object();
		root["bindings"] = nlohmann::json::array();
		root["groups"] = nlohmann::json::object();
		return root;
	}

	nlohmann::json makeRule(const std::vector<std::string> &resources, const std::vector<std::string> &actions,
						 const std::vector<std::string> &resourceNames = {})
	{
		nlohmann::json rule= nlohmann::json::object();
		nlohmann::json resourceArray= nlohmann::json::array();
		for (const auto &resource : resources)
			resourceArray.push_back(resource);
		nlohmann::json actionArray= nlohmann::json::array();
		for (const auto &action : actions)
			actionArray.push_back(action);
		rule["resources"] = std::move(resourceArray);
		rule["actions"] = std::move(actionArray);
		if (!resourceNames.empty())
		{
			nlohmann::json nameArray= nlohmann::json::array();
			for (const auto &name : resourceNames)
				nameArray.push_back(name);
			rule["resourceNames"] = std::move(nameArray);
		}
		return rule;
	}

	nlohmann::json makeSubjects(std::initializer_list<nlohmann::json> entries)
	{
		nlohmann::json result= nlohmann::json::array();
		for (const auto &entry : entries)
			result.push_back(entry);
		return result;
	}

	nlohmann::json makeSubject(const char *kind, const char *name)
	{
		nlohmann::json subject= nlohmann::json::object();
		subject["kind"] = kind;
		subject["name"] = name;
		return subject;
	}

	nlohmann::json makeRoleBinding(const char *id, const char *ns, const char *effect, const char *role,
								const nlohmann::json &subjects, const std::vector<std::string> &resourceNames = {})
	{
		nlohmann::json binding= nlohmann::json::object();
		binding["id"] = id;
		binding["namespace"] = ns;
		binding["effect"] = effect;
		binding["role"] = role;
		binding["subjects"] = subjects;
		if (!resourceNames.empty())
		{
			nlohmann::json names= nlohmann::json::array();
			for (const auto &name : resourceNames)
				names.push_back(name);
			binding["resourceNames"] = std::move(names);
		}
		return binding;
	}

	nlohmann::json makeInlineBinding(const char *id, const char *ns, const char *effect,
								  const std::vector<std::string> &resources, const std::vector<std::string> &actions,
								  const nlohmann::json &subjects, const std::vector<std::string> &resourceNames = {})
	{
		nlohmann::json binding = makeRoleBinding(id, ns, effect, "", subjects, resourceNames);
		binding.erase("role");
		nlohmann::json resourceArray= nlohmann::json::array();
		for (const auto &resource : resources)
			resourceArray.push_back(resource);
		nlohmann::json actionArray= nlohmann::json::array();
		for (const auto &action : actions)
			actionArray.push_back(action);
		binding["resources"] = std::move(resourceArray);
		binding["actions"] = std::move(actionArray);
		return binding;
	}

	void setEnvVar(const char *name, const std::string &value)
	{
#if defined(_WIN32)
		_putenv_s(name, value.c_str());
#else
		setenv(name, value.c_str(), 1);
#endif
	}

	void unsetEnvVar(const char *name)
	{
#if defined(_WIN32)
		_putenv_s(name, "");
#else
		unsetenv(name);
#endif
	}

	/// Restores the replication environment on scope exit and re-initializes the
	/// store so a failed assertion cannot leave the singleton in replica mode.
	class ReplicaModeGuard
	{
	public:
		ReplicaModeGuard()
		{
			const char *from = std::getenv("APPMESH_AUTH_REPLICATION_FROM");
			const char *role = std::getenv("APPMESH_AUTH_ROLE");
			m_hadFrom = from != nullptr;
			m_hadRole = role != nullptr;
			if (m_hadFrom)
				m_from = from;
			if (m_hadRole)
				m_role = role;
			m_cacheFile = Utility::getWorkConfigFilePath("replica-tenancy.yaml");
			Utility::removeFile(m_cacheFile);
			setEnvVar("APPMESH_AUTH_REPLICATION_FROM", "https://appmesh-master:6063");
			setEnvVar("APPMESH_AUTH_ROLE", "follower");
			TenancyStore::instance().initialize();
		}
		~ReplicaModeGuard()
		{
			try
			{
				m_hadFrom ? setEnvVar("APPMESH_AUTH_REPLICATION_FROM", m_from)
						  : unsetEnvVar("APPMESH_AUTH_REPLICATION_FROM");
				m_hadRole ? setEnvVar("APPMESH_AUTH_ROLE", m_role) : unsetEnvVar("APPMESH_AUTH_ROLE");
				Utility::removeFile(m_cacheFile);
				TenancyStore::instance().initialize();
			}
			catch (...)
			{
			}
		}
		ReplicaModeGuard(const ReplicaModeGuard &) = delete;
		ReplicaModeGuard &operator=(const ReplicaModeGuard &) = delete;

	private:
		std::string m_from;
		std::string m_role;
		std::string m_cacheFile;
		bool m_hadFrom = false;
		bool m_hadRole = false;
	};

	Engine::Request appsRequest(const std::string &principal, const std::string &action, const std::string &ns,
								const std::string &resourceName, const std::string &owner, int legacyPermission,
								const Engine::SubjectContext &context)
	{
		Engine::Request request;
		request.principalId = principal;
		request.action = action;
		request.resourceType = "apps";
		request.namespaceName = ns;
		request.resourceName = resourceName;
		request.ownerPrincipalId = owner;
		request.legacyPermission = legacyPermission;
		request.context = &context;
		return request;
	}

	bool hasAction(const nlohmann::json &array, const std::string &action)
	{
		for (const auto &entry : array)
			if (entry.get<std::string>() == action)
				return true;
		return false;
	}
} // namespace

TEST_CASE("TenancyStore initializes built-in namespaces and persists mutations", "[security][tenancy]")
{
	removeTenancyFiles();
	auto &store = TenancyStore::instance();
	store.initialize();
	REQUIRE(store.namespaceExists("default"));
	const auto defaultNamespace = store.namespaceJson("default");
	REQUIRE(defaultNamespace["name"].get<std::string>() == "default");
	REQUIRE_FALSE(defaultNamespace["description"].get<std::string>().empty());
	REQUIRE(defaultNamespace["labels"].is_object());
	REQUIRE_FALSE(defaultNamespace["created_at"].get<std::string>().empty());
	// No mutation yet: the file is created lazily.
	REQUIRE_FALSE(Utility::isFileExist(Utility::getConfigFilePath("tenancy.yaml", true)));

	const auto base = store.revision();
	const auto policy = makePolicy(base + 1);
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.revision() == base + 1);
	REQUIRE_FALSE(store.applyReplicatedSnapshot(policy));

	nlohmann::json team;
	team["name"] = "team-c";
	team["description"] = "Team C";
	team["labels"]["tier"] = "gold";
	store.createNamespace(team);
	REQUIRE(store.revision() == base + 2);
	REQUIRE(store.namespaceExists("team-c"));
	REQUIRE(store.namespaceJson("team-c")["labels"]["tier"].get<std::string>() == "gold");
	REQUIRE_FALSE(store.namespaceJson("team-c")["created_at"].get<std::string>().empty());

	nlohmann::json bad;
	bad["name"] = "Bad_Name";
	REQUIRE_THROWS_AS(store.createNamespace(bad), std::invalid_argument);
	bad["name"] = "-leading";
	REQUIRE_THROWS_AS(store.createNamespace(bad), std::invalid_argument);
	bad["name"] = "default";
	REQUIRE_THROWS_AS(store.createNamespace(bad), std::invalid_argument);
	bad["name"] = "system";
	REQUIRE_THROWS_AS(store.createNamespace(bad), std::invalid_argument);
	team["name"] = "team-c";
	REQUIRE_THROWS_AS(store.createNamespace(team), std::invalid_argument);

	const auto path = Utility::getConfigFilePath("tenancy.yaml", true);
	REQUIRE(Utility::isFileExist(path));
	const auto onDisk = readFile(path);
	REQUIRE(onDisk.find(API_VERSION) != std::string::npos);
	REQUIRE(onDisk.find("team-c") != std::string::npos);
	REQUIRE(onDisk.find("revision: " + std::to_string(base + 2)) != std::string::npos);
#if !defined(_WIN32)
	const auto perms = fs::status(path).permissions();
	REQUIRE((perms & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::no_perms);
#endif
}

TEST_CASE("TenancyStore validates roles bindings groups and namespace deletion", "[security][tenancy]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	const auto policy = makePolicy(base + 1);
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.revision() == base + 1);

	SECTION("built-in and custom roles")
	{
		const auto builtin = store.roleJson("app-viewer");
		REQUIRE(builtin["builtin"].get<bool>());
		REQUIRE(builtin["rules"][0]["resources"][0].get<std::string>() == "apps");
		const auto allRoles = store.rolesJson();
		REQUIRE(allRoles.is_array());
		for (const auto &role : allRoles)
			REQUIRE(store.roleJson(role["name"].get<std::string>())["builtin"].get<bool>() == role["builtin"].get<bool>());
		REQUIRE(store.roleJson("namespace-admin")["builtin"].get<bool>());
		REQUIRE_THROWS_AS(store.roleJson("missing-role"), NotFoundException);

		nlohmann::json def;
		def["rules"].push_back(makeRule({"apps"}, {"view", "edit"}));
		store.putRole("deployer", def);
		REQUIRE(store.revision() == base + 2);
		REQUIRE_FALSE(store.roleJson("deployer")["builtin"].get<bool>());
		REQUIRE_THROWS_AS(store.putRole("app-viewer", def), std::invalid_argument);
		REQUIRE_THROWS_AS(store.deleteRole("app-viewer"), std::invalid_argument);

		nlohmann::json invalid;
		invalid["rules"] = nlohmann::json::array();
		REQUIRE_THROWS_AS(store.putRole("empty-role", invalid), std::invalid_argument);
		invalid["rules"].push_back(makeRule({"apps"}, {"bogus"}));
		REQUIRE_THROWS_AS(store.putRole("bad-role", invalid), std::invalid_argument);
		invalid["rules"] = nlohmann::json::array();
		invalid["rules"].push_back(makeRule({"unknown"}, {"view"}));
		REQUIRE_THROWS_AS(store.putRole("bad-role", invalid), std::invalid_argument);
		invalid["rules"] = nlohmann::json::array();
		invalid["rules"].push_back(makeRule({"apps"}, {}));
		REQUIRE_THROWS_AS(store.putRole("bad-role", invalid), std::invalid_argument);
		REQUIRE_THROWS_AS(store.deleteRole("missing-role"), NotFoundException);
	}

	SECTION("bindings, subjects, and resource names")
	{
		nlohmann::json roleDef;
		roleDef["rules"].push_back(makeRule({"apps"}, {"view", "edit"}));
		store.putRole("deployer", roleDef);

		store.putBinding("b-team-a-deployer",
						 makeRoleBinding("b-team-a-deployer", "team-a", "allow", "deployer",
										 makeSubjects({makeSubject("group", "team-a")})));
		store.putBinding("b-team-a-named",
						 makeRoleBinding("b-team-a-named", "team-a", "allow", "deployer",
										 makeSubjects({makeSubject("principal", "p1")}), {"app-a"}));
		store.putBinding("b-cluster-deny",
						 makeInlineBinding("b-cluster-deny", "", "deny", {"apps"}, {"delete"},
										   makeSubjects({makeSubject("principal", "p2")})));
		store.putBinding("b-cluster-allow",
						 makeInlineBinding("b-cluster-allow", "", "allow", {"apps"}, {"view"},
										   makeSubjects({makeSubject("service", "svc-1")})));

		REQUIRE(store.bindingJson("b-team-a-deployer")["role"].get<std::string>() == "deployer");
		REQUIRE(store.bindingsJson("team-a").size() == 2);
		REQUIRE(store.bindingsJson("team-b").empty());
		REQUIRE(store.bindingsJson("", false).size() == 2);
		REQUIRE(store.bindingsJson("", true).size() == 4);
		REQUIRE_THROWS_AS(store.bindingJson("missing-binding"), NotFoundException);

		nlohmann::json bad = makeRoleBinding("bad-effect", "team-a", "maybe", "deployer",
										  makeSubjects({makeSubject("principal", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-effect", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-kind", "team-a", "allow", "deployer", makeSubjects({makeSubject("user", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-kind", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-subjects", "team-a", "allow", "deployer", nlohmann::json::array());
		REQUIRE_THROWS_AS(store.putBinding("bad-subjects", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-role", "team-a", "allow", "missing-role",
							  makeSubjects({makeSubject("principal", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-role", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-ns", "ghost", "allow", "deployer", makeSubjects({makeSubject("principal", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-ns", bad), std::invalid_argument);
		bad = makeRoleBinding("b-both", "team-a", "allow", "deployer", makeSubjects({makeSubject("principal", "p1")}));
		bad["actions"].push_back("view");
		bad["resources"].push_back("apps");
		REQUIRE_THROWS_AS(store.putBinding("b-both", bad), std::invalid_argument);
		bad = makeInlineBinding("bad-wildcard", "team-a", "allow", {"apps"}, {"view"},
								makeSubjects({makeSubject("principal", "p1")}), {"*"});
		REQUIRE_THROWS_AS(store.putBinding("bad-wildcard", bad), std::invalid_argument);
		bad = makeRoleBinding("bad id", "team-a", "allow", "deployer",
							  makeSubjects({makeSubject("principal", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad id", bad), std::invalid_argument);

		// A custom role still bound to a binding cannot be deleted.
		REQUIRE_THROWS_AS(store.deleteRole("deployer"), std::invalid_argument);
		store.deleteBinding("b-team-a-deployer");
		REQUIRE_THROWS_AS(store.bindingJson("b-team-a-deployer"), NotFoundException);
		store.deleteBinding("b-team-a-named");
		store.deleteBinding("b-cluster-deny");
		store.deleteBinding("b-cluster-allow");
		store.deleteRole("deployer");
		REQUIRE_THROWS_AS(store.roleJson("deployer"), NotFoundException);
	}

	SECTION("groups and namespace deletion")
	{
		nlohmann::json group;
		group["members"].push_back("p1");
		group["members"].push_back("p2");
		store.putGroup("team-a", group);
		REQUIRE(store.groupJson("team-a")["name"].get<std::string>() == "team-a");
		REQUIRE(store.groupsForPrincipal("p1").count("team-a") == 1);
		REQUIRE(store.groupsForPrincipal("p3").empty());
		REQUIRE(store.groupsJson().size() == 1);
		group["members"] = nlohmann::json::array();
		group["members"].push_back("");
		REQUIRE_THROWS_AS(store.putGroup("team-a", group), std::invalid_argument);
		nlohmann::json badGroup;
		badGroup["members"] = "p1";
		REQUIRE_THROWS_AS(store.putGroup("team-a", badGroup), std::invalid_argument);
		REQUIRE_THROWS_AS(store.deleteGroup("missing"), NotFoundException);

		store.putBinding("b-team-b", makeRoleBinding("b-team-b", "team-b", "allow", "app-viewer",
													 makeSubjects({makeSubject("group", "team-a")})));
		REQUIRE_THROWS_AS(store.deleteNamespace("team-b", false), std::invalid_argument);
		REQUIRE(store.namespaceExists("team-b"));
		store.deleteNamespace("team-b", true);
		REQUIRE_FALSE(store.namespaceExists("team-b"));
		REQUIRE_THROWS_AS(store.bindingJson("b-team-b"), NotFoundException);
		REQUIRE_THROWS_AS(store.deleteNamespace("default", true), std::invalid_argument);
		REQUIRE_THROWS_AS(store.deleteNamespace("system", true), std::invalid_argument);
		REQUIRE_THROWS_AS(store.deleteNamespace("ghost", false), NotFoundException);
		store.deleteGroup("team-a");
		REQUIRE(store.groupsForPrincipal("p1").empty());
		REQUIRE_THROWS_AS(store.groupJson("team-a"), NotFoundException);
	}
}

TEST_CASE("TenancyStore validates snapshots before commit", "[security][tenancy]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	nlohmann::json policy = makePolicy(base + 1);
	policy["roles"]["deployer"]["rules"].push_back(makeRule({"apps"}, {"view", "edit"}));
	policy["bindings"].push_back(makeRoleBinding("b-team-a", "team-a", "allow", "deployer",
											  makeSubjects({makeSubject("group", "team-a")})));
	policy["groups"]["team-a"]["members"].push_back("p1");
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.revision() == base + 1);

	const auto snapshot = store.replicationSnapshotJson();
	REQUIRE(snapshot["apiVersion"].get<std::string>() == API_VERSION);
	REQUIRE(snapshot["revision"].get<std::uint64_t>() == base + 1);
	REQUIRE(snapshot["roles"]["deployer"]["rules"].is_array());
	REQUIRE(snapshot["bindings"].size() == 1);
	REQUIRE(snapshot["groups"]["team-a"]["members"].size() == 1);
	REQUIRE_FALSE(store.applyReplicatedSnapshot(snapshot));

	nlohmann::json bad = snapshot;
	bad["apiVersion"] = "appmesh.io/v2";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad.erase("revision");
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["roles"]["deployer"]["rules"][0]["actions"].push_back("bogus");
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["roles"]["app-viewer"]["rules"].push_back(makeRule({"apps"}, {"view"}));
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["bindings"][0]["namespace"] = "ghost";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["secrets"]["team-a/db_password"]["provider"] = "vault";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);

	REQUIRE(store.revision() == base + 1);
	REQUIRE(store.namespaceExists("team-a"));

	nlohmann::json updated = snapshot;
	updated["revision"] = static_cast<std::uint64_t>(base + 6);
	updated["namespaces"]["team-c"]["description"] = "Team C";
	updated["namespaces"]["team-c"]["labels"] = nlohmann::json::object();
	updated["namespaces"]["team-c"]["created_at"] = "2026-01-02T00:00:00Z";
	updated["bindings"].push_back(makeInlineBinding("b-team-c", "team-c", "allow", {"apps"}, {"view"},
												 makeSubjects({makeSubject("principal", "p2")})));
	updated["groups"]["team-c"]["members"].push_back("p2");
	REQUIRE(store.applyReplicatedSnapshot(updated));
	REQUIRE(store.revision() == base + 6);
	REQUIRE(store.namespaceExists("team-c"));
	REQUIRE(store.groupsForPrincipal("p2").count("team-c") == 1);
	REQUIRE(store.bindingJson("b-team-c")["effect"].get<std::string>() == "allow");
}

TEST_CASE("TenancyStore normalizes empty built-in timestamps from legacy policies", "[security][tenancy]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	nlohmann::json policy = makePolicy(base + 1);
	policy["namespaces"]["default"]["created_at"] = "";
	nlohmann::json system;
	system["description"] = "System namespace";
	system["labels"] = nlohmann::json::object();
	system["created_at"] = "";
	policy["namespaces"]["system"] = system;
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.namespaceJson("default")["created_at"].get<std::string>() == "1970-01-01T00:00:00Z");
	REQUIRE(store.namespaceJson("system")["created_at"].get<std::string>() == "1970-01-01T00:00:00Z");
	const auto uid = store.namespaceJson("system")["uid"].get<std::string>();
	REQUIRE_FALSE(uid.empty());
	// Replaying the legacy snapshot without timestamps stays idempotent and keeps the uid.
	policy["revision"] = static_cast<std::uint64_t>(base + 2);
	policy["namespaces"]["team-a"]["description"] = "Namespace team-a updated";
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.namespaceJson("system")["uid"].get<std::string>() == uid);
}

TEST_CASE("TenancyStore replica mode rejects writes and non-monotonic snapshots", "[security][tenancy]")
{
	{
		ReplicaModeGuard guard;
		auto &store = TenancyStore::instance();
		REQUIRE(store.isReplicaMode());
		REQUIRE_THROWS_AS(store.requireWritable(), AuthorizationException);
		nlohmann::json team;
		team["name"] = "team-r";
		REQUIRE_THROWS_AS(store.createNamespace(team), AuthorizationException);
		nlohmann::json group;
		group["members"].push_back("p1");
		REQUIRE_THROWS_AS(store.putGroup("g", group), AuthorizationException);

		const auto base = store.revision();
		const auto current = makePolicy(base + 1);
		REQUIRE(store.applyReplicatedSnapshot(current));
		REQUIRE(store.revision() == base + 1);
		REQUIRE(Utility::isFileExist(Utility::getWorkConfigFilePath("replica-tenancy.yaml")));
		nlohmann::json older = makePolicy(base);
		older["bindings"].push_back(makeInlineBinding("b-older", "team-a", "allow", {"apps"}, {"view"},
												   makeSubjects({makeSubject("principal", "p-older")})));
		REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(older), ConflictException);
		REQUIRE(store.revision() == base + 1);
		// Identical content ignoring revision is a no-op even for an older revision.
		REQUIRE_FALSE(store.applyReplicatedSnapshot(makePolicy(base)));
		REQUIRE(store.revision() == base + 1);
		REQUIRE_FALSE(store.applyReplicatedSnapshot(current));
	}
	auto &store = TenancyStore::instance();
	REQUIRE_FALSE(store.isReplicaMode());
	REQUIRE_NOTHROW(store.requireWritable());
}

TEST_CASE("AuthorizationEngine enforces principal state, admin bypass, and validation", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	nlohmann::json policy = makePolicy(base + 1);
	policy["bindings"].push_back(makeInlineBinding("b-deny-admin", "team-a", "deny", {"apps"}, {"delete"},
												makeSubjects({makeSubject("principal", "p-admin")})));
	REQUIRE(store.applyReplicatedSnapshot(policy));
	const auto &engine = Engine::instance();

	SECTION("inactive and missing principals fail closed")
	{
		Engine::SubjectContext inactive;
		inactive.active = false;
		inactive.permissions.insert(PERMISSION_KEY_app_manage_all);
		REQUIRE_FALSE(engine.decide(appsRequest("p1", "view", "team-a", "app", "", 11, inactive)).allow);
		REQUIRE(engine.decide(appsRequest("p1", "view", "team-a", "app", "", 11, inactive)).reason ==
				"principal_inactive");

		Engine::SubjectContext active;
		REQUIRE(engine.decide(appsRequest("", "view", "team-a", "app", "", 11, active)).reason == "principal_inactive");
	}

	SECTION("disabled, tombstoned, and missing principals fail closed through the lookup seam")
	{
		const std::string issuer = "https://issuer.example";
		const std::string subject = "subject-engine-lookup";
		const auto principalId = Principal::stableId(issuer, subject);
		AuthorizationPrincipal enabled(principalId, Principal::Kind::User, issuer, subject);
		AuthorizationPrincipal disabled(principalId, Principal::Kind::User, issuer, subject);
		nlohmann::json disabledPolicy;
		disabledPolicy["status"] = "disabled";
		disabled.updatePolicy(disabledPolicy);
		AuthorizationPrincipal tombstoned(principalId, Principal::Kind::User, issuer, subject);
		nlohmann::json tombstonePolicy;
		tombstonePolicy["status"] = "tombstoned";
		tombstoned.updatePolicy(tombstonePolicy);
		const auto grantAll = [](const std::string &) {
			return std::set<std::string>{PERMISSION_KEY_app_manage_all};
		};
		const auto resolvedEnabled = Engine::resolveSubjectContext(
			principalId, [&](const std::string &) { return std::make_shared<AuthorizationPrincipal>(enabled); },
			grantAll);
		REQUIRE(resolvedEnabled.active);
		REQUIRE(resolvedEnabled.permissions.count(PERMISSION_KEY_app_manage_all) == 1);

		const auto resolvedDisabled = Engine::resolveSubjectContext(
			principalId, [&](const std::string &) { return std::make_shared<AuthorizationPrincipal>(disabled); },
			grantAll);
		REQUIRE_FALSE(resolvedDisabled.active);
		REQUIRE(resolvedDisabled.permissions.empty());

		const auto resolvedTombstoned = Engine::resolveSubjectContext(
			principalId, [&](const std::string &) { return std::make_shared<AuthorizationPrincipal>(tombstoned); },
			grantAll);
		REQUIRE_FALSE(resolvedTombstoned.active);

		const auto resolvedMissing = Engine::resolveSubjectContext(
			principalId, [](const std::string &) { return std::shared_ptr<AuthorizationPrincipal>(); }, grantAll);
		REQUIRE_FALSE(resolvedMissing.active);

		Engine::Request unresolved;
		unresolved.principalId = principalId;
		unresolved.action = "view";
		unresolved.resourceType = "apps";
		unresolved.namespaceName = "team-a";
		unresolved.resourceName = "app";
		const auto decision = engine.decide(unresolved);
		REQUIRE_FALSE(decision.allow);
		REQUIRE(decision.reason == "principal_inactive");
	}

	SECTION("app-manage-all allows every apps action before deny bindings")
	{
		Engine::SubjectContext admin;
		admin.permissions.insert(PERMISSION_KEY_app_manage_all);
		const auto allowed = engine.decide(appsRequest("p-admin", "edit", "team-a", "app", "", 11, admin));
		REQUIRE(allowed.allow);
		REQUIRE(allowed.reason == "admin_manage_all");
		REQUIRE(allowed.revision == base + 1);
		const auto deniedByBinding = engine.decide(appsRequest("p-admin", "delete", "team-a", "app", "", 11, admin));
		REQUIRE(deniedByBinding.allow);
		REQUIRE(deniedByBinding.reason == "admin_manage_all");
		Engine::Request unknownResource = appsRequest("p-admin", "edit", "team-a", "app", "", 11, admin);
		unknownResource.resourceType = "secrets";
		REQUIRE_FALSE(engine.decide(unknownResource).allow);
		REQUIRE(engine.decide(unknownResource).reason == "default_deny");
	}

	SECTION("app-view-all allows only apps read actions")
	{
		Engine::SubjectContext viewer;
		viewer.permissions.insert(PERMISSION_KEY_view_all_app);
		for (const auto &action : {"view", "output", "subscribe"})
		{
			const auto decision = engine.decide(appsRequest("p-view-all", action, "team-a", "app", "", 11, viewer));
			REQUIRE(decision.allow);
			REQUIRE(decision.reason == "admin_view_all");
		}
		REQUIRE_FALSE(engine.decide(appsRequest("p-view-all", "run", "team-a", "app", "", 11, viewer)).allow);
		REQUIRE_FALSE(engine.decide(appsRequest("p-view-all", "edit", "team-a", "app", "", 11, viewer)).allow);
	}

	SECTION("unknown actions, resource types, and namespaces are denied")
	{
		Engine::SubjectContext regular;
		REQUIRE_FALSE(engine.decide(appsRequest("p1", "bogus", "team-a", "app", "", 11, regular)).allow);
		Engine::Request unknownResource = appsRequest("p1", "view", "team-a", "app", "", 11, regular);
		unknownResource.resourceType = "workflows";
		REQUIRE_FALSE(engine.decide(unknownResource).allow);
		Engine::SubjectContext admin;
		admin.permissions.insert(PERMISSION_KEY_app_manage_all);
		REQUIRE_FALSE(engine.decide(appsRequest("p-admin", "bogus", "team-a", "app", "", 11, admin)).allow);

		const auto missing = engine.decide(appsRequest("p1", "view", "ghost", "app", "", 11, regular));
		REQUIRE_FALSE(missing.allow);
		REQUIRE(missing.reason == "namespace_not_found");
		const auto missingAdmin = engine.decide(appsRequest("p-admin", "view", "ghost", "app", "", 11, admin));
		REQUIRE_FALSE(missingAdmin.allow);
		REQUIRE(missingAdmin.reason == "namespace_not_found");
		Engine::Request secretsResource = appsRequest("p1", "view", "team-a", "app", "", 11, regular);
		secretsResource.resourceType = "secrets";
		REQUIRE_FALSE(engine.decide(secretsResource).allow);
		REQUIRE(engine.decide(secretsResource).reason == "default_deny");
	}
}

TEST_CASE("AuthorizationEngine applies deny, owner, bindings, and resource names", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	nlohmann::json policy = makePolicy(store.revision() + 1);
	policy["roles"]["deployer"]["rules"].push_back(makeRule({"apps"}, {"view", "edit", "delete"}));
	policy["bindings"].push_back(makeRoleBinding("b-team-a-deployer", "team-a", "allow", "deployer",
											  makeSubjects({makeSubject("group", "team-a")})));
	policy["bindings"].push_back(makeInlineBinding("b-inline-named", "team-a", "allow", {"apps"}, {"view", "edit"},
												makeSubjects({makeSubject("principal", "p-inline")}), {"app-a"}));
	policy["bindings"].push_back(makeInlineBinding("b-deny-delete", "team-a", "deny", {"apps"}, {"delete"},
												makeSubjects({makeSubject("principal", "p-owner")})));
	policy["bindings"].push_back(makeInlineBinding("b-deny-group-delete", "team-a", "deny", {"apps"}, {"delete"},
												makeSubjects({makeSubject("group", "team-a")})));
	policy["bindings"].push_back(makeInlineBinding("b-cluster-deny-view", "", "deny", {"apps"}, {"view"},
												makeSubjects({makeSubject("principal", "p-cluster")})));
	policy["bindings"].push_back(makeInlineBinding("b-service", "team-b", "allow", {"apps"}, {"view"},
												makeSubjects({makeSubject("service", "p-service")})));
	policy["bindings"].push_back(makeRoleBinding("b-role-named", "team-b", "allow", "deployer",
											  makeSubjects({makeSubject("principal", "p-role-named")}), {"only"}));
	store.applyReplicatedSnapshot(policy);
	const auto &engine = Engine::instance();

	SECTION("owner is allowed unless an explicit deny matches")
	{
		Engine::SubjectContext ctx;
		const auto owner = engine.decide(appsRequest("p-owner", "view", "team-a", "app-a", "p-owner", 11, ctx));
		REQUIRE(owner.allow);
		REQUIRE(owner.reason == "owner");
		const auto denied = engine.decide(appsRequest("p-owner", "delete", "team-a", "app-a", "p-owner", 11, ctx));
		REQUIRE_FALSE(denied.allow);
		REQUIRE(denied.reason == "explicit_deny");
	}

	SECTION("group expansion and explicit allow")
	{
		Engine::SubjectContext member;
		member.groups.insert("team-a");
		const auto allowed = engine.decide(appsRequest("p-group", "view", "team-a", "app-a", "", 11, member));
		REQUIRE(allowed.allow);
		REQUIRE(allowed.reason == "explicit_allow");
		const auto deniedDelete = engine.decide(appsRequest("p-group", "delete", "team-a", "app-a", "", 11, member));
		REQUIRE_FALSE(deniedDelete.allow);
		REQUIRE(deniedDelete.reason == "explicit_deny");

		Engine::SubjectContext outsider;
		REQUIRE_FALSE(engine.decide(appsRequest("p-group", "view", "team-a", "app-a", "", 11, outsider)).allow);
		outsider.groups.insert("team-b");
		REQUIRE_FALSE(engine.decide(appsRequest("p-group", "view", "team-a", "app-a", "", 11, outsider)).allow);
	}

	SECTION("deny bindings override allow bindings")
	{
		Engine::SubjectContext member;
		member.groups.insert("team-a");
		const auto edit = engine.decide(appsRequest("p-group", "edit", "team-a", "app-a", "", 11, member));
		REQUIRE(edit.allow);
		REQUIRE(edit.reason == "explicit_allow");
		const auto deny = engine.decide(appsRequest("p-group", "delete", "team-a", "app-a", "", 11, member));
		REQUIRE_FALSE(deny.allow);
		REQUIRE(deny.reason == "explicit_deny");
	}

	SECTION("inline resourceNames match exact names only")
	{
		Engine::SubjectContext ctx;
		const auto exact = engine.decide(appsRequest("p-inline", "view", "team-a", "app-a", "", 11, ctx));
		REQUIRE(exact.allow);
		REQUIRE(exact.reason == "explicit_allow");
		REQUIRE_FALSE(engine.decide(appsRequest("p-inline", "view", "team-a", "app-b", "", 11, ctx)).allow);
		REQUIRE_FALSE(engine.decide(appsRequest("p-inline", "delete", "team-a", "app-a", "", 11, ctx)).allow);
		const auto roleNamed =
			engine.decide(appsRequest("p-role-named", "edit", "team-b", "only", "", 11, ctx));
		REQUIRE(roleNamed.allow);
		REQUIRE(roleNamed.reason == "explicit_allow");
		REQUIRE_FALSE(engine.decide(appsRequest("p-role-named", "edit", "team-b", "other", "", 11, ctx)).allow);
		REQUIRE_FALSE(engine.decide(appsRequest("p-role-named", "edit", "team-a", "only", "", 11, ctx)).allow);
	}

	SECTION("cluster-wide deny matches every namespace and overrides legacy access")
	{
		Engine::SubjectContext ctx;
		const auto deniedDefault = engine.decide(appsRequest("p-cluster", "view", "default", "app", "other", 30, ctx));
		REQUIRE_FALSE(deniedDefault.allow);
		REQUIRE(deniedDefault.reason == "explicit_deny");
		REQUIRE_FALSE(engine.decide(appsRequest("p-cluster", "view", "team-b", "app", "", 11, ctx)).allow);
		// A different action is not covered by the deny binding.
		REQUIRE(engine.decide(appsRequest("p-cluster", "edit", "default", "app", "other", 30, ctx)).allow);
	}

	SECTION("service subjects match the service principal ID")
	{
		Engine::SubjectContext ctx;
		const auto service = engine.decide(appsRequest("p-service", "view", "team-b", "app", "", 11, ctx));
		REQUIRE(service.allow);
		REQUIRE(service.reason == "explicit_allow");
		REQUIRE_FALSE(engine.decide(appsRequest("p-other", "view", "team-b", "app", "", 11, ctx)).allow);
	}
}

TEST_CASE("AuthorizationEngine legacy compatibility is limited to the default namespace", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	REQUIRE(store.applyReplicatedSnapshot(makePolicy(base + 1)));
	REQUIRE(store.revision() == base + 1);
	const auto &engine = Engine::instance();
	Engine::SubjectContext ctx;

	SECTION("ownerless default-namespace Apps allow legacy access")
	{
		for (const auto &action : {"view", "edit", "delete"})
		{
			const auto decision = engine.decide(appsRequest("p1", action, "default", "app", "", 11, ctx));
			REQUIRE(decision.allow);
			REQUIRE(decision.reason == "legacy_ownerless");
		}
		const auto otherNamespace = engine.decide(appsRequest("p1", "view", "team-a", "app", "", 11, ctx));
		REQUIRE_FALSE(otherNamespace.allow);
		REQUIRE(otherNamespace.reason == "default_deny");
	}

	SECTION("legacy permission zero opens every apps action")
	{
		for (const auto &action : {"view", "output", "subscribe", "run", "task", "control", "edit", "delete"})
		{
			const auto decision = engine.decide(appsRequest("p1", action, "default", "app", "other", 0, ctx));
			REQUIRE(decision.allow);
			REQUIRE(decision.reason == "legacy_share");
		}
	}

	SECTION("legacy share digits map read/write/all")
	{
		for (const auto &action : {"view", "output", "subscribe"})
		{
			const auto decision = engine.decide(appsRequest("p1", action, "default", "app", "other", 20, ctx));
			REQUIRE(decision.allow);
			REQUIRE(decision.reason == "legacy_share");
		}
		// "run" is an execution, not a read: the others-read bit never implies it.
		for (const auto &action : {"run", "task", "control", "edit", "delete"})
			REQUIRE_FALSE(engine.decide(appsRequest("p1", action, "default", "app", "other", 20, ctx)).allow);

		for (const auto &action : {"view", "output", "subscribe", "run", "task", "control", "edit", "delete"})
		{
			const auto decision = engine.decide(appsRequest("p1", action, "default", "app", "other", 30, ctx));
			REQUIRE(decision.allow);
			REQUIRE(decision.reason == "legacy_share");
		}
		for (const auto &action : {"view", "edit"})
			REQUIRE_FALSE(engine.decide(appsRequest("p1", action, "default", "app", "other", 10, ctx)).allow);
	}

	SECTION("legacy share bits are ignored outside the default namespace")
	{
		REQUIRE_FALSE(engine.decide(appsRequest("p1", "edit", "team-a", "app", "other", 0, ctx)).allow);
		REQUIRE_FALSE(engine.decide(appsRequest("p1", "view", "team-a", "app", "other", 30, ctx)).allow);
	}

	SECTION("owner reason applies in the default namespace")
	{
		const auto owner = engine.decide(appsRequest("p-owner", "edit", "default", "app", "p-owner", 10, ctx));
		REQUIRE(owner.allow);
		REQUIRE(owner.reason == "owner");
	}

	SECTION("workflow controller keeps temporary read access in the default namespace")
	{
		const auto controllerId = std::string(WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX) + "wf-1";
		for (const auto &action : {"view", "output", "subscribe"})
		{
			const auto decision = engine.decide(appsRequest(controllerId, action, "default", "app", "other", 11, ctx));
			REQUIRE(decision.allow);
			REQUIRE(decision.reason == "workflow_controller");
		}
		REQUIRE_FALSE(engine.decide(appsRequest(controllerId, "edit", "default", "app", "other", 11, ctx)).allow);
		REQUIRE_FALSE(engine.decide(appsRequest(controllerId, "view", "team-a", "app", "other", 30, ctx)).allow);
	}
}

TEST_CASE("AuthorizationEngine explain and revision cache invalidation", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	nlohmann::json policy = makePolicy(base + 1);
	policy["bindings"].push_back(makeRoleBinding("b-app-viewer", "team-a", "allow", "app-viewer",
											  makeSubjects({makeSubject("principal", "p-viewer")})));
	store.applyReplicatedSnapshot(policy);
	const auto &engine = Engine::instance();

	SECTION("explain reports effective actions using the same decision path")
	{
		Engine::SubjectContext viewer;
		const auto appsExplain = engine.explain(appsRequest("p-viewer", "view", "team-a", "app", "", 11, viewer));
		REQUIRE(appsExplain["allow"].get<bool>());
		REQUIRE(appsExplain["reason"].get<std::string>() == "explicit_allow");
		REQUIRE(appsExplain["revision"].get<std::uint64_t>() == base + 1);
		const auto &appActions = appsExplain["effective_actions"];
		REQUIRE(appActions.size() == 3);
		REQUIRE(hasAction(appActions, "view"));
		REQUIRE(hasAction(appActions, "output"));
		REQUIRE(hasAction(appActions, "subscribe"));
		REQUIRE_FALSE(hasAction(appActions, "edit"));

		const auto deniedExplain = engine.explain(appsRequest("p-nobody", "view", "team-a", "app", "", 11, viewer));
		REQUIRE_FALSE(deniedExplain["allow"].get<bool>());
		REQUIRE(deniedExplain["effective_actions"].empty());
	}

	SECTION("compiled snapshot cache invalidates when the revision changes")
	{
		Engine::SubjectContext viewer;
		const auto before = engine.decide(appsRequest("p-viewer", "edit", "team-a", "app", "", 11, viewer));
		REQUIRE_FALSE(before.allow);
		REQUIRE(before.reason == "default_deny");
		REQUIRE(before.revision == base + 1);

		nlohmann::json updated = policy;
		updated["revision"] = static_cast<std::uint64_t>(base + 2);
		updated["bindings"].push_back(makeInlineBinding("b-viewer-edit", "team-a", "allow", {"apps"}, {"edit"},
													 makeSubjects({makeSubject("principal", "p-viewer")})));
		REQUIRE(store.applyReplicatedSnapshot(updated));
		const auto after = engine.decide(appsRequest("p-viewer", "edit", "team-a", "app", "", 11, viewer));
		REQUIRE(after.allow);
		REQUIRE(after.reason == "explicit_allow");
		REQUIRE(after.revision == base + 2);

		store.deleteBinding("b-viewer-edit");
		const auto revoked = engine.decide(appsRequest("p-viewer", "edit", "team-a", "app", "", 11, viewer));
		REQUIRE_FALSE(revoked.allow);
		REQUIRE(revoked.reason == "default_deny");
		REQUIRE(revoked.revision == store.revision());
	}
	removeTenancyFiles();
}

TEST_CASE("TenancyStore rejects cross-namespace binding id replacement and unknown fields", "[security][tenancy]")
{
	auto &store = TenancyStore::instance();
	REQUIRE(store.applyReplicatedSnapshot(makePolicy(store.revision() + 1)));
	REQUIRE(store.namespaceExists("system"));

	nlohmann::json bad = makeRoleBinding("b-typo", "team-a", "allow", "app-viewer",
									  makeSubjects({makeSubject("principal", "p1")}));
	bad["resourceName"].push_back("app-a");
	REQUIRE_THROWS_AS(store.putBinding("b-typo", bad), std::invalid_argument);

	bad = makeRoleBinding("b-subject-extra", "team-a", "allow", "app-viewer",
						  makeSubjects({makeSubject("principal", "p1")}));
	bad["subjects"][0]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.putBinding("b-subject-extra", bad), std::invalid_argument);

	nlohmann::json roleDef;
	nlohmann::json rule = makeRule({"apps"}, {"view"});
	rule["resourceName"] = "app-a";
	roleDef["rules"].push_back(rule);
	REQUIRE_THROWS_AS(store.putRole("bad-rule-fields", roleDef), std::invalid_argument);

	nlohmann::json roleExtra;
	roleExtra["rules"].push_back(makeRule({"apps"}, {"view"}));
	roleExtra["description"] = "typo";
	REQUIRE_THROWS_AS(store.putRole("bad-role-fields", roleExtra), std::invalid_argument);

	nlohmann::json namespaceExtra;
	namespaceExtra["name"] = "team-extra";
	namespaceExtra["tier"] = "gold";
	REQUIRE_THROWS_AS(store.createNamespace(namespaceExtra), std::invalid_argument);

	nlohmann::json groupExtra;
	groupExtra["members"].push_back("p1");
	groupExtra["extra"] = "typo";
	REQUIRE_THROWS_AS(store.putGroup("bad-group-fields", groupExtra), std::invalid_argument);

	nlohmann::json inlineWithRules = makeInlineBinding("b-inline-rules", "team-a", "allow", {"apps"}, {"view"},
													makeSubjects({makeSubject("principal", "p1")}));
	inlineWithRules["rules"] = nlohmann::json::array();
	REQUIRE_THROWS_AS(store.putBinding("b-inline-rules", inlineWithRules), std::invalid_argument);
	nlohmann::json roleWithRules = makeRoleBinding("b-role-rules", "team-a", "allow", "app-viewer",
												makeSubjects({makeSubject("principal", "p1")}));
	roleWithRules["rules"] = nlohmann::json::array();
	REQUIRE_THROWS_AS(store.putBinding("b-role-rules", roleWithRules), std::invalid_argument);

	const auto snapshotBase = makePolicy(store.revision() + 1);
	nlohmann::json badSnapshot = snapshotBase;
	badSnapshot["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["namespaces"]["team-a"]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["roles"]["deployer"]["rules"].push_back(makeRule({"apps"}, {"view"}));
	badSnapshot["roles"]["deployer"]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["secrets"]["team-a/api"]["provider"] = "local";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["groups"]["team-a"]["members"].push_back("p1");
	badSnapshot["groups"]["team-a"]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["bindings"].push_back(makeRoleBinding("b-snap", "team-a", "allow", "app-viewer",
												   makeSubjects({makeSubject("principal", "p1")})));
	badSnapshot["bindings"][0]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["bindings"].push_back(makeRoleBinding("b-snap-rules", "team-a", "allow", "app-viewer",
												   makeSubjects({makeSubject("principal", "p1")})));
	badSnapshot["bindings"][0]["rules"] = nlohmann::json::array();
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);

	const auto subjects = makeSubjects({makeSubject("principal", "p1")});
	store.putBinding("b-shared", makeRoleBinding("b-shared", "team-a", "allow", "app-viewer", subjects));
	REQUIRE_THROWS_AS(store.putBinding("b-shared", makeRoleBinding("b-shared", "team-b", "allow", "app-viewer", subjects)),
					  std::invalid_argument);
	REQUIRE_THROWS_AS(store.putBinding("b-shared", makeRoleBinding("b-shared", "", "allow", "app-viewer", subjects)),
					  std::invalid_argument);
	REQUIRE_NOTHROW(store.putBinding("b-shared", makeRoleBinding("b-shared", "team-a", "allow", "app-viewer", subjects)));
}

TEST_CASE("TenancyStore applies policy changes atomically in one revision", "[security][tenancy]")
{
	auto &store = TenancyStore::instance();
	REQUIRE(store.applyReplicatedSnapshot(makePolicy(store.revision() + 1)));
	const auto beforeRevision = store.revision();

	TenancyStore::PolicyChange namespaceChange;
	namespaceChange.kind = TenancyStore::PolicyChange::Kind::Namespace;
	namespaceChange.name = "team-d";
	namespaceChange.definition["name"] = "team-d";
	namespaceChange.definition["description"] = "Team D";
	namespaceChange.definition["labels"] = nlohmann::json::object();

	nlohmann::json badRoleDef;
	nlohmann::json badRule = makeRule({"apps"}, {"view"});
	badRule["resourceName"] = "typo";
	badRoleDef["rules"].push_back(badRule);
	TenancyStore::PolicyChange badRole;
	badRole.kind = TenancyStore::PolicyChange::Kind::Role;
	badRole.name = "bad-role-in-batch";
	badRole.definition = badRoleDef;

	REQUIRE_THROWS_AS(store.applyPolicyChanges({namespaceChange, badRole}), std::invalid_argument);
	REQUIRE(store.revision() == beforeRevision);
	REQUIRE_FALSE(store.namespaceExists("team-d"));
	REQUIRE_THROWS_AS(store.roleJson("bad-role-in-batch"), NotFoundException);

	nlohmann::json roleDef;
	roleDef["rules"].push_back(makeRule({"apps"}, {"view", "edit"}));
	TenancyStore::PolicyChange roleChange;
	roleChange.kind = TenancyStore::PolicyChange::Kind::Role;
	roleChange.name = "release-bot";
	roleChange.definition = roleDef;

	TenancyStore::PolicyChange bindingChange;
	bindingChange.kind = TenancyStore::PolicyChange::Kind::RoleBinding;
	bindingChange.name = "b-team-d-release";
	bindingChange.namespaceName = "team-d";
	bindingChange.definition = makeRoleBinding("b-team-d-release", "team-d", "allow", "release-bot",
											   makeSubjects({makeSubject("principal", "p-bot")}));

	REQUIRE(store.applyPolicyChanges({namespaceChange, roleChange, bindingChange}));
	REQUIRE(store.revision() == beforeRevision + 1);
	REQUIRE(store.namespaceExists("team-d"));
	REQUIRE(store.roleJson("release-bot")["rules"].size() == 1);
	REQUIRE(store.bindingJson("b-team-d-release")["role"].get<std::string>() == "release-bot");
	REQUIRE_FALSE(store.applyPolicyChanges({}));
}

TEST_CASE("AuthorizationEngine handles workflow controller and concrete resources",
		  "[security][engine]")
{
	auto &store = TenancyStore::instance();
	REQUIRE(store.applyReplicatedSnapshot(makePolicy(store.revision() + 1)));
	const auto &engine = Engine::instance();

	SECTION("workflow controller resolves without a Security context")
	{
		const auto controllerId = std::string(WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX) + "wf-2";
		Engine::Request request;
		request.principalId = controllerId;
		request.action = "view";
		request.resourceType = "apps";
		request.namespaceName = "default";
		request.resourceName = "app";
		request.ownerPrincipalId = "other";
		for (const auto &action : {"view", "output", "subscribe"})
		{
			request.action = action;
			const auto decision = engine.decide(request);
			REQUIRE(decision.allow);
			REQUIRE(decision.reason == "workflow_controller");
		}
		request.action = "edit";
		REQUIRE_FALSE(engine.decide(request).allow);
		request.action = "view";
		request.namespaceName = "team-a";
		REQUIRE_FALSE(engine.decide(request).allow);
		request.namespaceName = "default";
		request.resourceType = "secrets";
		REQUIRE_FALSE(engine.decide(request).allow);
		REQUIRE(engine.decide(request).reason == "default_deny");
	}

	SECTION("concreteResource=false disables legacy ownerless and share rules")
	{
		Engine::SubjectContext ctx;
		auto request = appsRequest("p1", "view", "default", "app", "", 11, ctx);
		REQUIRE(engine.decide(request).reason == "legacy_ownerless");
		request.concreteResource = false;
		REQUIRE_FALSE(engine.decide(request).allow);
		REQUIRE(engine.decide(request).reason == "default_deny");
		request = appsRequest("p1", "view", "default", "app", "other", 0, ctx);
		REQUIRE(engine.decide(request).allow);
		request.concreteResource = false;
		REQUIRE_FALSE(engine.decide(request).allow);
		request = appsRequest("p1", "view", "default", "app", "other", 30, ctx);
		request.concreteResource = false;
		REQUIRE_FALSE(engine.decide(request).allow);
	}

}

TEST_CASE("Equal-revision divergence is rejected and an advanced owner revision invalidates the engine cache",
		  "[security][engine]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	auto policy = makePolicy(base + 1);
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.revision() == base + 1);
	const auto &engine = Engine::instance();
	Engine::SubjectContext ctx;
	REQUIRE_FALSE(engine.decide(appsRequest("p-eq", "edit", "team-a", "app", "", 11, ctx)).allow);
	const auto previous = store.replicationSnapshotJson();

	nlohmann::json changed = policy;
	changed["bindings"].push_back(makeInlineBinding("b-eq", "team-a", "allow", {"apps"}, {"edit"},
												 makeSubjects({makeSubject("principal", "p-eq")})));
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(changed), ConflictException);
	changed["revision"] = static_cast<std::uint64_t>(base + 2);
	REQUIRE(store.applyReplicatedSnapshot(changed));
	REQUIRE(store.revision() == base + 2);
	const auto allowed = engine.decide(appsRequest("p-eq", "edit", "team-a", "app", "", 11, ctx));
	REQUIRE(allowed.allow);
	REQUIRE(allowed.revision == base + 2);

	// Restore returns to the previous owner revision (not current+1).
	REQUIRE(store.restoreReplicatedSnapshot(previous));
	REQUIRE(store.revision() == base + 1);
	REQUIRE_FALSE(engine.decide(appsRequest("p-eq", "edit", "team-a", "app", "", 11, ctx)).allow);
}

TEST_CASE("TenancyStore policy snapshot is consistent while the policy changes", "[security][tenancy][engine]")
{
	auto &store = TenancyStore::instance();
	auto policy = makePolicy(store.revision() + 1);
	policy["roles"]["snap-role"]["rules"].push_back(makeRule({"apps"}, {"view", "edit"}));
	policy["bindings"].push_back(makeRoleBinding("b-snap-base", "team-a", "allow", "snap-role",
											  makeSubjects({makeSubject("principal", "p-snap")})));
	policy["groups"]["snap-group"]["members"].push_back("p-snap");
	REQUIRE(store.applyReplicatedSnapshot(policy));

	const auto snapshot = store.policySnapshotJson();
	REQUIRE(snapshot["revision"].get<std::uint64_t>() == store.revision());
	REQUIRE(snapshot.contains("generation"));
	REQUIRE(snapshot["namespaces"].is_array());
	REQUIRE(snapshot["roles"].is_array());
	REQUIRE(snapshot["bindings"].is_array());
	REQUIRE(snapshot["groups"].is_array());
	bool foundRole = false;
	for (const auto &role : snapshot["roles"])
		if (role["name"].get<std::string>() == "snap-role")
		{
			REQUIRE_FALSE(role["builtin"].get<bool>());
			foundRole = true;
		}
	REQUIRE(foundRole);

	const auto &engine = Engine::instance();
	Engine::SubjectContext ctx;
	REQUIRE(engine.decide(appsRequest("p-snap", "edit", "team-a", "app", "", 11, ctx)).allow);

	std::atomic<bool> stop{false};
	std::atomic<int> failures{0};
	std::thread reader(
		[&]()
		{
			Engine::SubjectContext readerCtx;
			while (!stop.load())
			{
				if (!engine.decide(appsRequest("p-snap", "edit", "team-a", "app", "", 11, readerCtx)).allow)
				{
					++failures;
					break;
				}
			}
		});
	for (int i = 0; i < 120 && failures.load() == 0; ++i)
	{
		TenancyStore::PolicyChange roleChange;
		roleChange.kind = TenancyStore::PolicyChange::Kind::Role;
		roleChange.name = "flare-role";
		roleChange.definition["rules"].push_back(makeRule({"apps"}, {"view"}));
		TenancyStore::PolicyChange bindingChange;
		bindingChange.kind = TenancyStore::PolicyChange::Kind::RoleBinding;
		bindingChange.name = "b-flare";
		bindingChange.namespaceName = "team-a";
		bindingChange.definition = makeRoleBinding("b-flare", "team-a", "allow", "flare-role",
												   makeSubjects({makeSubject("principal", "p-flare")}));
		store.applyPolicyChanges({roleChange, bindingChange});
		store.deleteBinding("b-flare");
		store.deleteRole("flare-role");
	}
	stop.store(true);
	reader.join();
	REQUIRE(failures.load() == 0);
}

TEST_CASE("Replica snapshots reject equal-revision divergence and restore previous content",
		  "[security][tenancy][replica]")
{
	ReplicaModeGuard guard;
	auto &store = TenancyStore::instance();
	const auto &engine = Engine::instance();
	const auto ownerRevision = store.revision() + 1;
	auto policyA = makePolicy(ownerRevision);
	REQUIRE(store.applyReplicatedSnapshot(policyA));
	REQUIRE(store.revision() == ownerRevision);

	// Equal revision with different content is a fork, never a silent local bump.
	auto policyB = policyA;
	policyB["bindings"].push_back(makeInlineBinding("b-rev", "team-a", "allow", {"apps"}, {"edit"},
												 makeSubjects({makeSubject("principal", "p-rev")})));
	const auto previous = store.replicationSnapshotJson();
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(policyB), ConflictException);
	REQUIRE(store.revision() == ownerRevision);
	policyB["revision"] = static_cast<std::uint64_t>(ownerRevision + 1);
	REQUIRE(store.applyReplicatedSnapshot(policyB));
	REQUIRE(store.revision() == ownerRevision + 1);

	Engine::SubjectContext ctx;
	REQUIRE(engine.decide(appsRequest("p-rev", "edit", "team-a", "app", "", 11, ctx)).allow);

	// Coordinator failure rolls the tenancy policy back to the previous content
	// and the previous owner revision.
	REQUIRE(store.restoreReplicatedSnapshot(previous));
	REQUIRE(store.revision() == ownerRevision);
	REQUIRE_FALSE(engine.decide(appsRequest("p-rev", "edit", "team-a", "app", "", 11, ctx)).allow);

	// After rollback, the corrected owner revision and content apply cleanly.
	REQUIRE(store.applyReplicatedSnapshot(policyB));
	REQUIRE(store.revision() == ownerRevision + 1);
	REQUIRE(engine.decide(appsRequest("p-rev", "edit", "team-a", "app", "", 11, ctx)).allow);

	// A repeated identical owner snapshot at its unchanged revision is accepted as a no-op.
	REQUIRE_FALSE(store.applyReplicatedSnapshot(policyB));
	REQUIRE(store.revision() == ownerRevision + 1);

	// A restore that returns to the same revision with different content must
	// still invalidate the compiled cache.
	auto disallow = store.replicationSnapshotJson();
	disallow["bindings"] = nlohmann::json::array();
	REQUIRE(store.restoreReplicatedSnapshot(disallow));
	REQUIRE(store.revision() == ownerRevision + 1);
	REQUIRE_FALSE(engine.decide(appsRequest("p-rev", "edit", "team-a", "app", "", 11, ctx)).allow);
}

TEST_CASE("legacy global app registration and run permissions remain subject to explicit deny", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	auto policy = makePolicy(store.revision() + 1);
	policy["bindings"].push_back(makeInlineBinding("b-deny-edit", "default", "deny", {"apps"}, {"edit"},
											 makeSubjects({makeSubject("principal", "p-legacy")}), {"blocked-app"}));
	policy["bindings"].push_back(makeInlineBinding("b-deny-run", "default", "deny", {"apps"}, {"run"},
											makeSubjects({makeSubject("principal", "p-legacy")}), {"blocked-run"}));
	REQUIRE(store.applyReplicatedSnapshot(policy));
	Engine::SubjectContext context;
	context.permissions = {PERMISSION_KEY_app_reg, PERMISSION_KEY_run_app_async};
	auto request = appsRequest("p-legacy", "edit", "default", "new-app", "", 0, context);
	request.concreteResource = false;
	request.legacyGlobalPermission = PERMISSION_KEY_app_reg;
	REQUIRE(Engine::instance().decide(request).reason == "legacy_global");
	request.resourceName = "blocked-app";
	const auto deniedEdit = Engine::instance().decide(request);
	REQUIRE_FALSE(deniedEdit.allow);
	REQUIRE(deniedEdit.reason == "explicit_deny");
	request.action = "run";
	request.resourceName = "new-run";
	request.legacyGlobalPermission = PERMISSION_KEY_run_app_async;
	REQUIRE(Engine::instance().decide(request).reason == "legacy_global");
	request.resourceName = "blocked-run";
	REQUIRE_FALSE(Engine::instance().decide(request).allow);
	context.active = false;
	request.resourceName = "new-run";
	REQUIRE_FALSE(Engine::instance().decide(request).allow);
}

TEST_CASE("resource restricted namespace admin bindings cannot manage policy", "[security][tenancy]")
{
	auto &store = TenancyStore::instance();
	auto policy = makePolicy(store.revision() + 1);
	policy["bindings"].push_back(makeRoleBinding("b-limited-admin", "team-a", "allow", "namespace-admin",
										  makeSubjects({makeSubject("principal", "p-admin")}), {"only-app"}));
	policy["bindings"].push_back(makeRoleBinding("b-full-admin", "team-b", "allow", "namespace-admin",
										  makeSubjects({makeSubject("principal", "p-admin")})));
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE_FALSE(store.hasNamespaceAdminBinding("p-admin", "team-a"));
	REQUIRE(store.hasNamespaceAdminBinding("p-admin", "team-b"));
	policy["revision"] = static_cast<std::uint64_t>(store.revision() + 1);
	policy["bindings"][0].erase("resourceNames");
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.hasNamespaceAdminBinding("p-admin", "team-a"));
}

TEST_CASE("groups and bindings apply atomically from one expected revision", "[security][tenancy][policy]")
{
	auto &store = TenancyStore::instance();
	auto policy = makePolicy(store.revision() + 1);
	REQUIRE(store.applyReplicatedSnapshot(policy));
	const auto expected = store.revision();
	TenancyStore::PolicyChange group;
	group.kind = TenancyStore::PolicyChange::Kind::Group;
	group.name = "roundtrip-group";
	group.definition["members"].push_back("p-roundtrip");
	TenancyStore::PolicyChange binding;
	binding.kind = TenancyStore::PolicyChange::Kind::RoleBinding;
	binding.name = "b-roundtrip";
	binding.definition = makeRoleBinding("b-roundtrip", "team-a", "allow", "app-viewer",
									 makeSubjects({makeSubject("group", "roundtrip-group")}));
	REQUIRE(store.applyPolicyChanges({group, binding}, expected));
	REQUIRE(store.groupJson("roundtrip-group")["members"][0].get<std::string>() == "p-roundtrip");
	REQUIRE(store.bindingJson("b-roundtrip")["subjects"][0]["name"].get<std::string>() == "roundtrip-group");
	REQUIRE_THROWS_AS(store.deleteGroup("roundtrip-group"), std::invalid_argument);
	REQUIRE_THROWS_AS(store.applyPolicyChanges({group}, expected), ConflictException);
	store.deleteBinding("b-roundtrip");
	store.deleteGroup("roundtrip-group");
	REQUIRE_THROWS_AS(store.groupJson("roundtrip-group"), NotFoundException);
}

TEST_CASE("namespace recreation advances its generation uid", "[security][tenancy][lifecycle]")
{
	auto &store = TenancyStore::instance();
	auto policy = makePolicy(store.revision() + 1);
	policy["namespaces"]["team-a"]["uid"] = "generation-one";
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.namespaceJson("team-a")["uid"].get<std::string>() == "generation-one");
	auto recreated = makePolicy(store.revision() + 1);
	recreated["namespaces"]["team-a"]["uid"] = "generation-two";
	REQUIRE(store.applyReplicatedSnapshot(recreated));
	REQUIRE(store.namespaceJson("team-a")["uid"].get<std::string>() == "generation-two");
}

TEST_CASE("namespace create mints a fresh uid on each recreation", "[security][tenancy][lifecycle]")
{
	// Regression: createNamespace used to derive the uid from the name alone
	// (created_at was stamped only after normalizeNamespaceDef computed the uid),
	// so delete+recreate repeated the same uid and orphaned Apps could pass the
	// generation check in Configuration::reconcileTenancyNamespaces().
	auto &store = TenancyStore::instance();
	nlohmann::json def;
	def["name"] = "team-gen";
	def["description"] = "generation uid test";
	store.createNamespace(def);
	const auto firstUid = store.namespaceJson("team-gen")["uid"].get<std::string>();
	REQUIRE_FALSE(firstUid.empty());
	store.deleteNamespace("team-gen", true);
	store.createNamespace(def);
	const auto secondUid = store.namespaceJson("team-gen")["uid"].get<std::string>();
	REQUIRE_FALSE(secondUid.empty());
	REQUIRE(secondUid != firstUid);
	store.deleteNamespace("team-gen", true);
}

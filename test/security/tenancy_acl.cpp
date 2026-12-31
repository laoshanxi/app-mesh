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

	Json::Value makePolicy(std::uint64_t revision)
	{
		Json::Value root(Json::objectValue);
		root["apiVersion"] = API_VERSION;
		root["revision"] = Json::UInt64(revision);
		const Json::Value labels(Json::objectValue);
		root["namespaces"] = Json::Value(Json::objectValue);
		for (const auto &name : {"default", "team-a", "team-b"})
		{
			Json::Value def(Json::objectValue);
			def["description"] = std::string("Namespace ") + name;
			def["labels"] = labels;
			def["created_at"] = "2026-01-01T00:00:00Z";
			root["namespaces"][name] = def;
		}
		root["roles"] = Json::Value(Json::objectValue);
		root["bindings"] = Json::Value(Json::arrayValue);
		root["groups"] = Json::Value(Json::objectValue);
		return root;
	}

	Json::Value makeRule(const std::vector<std::string> &resources, const std::vector<std::string> &actions,
						 const std::vector<std::string> &resourceNames = {})
	{
		Json::Value rule(Json::objectValue);
		Json::Value resourceArray(Json::arrayValue);
		for (const auto &resource : resources)
			resourceArray.append(resource);
		Json::Value actionArray(Json::arrayValue);
		for (const auto &action : actions)
			actionArray.append(action);
		rule["resources"] = std::move(resourceArray);
		rule["actions"] = std::move(actionArray);
		if (!resourceNames.empty())
		{
			Json::Value nameArray(Json::arrayValue);
			for (const auto &name : resourceNames)
				nameArray.append(name);
			rule["resourceNames"] = std::move(nameArray);
		}
		return rule;
	}

	Json::Value makeSubjects(std::initializer_list<Json::Value> entries)
	{
		Json::Value result(Json::arrayValue);
		for (const auto &entry : entries)
			result.append(entry);
		return result;
	}

	Json::Value makeSubject(const char *kind, const char *name)
	{
		Json::Value subject(Json::objectValue);
		subject["kind"] = kind;
		subject["name"] = name;
		return subject;
	}

	Json::Value makeRoleBinding(const char *id, const char *ns, const char *effect, const char *role,
								const Json::Value &subjects, const std::vector<std::string> &resourceNames = {})
	{
		Json::Value binding(Json::objectValue);
		binding["id"] = id;
		binding["namespace"] = ns;
		binding["effect"] = effect;
		binding["role"] = role;
		binding["subjects"] = subjects;
		if (!resourceNames.empty())
		{
			Json::Value names(Json::arrayValue);
			for (const auto &name : resourceNames)
				names.append(name);
			binding["resourceNames"] = std::move(names);
		}
		return binding;
	}

	Json::Value makeInlineBinding(const char *id, const char *ns, const char *effect,
								  const std::vector<std::string> &resources, const std::vector<std::string> &actions,
								  const Json::Value &subjects, const std::vector<std::string> &resourceNames = {})
	{
		Json::Value binding = makeRoleBinding(id, ns, effect, "", subjects, resourceNames);
		binding.removeMember("role");
		Json::Value resourceArray(Json::arrayValue);
		for (const auto &resource : resources)
			resourceArray.append(resource);
		Json::Value actionArray(Json::arrayValue);
		for (const auto &action : actions)
			actionArray.append(action);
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

	// Restores the replication environment on scope exit and re-initializes the store so a failed assertion cannot leave the singleton in replica mode.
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

	bool hasAction(const Json::Value &array, const std::string &action)
	{
		for (const auto &entry : array)
			if (entry.asString() == action)
				return true;
		return false;
	}
}

TEST_CASE("TenancyStore initializes built-in namespaces and persists mutations", "[security][tenancy]")
{
	removeTenancyFiles();
	auto &store = TenancyStore::instance();
	store.initialize();
	REQUIRE(store.namespaceExists("default"));
	const auto defaultNamespace = store.namespaceJson("default");
	REQUIRE(defaultNamespace["name"].asString() == "default");
	REQUIRE_FALSE(defaultNamespace["description"].asString().empty());
	REQUIRE(defaultNamespace["labels"].isObject());
	REQUIRE_FALSE(defaultNamespace["created_at"].asString().empty());
	// No mutation yet: the file is created lazily.
	REQUIRE_FALSE(Utility::isFileExist(Utility::getConfigFilePath("tenancy.yaml", true)));

	const auto base = store.revision();
	const auto policy = makePolicy(base + 1);
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.revision() == base + 1);
	REQUIRE_FALSE(store.applyReplicatedSnapshot(policy));

	Json::Value team;
	team["name"] = "team-c";
	team["description"] = "Team C";
	team["labels"]["tier"] = "gold";
	store.createNamespace(team);
	REQUIRE(store.revision() == base + 2);
	REQUIRE(store.namespaceExists("team-c"));
	REQUIRE(store.namespaceJson("team-c")["labels"]["tier"].asString() == "gold");
	REQUIRE_FALSE(store.namespaceJson("team-c")["created_at"].asString().empty());

	Json::Value bad;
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
	REQUIRE((perms & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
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
		REQUIRE(builtin["builtin"].asBool());
		REQUIRE(builtin["rules"][0]["resources"][0].asString() == "apps");
		const auto allRoles = store.rolesJson();
		REQUIRE(allRoles.isArray());
		for (const auto &role : allRoles)
			REQUIRE(store.roleJson(role["name"].asString())["builtin"].asBool() == role["builtin"].asBool());
		REQUIRE(store.roleJson("namespace-admin")["builtin"].asBool());
		REQUIRE_THROWS_AS(store.roleJson("missing-role"), NotFoundException);

		Json::Value def;
		def["rules"].append(makeRule({"apps"}, {"view", "edit"}));
		store.putRole("deployer", def);
		REQUIRE(store.revision() == base + 2);
		REQUIRE_FALSE(store.roleJson("deployer")["builtin"].asBool());
		REQUIRE_THROWS_AS(store.putRole("app-viewer", def), std::invalid_argument);
		REQUIRE_THROWS_AS(store.deleteRole("app-viewer"), std::invalid_argument);

		Json::Value invalid;
		invalid["rules"] = Json::Value(Json::arrayValue);
		REQUIRE_THROWS_AS(store.putRole("empty-role", invalid), std::invalid_argument);
		invalid["rules"].append(makeRule({"apps"}, {"bogus"}));
		REQUIRE_THROWS_AS(store.putRole("bad-role", invalid), std::invalid_argument);
		invalid["rules"] = Json::Value(Json::arrayValue);
		invalid["rules"].append(makeRule({"unknown"}, {"view"}));
		REQUIRE_THROWS_AS(store.putRole("bad-role", invalid), std::invalid_argument);
		invalid["rules"] = Json::Value(Json::arrayValue);
		invalid["rules"].append(makeRule({"apps"}, {}));
		REQUIRE_THROWS_AS(store.putRole("bad-role", invalid), std::invalid_argument);
		REQUIRE_THROWS_AS(store.deleteRole("missing-role"), NotFoundException);
	}

	SECTION("bindings, subjects, and resource names")
	{
		Json::Value roleDef;
		roleDef["rules"].append(makeRule({"apps"}, {"view", "edit"}));
		store.putRole("deployer", roleDef);

		store.putBinding("b-team-a-deployer", makeRoleBinding("b-team-a-deployer", "team-a", "allow", "deployer",
															  makeSubjects({makeSubject("group", "team-a")})));
		store.putBinding("b-team-a-named", makeRoleBinding("b-team-a-named", "team-a", "allow", "deployer",
														   makeSubjects({makeSubject("principal", "p1")}), {"app-a"}));
		store.putBinding("b-cluster-deny", makeInlineBinding("b-cluster-deny", "", "deny", {"apps"}, {"delete"},
															 makeSubjects({makeSubject("principal", "p2")})));
		store.putBinding("b-cluster-allow", makeInlineBinding("b-cluster-allow", "", "allow", {"apps"}, {"view"},
															  makeSubjects({makeSubject("service", "svc-1")})));

		REQUIRE(store.bindingJson("b-team-a-deployer")["role"].asString() == "deployer");
		REQUIRE(store.bindingsJson("team-a").size() == 2);
		REQUIRE(store.bindingsJson("team-b").empty());
		REQUIRE(store.bindingsJson("", false).size() == 2);
		REQUIRE(store.bindingsJson("", true).size() == 4);
		REQUIRE_THROWS_AS(store.bindingJson("missing-binding"), NotFoundException);

		Json::Value bad =
			makeRoleBinding("bad-effect", "team-a", "maybe", "deployer", makeSubjects({makeSubject("principal", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-effect", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-kind", "team-a", "allow", "deployer", makeSubjects({makeSubject("user", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-kind", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-subjects", "team-a", "allow", "deployer", Json::Value(Json::arrayValue));
		REQUIRE_THROWS_AS(store.putBinding("bad-subjects", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-role", "team-a", "allow", "missing-role", makeSubjects({makeSubject("principal", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-role", bad), std::invalid_argument);
		bad = makeRoleBinding("bad-ns", "ghost", "allow", "deployer", makeSubjects({makeSubject("principal", "p1")}));
		REQUIRE_THROWS_AS(store.putBinding("bad-ns", bad), std::invalid_argument);
		bad = makeRoleBinding("b-both", "team-a", "allow", "deployer", makeSubjects({makeSubject("principal", "p1")}));
		bad["actions"].append("view");
		bad["resources"].append("apps");
		REQUIRE_THROWS_AS(store.putBinding("b-both", bad), std::invalid_argument);
		bad = makeInlineBinding("bad-wildcard", "team-a", "allow", {"apps"}, {"view"},
								makeSubjects({makeSubject("principal", "p1")}), {"*"});
		REQUIRE_THROWS_AS(store.putBinding("bad-wildcard", bad), std::invalid_argument);
		bad = makeRoleBinding("bad id", "team-a", "allow", "deployer", makeSubjects({makeSubject("principal", "p1")}));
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
		Json::Value group;
		group["members"].append("p1");
		group["members"].append("p2");
		store.putGroup("team-a", group);
		REQUIRE(store.groupJson("team-a")["name"].asString() == "team-a");
		REQUIRE(store.groupsForPrincipal("p1").count("team-a") == 1);
		REQUIRE(store.groupsForPrincipal("p3").empty());
		REQUIRE(store.groupsJson().size() == 1);
		group["members"] = Json::Value(Json::arrayValue);
		group["members"].append("");
		REQUIRE_THROWS_AS(store.putGroup("team-a", group), std::invalid_argument);
		Json::Value badGroup;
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
	Json::Value policy = makePolicy(base + 1);
	policy["roles"]["deployer"]["rules"].append(makeRule({"apps"}, {"view", "edit"}));
	policy["bindings"].append(
		makeRoleBinding("b-team-a", "team-a", "allow", "deployer", makeSubjects({makeSubject("group", "team-a")})));
	policy["groups"]["team-a"]["members"].append("p1");
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.revision() == base + 1);

	const auto snapshot = store.replicationSnapshotJson();
	REQUIRE(snapshot["apiVersion"].asString() == API_VERSION);
	REQUIRE(snapshot["revision"].asUInt64() == base + 1);
	REQUIRE(snapshot["roles"]["deployer"]["rules"].isArray());
	REQUIRE(snapshot["bindings"].size() == 1);
	REQUIRE(snapshot["groups"]["team-a"]["members"].size() == 1);
	REQUIRE_FALSE(store.applyReplicatedSnapshot(snapshot));

	Json::Value bad = snapshot;
	bad["apiVersion"] = "appmesh.io/v2";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad.removeMember("revision");
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["roles"]["deployer"]["rules"][0]["actions"].append("bogus");
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["roles"]["app-viewer"]["rules"].append(makeRule({"apps"}, {"view"}));
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["bindings"][0]["namespace"] = "ghost";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);
	bad = snapshot;
	bad["secrets"]["team-a/db_password"]["provider"] = "vault";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(bad), std::invalid_argument);

	REQUIRE(store.revision() == base + 1);
	REQUIRE(store.namespaceExists("team-a"));

	Json::Value updated = snapshot;
	updated["revision"] = Json::UInt64(base + 6);
	updated["namespaces"]["team-c"]["description"] = "Team C";
	updated["namespaces"]["team-c"]["labels"] = Json::Value(Json::objectValue);
	updated["namespaces"]["team-c"]["created_at"] = "2026-01-02T00:00:00Z";
	updated["bindings"].append(makeInlineBinding("b-team-c", "team-c", "allow", {"apps"}, {"view"},
												 makeSubjects({makeSubject("principal", "p2")})));
	updated["groups"]["team-c"]["members"].append("p2");
	REQUIRE(store.applyReplicatedSnapshot(updated));
	REQUIRE(store.revision() == base + 6);
	REQUIRE(store.namespaceExists("team-c"));
	REQUIRE(store.groupsForPrincipal("p2").count("team-c") == 1);
	REQUIRE(store.bindingJson("b-team-c")["effect"].asString() == "allow");
}

TEST_CASE("TenancyStore normalizes empty built-in timestamps from legacy policies", "[security][tenancy]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	Json::Value policy = makePolicy(base + 1);
	policy["namespaces"]["default"]["created_at"] = "";
	Json::Value system;
	system["description"] = "System namespace";
	system["labels"] = Json::Value(Json::objectValue);
	system["created_at"] = "";
	policy["namespaces"]["system"] = system;
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.namespaceJson("default")["created_at"].asString() == "1970-01-01T00:00:00Z");
	REQUIRE(store.namespaceJson("system")["created_at"].asString() == "1970-01-01T00:00:00Z");
	const auto uid = store.namespaceJson("system")["uid"].asString();
	REQUIRE_FALSE(uid.empty());
	// Replaying the legacy snapshot without timestamps stays idempotent and keeps the uid.
	policy["revision"] = Json::UInt64(base + 2);
	policy["namespaces"]["team-a"]["description"] = "Namespace team-a updated";
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE(store.namespaceJson("system")["uid"].asString() == uid);
}

TEST_CASE("TenancyStore replica mode rejects writes and non-monotonic snapshots", "[security][tenancy]")
{
	{
		ReplicaModeGuard guard;
		auto &store = TenancyStore::instance();
		REQUIRE(store.isReplicaMode());
		REQUIRE_THROWS_AS(store.requireWritable(), AuthorizationException);
		Json::Value team;
		team["name"] = "team-r";
		REQUIRE_THROWS_AS(store.createNamespace(team), AuthorizationException);
		Json::Value group;
		group["members"].append("p1");
		REQUIRE_THROWS_AS(store.putGroup("g", group), AuthorizationException);

		const auto base = store.revision();
		const auto current = makePolicy(base + 1);
		REQUIRE(store.applyReplicatedSnapshot(current));
		REQUIRE(store.revision() == base + 1);
		REQUIRE(Utility::isFileExist(Utility::getWorkConfigFilePath("replica-tenancy.yaml")));
		Json::Value older = makePolicy(base);
		older["bindings"].append(makeInlineBinding("b-older", "team-a", "allow", {"apps"}, {"view"},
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
	Json::Value policy = makePolicy(base + 1);
	policy["bindings"].append(makeInlineBinding("b-deny-admin", "team-a", "deny", {"apps"}, {"delete"},
												makeSubjects({makeSubject("principal", "p-admin")})));
	REQUIRE(store.applyReplicatedSnapshot(policy));
	const auto &engine = Engine::instance();

	SECTION("inactive and missing principals fail closed")
	{
		Engine::SubjectContext inactive;
		inactive.active = false;
		inactive.permissions.insert(PERMISSION_KEY_app_manage_all);
		REQUIRE_FALSE(engine.decide(appsRequest("p1", "view", "team-a", "app", "", 11, inactive)).allow);
		REQUIRE(engine.decide(appsRequest("p1", "view", "team-a", "app", "", 11, inactive)).reason == "principal_inactive");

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
		Json::Value disabledPolicy;
		disabledPolicy["status"] = "disabled";
		disabled.updatePolicy(disabledPolicy);
		AuthorizationPrincipal tombstoned(principalId, Principal::Kind::User, issuer, subject);
		Json::Value tombstonePolicy;
		tombstonePolicy["status"] = "tombstoned";
		tombstoned.updatePolicy(tombstonePolicy);
		const auto grantAll = [](const std::string &) { return std::set<std::string>{PERMISSION_KEY_app_manage_all}; };
		const auto resolvedEnabled = Engine::resolveSubjectContext(
			principalId, [&](const std::string &) { return std::make_shared<AuthorizationPrincipal>(enabled); }, grantAll);
		REQUIRE(resolvedEnabled.active);
		REQUIRE(resolvedEnabled.permissions.count(PERMISSION_KEY_app_manage_all) == 1);

		const auto resolvedDisabled = Engine::resolveSubjectContext(
			principalId, [&](const std::string &) { return std::make_shared<AuthorizationPrincipal>(disabled); }, grantAll);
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
	Json::Value policy = makePolicy(store.revision() + 1);
	policy["roles"]["deployer"]["rules"].append(makeRule({"apps"}, {"view", "edit", "delete"}));
	policy["bindings"].append(
		makeRoleBinding("b-team-a-deployer", "team-a", "allow", "deployer", makeSubjects({makeSubject("group", "team-a")})));
	policy["bindings"].append(makeInlineBinding("b-inline-named", "team-a", "allow", {"apps"}, {"view", "edit"},
												makeSubjects({makeSubject("principal", "p-inline")}), {"app-a"}));
	policy["bindings"].append(makeInlineBinding("b-deny-delete", "team-a", "deny", {"apps"}, {"delete"},
												makeSubjects({makeSubject("principal", "p-owner")})));
	policy["bindings"].append(makeInlineBinding("b-deny-group-delete", "team-a", "deny", {"apps"}, {"delete"},
												makeSubjects({makeSubject("group", "team-a")})));
	policy["bindings"].append(makeInlineBinding("b-cluster-deny-view", "", "deny", {"apps"}, {"view"},
												makeSubjects({makeSubject("principal", "p-cluster")})));
	policy["bindings"].append(makeInlineBinding("b-service", "team-b", "allow", {"apps"}, {"view"},
												makeSubjects({makeSubject("service", "p-service")})));
	policy["bindings"].append(makeRoleBinding("b-role-named", "team-b", "allow", "deployer",
											  makeSubjects({makeSubject("principal", "p-role-named")}), {"only"}));
	store.applyReplicatedSnapshot(policy);
	const auto &engine = Engine::instance();

	SECTION("owner is allowed unless an explicit deny matches")
	{
		Engine::SubjectContext ctx;
		ctx.permissions.insert(PERMISSION_KEY_view_app);
		ctx.permissions.insert(PERMISSION_KEY_app_delete);
		const auto owner = engine.decide(appsRequest("p-owner", "view", "team-a", "app-a", "p-owner", 11, ctx));
		REQUIRE(owner.allow);
		REQUIRE(owner.reason == "owner");
		const auto denied = engine.decide(appsRequest("p-owner", "delete", "team-a", "app-a", "p-owner", 11, ctx));
		REQUIRE_FALSE(denied.allow);
		REQUIRE(denied.reason == "explicit_deny");
		Engine::SubjectContext roleless;
		const auto unprivileged = engine.decide(appsRequest("p-owner", "view", "team-a", "app-a", "p-owner", 11, roleless));
		REQUIRE_FALSE(unprivileged.allow);
		REQUIRE(unprivileged.reason == "owner_permission_required");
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
		const auto roleNamed = engine.decide(appsRequest("p-role-named", "edit", "team-b", "only", "", 11, ctx));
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

	SECTION("the anonymous principal never rides the legacy compatibility paths")
	{
		const auto anonymous = AuthorizationStore::anonymousPrincipalId();
		for (const auto &action : {"view", "edit", "delete"})
		{
			const auto decision = engine.decide(appsRequest(anonymous, action, "default", "app", "", 11, ctx));
			REQUIRE_FALSE(decision.allow);
			REQUIRE(decision.reason == "default_deny");
		}
		for (const auto &permission : {0, 20, 30})
			REQUIRE_FALSE(
				engine.decide(appsRequest(anonymous, "view", "default", "app", "other", permission, ctx)).allow);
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

TEST_CASE("AuthorizationEngine restricts system-owned reads and owner async run permissions", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	Json::Value policy = makePolicy(store.revision() + 1);
	policy["bindings"].append(
		makeInlineBinding("b-task-runner", "default", "allow", {"apps"}, {"run", "task"},
						  makeSubjects({makeSubject("principal", "p-task-runner")}), {"py-task"}));
	REQUIRE(store.applyReplicatedSnapshot(policy));
	const auto &engine = Engine::instance();

	SECTION("system-owned app reads require app-manage-all or the system owner")
	{
		Engine::SubjectContext dockerOperator;
		dockerOperator.permissions = {PERMISSION_KEY_app_reg,
									  PERMISSION_KEY_app_control,
									  PERMISSION_KEY_app_delete,
									  PERMISSION_KEY_run_app_sync,
									  PERMISSION_KEY_view_app,
									  PERMISSION_KEY_view_app_output,
									  PERMISSION_KEY_docker_image_view,
									  PERMISSION_KEY_docker_image_pull,
									  PERMISSION_KEY_docker_image_delete,
									  PERMISSION_KEY_view_host_resource};
		const auto systemOwner = AuthorizationStore::systemPrincipalId();
		for (const auto &action : {"view", "output", "subscribe"})
		{
			const auto denied =
				engine.decide(appsRequest("p-docker", action, "default", "py-task", systemOwner, 20, dockerOperator));
			REQUIRE_FALSE(denied.allow);
			REQUIRE(denied.reason == "system_protected");
		}
		Engine::SubjectContext viewAll;
		viewAll.permissions.insert(PERMISSION_KEY_view_all_app);
		REQUIRE_FALSE(engine.decide(appsRequest("p-view-all", "view", "default", "py-task", systemOwner, 20, viewAll)).allow);

		Engine::SubjectContext admin;
		admin.permissions.insert(PERMISSION_KEY_app_manage_all);
		for (const auto &action : {"view", "output", "subscribe"})
		{
			REQUIRE(engine.decide(appsRequest("p-admin", action, "default", "py-task", systemOwner, 20, admin)).allow);
		}
		Engine::SubjectContext owner;
		owner.permissions.insert(PERMISSION_KEY_view_app);
		const auto ownerDecision = engine.decide(appsRequest(systemOwner, "view", "default", "py-task", systemOwner, 20, owner));
		REQUIRE(ownerDecision.allow);
		REQUIRE(ownerDecision.reason == "owner");

		const auto normalShared = engine.decide(appsRequest("p-docker", "view", "default", "normal", "other", 20, dockerOperator));
		REQUIRE(normalShared.allow);
		REQUIRE(normalShared.reason == "legacy_share");
		Engine::SubjectContext normalOwner;
		normalOwner.permissions.insert(PERMISSION_KEY_view_app);
		const auto normalOwnerDecision =
			engine.decide(appsRequest("p-normal-owner", "view", "team-a", "normal", "p-normal-owner", 11, normalOwner));
		REQUIRE(normalOwnerDecision.allow);
		REQUIRE(normalOwnerDecision.reason == "owner");
	}

	SECTION("owner run requires the route permission while explicit grants remain valid")
	{
		Engine::SubjectContext dockerOperator;
		dockerOperator.permissions.insert(PERMISSION_KEY_run_app_sync);
		auto request = appsRequest("p-owner", "run", "default", "owned-app", "p-owner", 11, dockerOperator);
		request.legacyGlobalPermission = PERMISSION_KEY_run_app_async;
		const auto denied = engine.decide(request);
		REQUIRE_FALSE(denied.allow);
		REQUIRE(denied.reason == "run_permission_required");
		request.legacyGlobalPermission = PERMISSION_KEY_run_app_sync;
		const auto syncAllowed = engine.decide(request);
		REQUIRE(syncAllowed.allow);
		REQUIRE(syncAllowed.reason == "owner");

		Engine::SubjectContext runner;
		runner.permissions.insert(PERMISSION_KEY_run_app_async);
		request.context = &runner;
		request.legacyGlobalPermission = PERMISSION_KEY_run_app_async;
		const auto asyncAllowed = engine.decide(request);
		REQUIRE(asyncAllowed.allow);
		REQUIRE(asyncAllowed.reason == "owner");

		Engine::SubjectContext admin;
		admin.permissions.insert(PERMISSION_KEY_app_manage_all);
		request.context = &admin;
		const auto adminAllowed = engine.decide(request);
		REQUIRE(adminAllowed.allow);
		REQUIRE(adminAllowed.reason == "admin_manage_all");

		Engine::SubjectContext bound;
		request.principalId = "p-task-runner";
		request.resourceName = "py-task";
		request.ownerPrincipalId = AuthorizationStore::systemPrincipalId();
		request.context = &bound;
		const auto boundAllowed = engine.decide(request);
		REQUIRE(boundAllowed.allow);
		REQUIRE(boundAllowed.reason == "explicit_allow");
	}
}

TEST_CASE("AuthorizationEngine explain and revision cache invalidation", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	const auto base = store.revision();
	Json::Value policy = makePolicy(base + 1);
	policy["bindings"].append(makeRoleBinding("b-app-viewer", "team-a", "allow", "app-viewer",
											  makeSubjects({makeSubject("principal", "p-viewer")})));
	store.applyReplicatedSnapshot(policy);
	const auto &engine = Engine::instance();

	SECTION("explain reports effective actions using the same decision path")
	{
		Engine::SubjectContext viewer;
		const auto appsExplain = engine.explain(appsRequest("p-viewer", "view", "team-a", "app", "", 11, viewer));
		REQUIRE(appsExplain["allow"].asBool());
		REQUIRE(appsExplain["reason"].asString() == "explicit_allow");
		REQUIRE(appsExplain["revision"].asUInt64() == base + 1);
		const auto &appActions = appsExplain["effective_actions"];
		REQUIRE(appActions.size() == 3);
		REQUIRE(hasAction(appActions, "view"));
		REQUIRE(hasAction(appActions, "output"));
		REQUIRE(hasAction(appActions, "subscribe"));
		REQUIRE_FALSE(hasAction(appActions, "edit"));

		const auto deniedExplain = engine.explain(appsRequest("p-nobody", "view", "team-a", "app", "", 11, viewer));
		REQUIRE_FALSE(deniedExplain["allow"].asBool());
		REQUIRE(deniedExplain["effective_actions"].empty());
	}

	SECTION("compiled snapshot cache invalidates when the revision changes")
	{
		Engine::SubjectContext viewer;
		const auto before = engine.decide(appsRequest("p-viewer", "edit", "team-a", "app", "", 11, viewer));
		REQUIRE_FALSE(before.allow);
		REQUIRE(before.reason == "default_deny");
		REQUIRE(before.revision == base + 1);

		Json::Value updated = policy;
		updated["revision"] = Json::UInt64(base + 2);
		updated["bindings"].append(makeInlineBinding("b-viewer-edit", "team-a", "allow", {"apps"}, {"edit"},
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

	Json::Value bad =
		makeRoleBinding("b-typo", "team-a", "allow", "app-viewer", makeSubjects({makeSubject("principal", "p1")}));
	bad["resourceName"].append("app-a");
	REQUIRE_THROWS_AS(store.putBinding("b-typo", bad), std::invalid_argument);

	bad =
		makeRoleBinding("b-subject-extra", "team-a", "allow", "app-viewer", makeSubjects({makeSubject("principal", "p1")}));
	bad["subjects"][0]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.putBinding("b-subject-extra", bad), std::invalid_argument);

	Json::Value roleDef;
	Json::Value rule = makeRule({"apps"}, {"view"});
	rule["resourceName"] = "app-a";
	roleDef["rules"].append(rule);
	REQUIRE_THROWS_AS(store.putRole("bad-rule-fields", roleDef), std::invalid_argument);

	Json::Value roleExtra;
	roleExtra["rules"].append(makeRule({"apps"}, {"view"}));
	roleExtra["description"] = "typo";
	REQUIRE_THROWS_AS(store.putRole("bad-role-fields", roleExtra), std::invalid_argument);

	Json::Value namespaceExtra;
	namespaceExtra["name"] = "team-extra";
	namespaceExtra["tier"] = "gold";
	REQUIRE_THROWS_AS(store.createNamespace(namespaceExtra), std::invalid_argument);

	Json::Value groupExtra;
	groupExtra["members"].append("p1");
	groupExtra["extra"] = "typo";
	REQUIRE_THROWS_AS(store.putGroup("bad-group-fields", groupExtra), std::invalid_argument);

	Json::Value inlineWithRules = makeInlineBinding("b-inline-rules", "team-a", "allow", {"apps"}, {"view"},
													makeSubjects({makeSubject("principal", "p1")}));
	inlineWithRules["rules"] = Json::Value(Json::arrayValue);
	REQUIRE_THROWS_AS(store.putBinding("b-inline-rules", inlineWithRules), std::invalid_argument);
	Json::Value roleWithRules =
		makeRoleBinding("b-role-rules", "team-a", "allow", "app-viewer", makeSubjects({makeSubject("principal", "p1")}));
	roleWithRules["rules"] = Json::Value(Json::arrayValue);
	REQUIRE_THROWS_AS(store.putBinding("b-role-rules", roleWithRules), std::invalid_argument);

	const auto snapshotBase = makePolicy(store.revision() + 1);
	Json::Value badSnapshot = snapshotBase;
	badSnapshot["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["namespaces"]["team-a"]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["roles"]["deployer"]["rules"].append(makeRule({"apps"}, {"view"}));
	badSnapshot["roles"]["deployer"]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["secrets"]["team-a/api"]["provider"] = "local";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["groups"]["team-a"]["members"].append("p1");
	badSnapshot["groups"]["team-a"]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["bindings"].append(
		makeRoleBinding("b-snap", "team-a", "allow", "app-viewer", makeSubjects({makeSubject("principal", "p1")})));
	badSnapshot["bindings"][0]["extra"] = "typo";
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(badSnapshot), std::invalid_argument);
	badSnapshot = snapshotBase;
	badSnapshot["bindings"].append(
		makeRoleBinding("b-snap-rules", "team-a", "allow", "app-viewer", makeSubjects({makeSubject("principal", "p1")})));
	badSnapshot["bindings"][0]["rules"] = Json::Value(Json::arrayValue);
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
	namespaceChange.definition["labels"] = Json::Value(Json::objectValue);

	Json::Value badRoleDef;
	Json::Value badRule = makeRule({"apps"}, {"view"});
	badRule["resourceName"] = "typo";
	badRoleDef["rules"].append(badRule);
	TenancyStore::PolicyChange badRole;
	badRole.kind = TenancyStore::PolicyChange::Kind::Role;
	badRole.name = "bad-role-in-batch";
	badRole.definition = badRoleDef;

	REQUIRE_THROWS_AS(store.applyPolicyChanges({namespaceChange, badRole}), std::invalid_argument);
	REQUIRE(store.revision() == beforeRevision);
	REQUIRE_FALSE(store.namespaceExists("team-d"));
	REQUIRE_THROWS_AS(store.roleJson("bad-role-in-batch"), NotFoundException);

	Json::Value roleDef;
	roleDef["rules"].append(makeRule({"apps"}, {"view", "edit"}));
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
	REQUIRE(store.bindingJson("b-team-d-release")["role"].asString() == "release-bot");
	REQUIRE_FALSE(store.applyPolicyChanges({}));
}

TEST_CASE("AuthorizationEngine handles workflow controller and concrete resources", "[security][engine]")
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

	Json::Value changed = policy;
	changed["bindings"].append(
		makeInlineBinding("b-eq", "team-a", "allow", {"apps"}, {"edit"}, makeSubjects({makeSubject("principal", "p-eq")})));
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(changed), ConflictException);
	changed["revision"] = Json::UInt64(base + 2);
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
	policy["roles"]["snap-role"]["rules"].append(makeRule({"apps"}, {"view", "edit"}));
	policy["bindings"].append(
		makeRoleBinding("b-snap-base", "team-a", "allow", "snap-role", makeSubjects({makeSubject("principal", "p-snap")})));
	policy["groups"]["snap-group"]["members"].append("p-snap");
	REQUIRE(store.applyReplicatedSnapshot(policy));

	const auto snapshot = store.policySnapshotJson();
	REQUIRE(snapshot["revision"].asUInt64() == store.revision());
	REQUIRE(snapshot.isMember("generation"));
	REQUIRE(snapshot["namespaces"].isArray());
	REQUIRE(snapshot["roles"].isArray());
	REQUIRE(snapshot["bindings"].isArray());
	REQUIRE(snapshot["groups"].isArray());
	bool foundRole = false;
	for (const auto &role : snapshot["roles"])
		if (role["name"].asString() == "snap-role")
		{
			REQUIRE_FALSE(role["builtin"].asBool());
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
		roleChange.definition["rules"].append(makeRule({"apps"}, {"view"}));
		TenancyStore::PolicyChange bindingChange;
		bindingChange.kind = TenancyStore::PolicyChange::Kind::RoleBinding;
		bindingChange.name = "b-flare";
		bindingChange.namespaceName = "team-a";
		bindingChange.definition =
			makeRoleBinding("b-flare", "team-a", "allow", "flare-role", makeSubjects({makeSubject("principal", "p-flare")}));
		store.applyPolicyChanges({roleChange, bindingChange});
		store.deleteBinding("b-flare");
		store.deleteRole("flare-role");
	}
	stop.store(true);
	reader.join();
	REQUIRE(failures.load() == 0);
}

TEST_CASE("Replica snapshots reject equal-revision divergence and restore previous content", "[security][tenancy][replica]")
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
	policyB["bindings"].append(makeInlineBinding("b-rev", "team-a", "allow", {"apps"}, {"edit"},
												 makeSubjects({makeSubject("principal", "p-rev")})));
	const auto previous = store.replicationSnapshotJson();
	REQUIRE_THROWS_AS(store.applyReplicatedSnapshot(policyB), ConflictException);
	REQUIRE(store.revision() == ownerRevision);
	policyB["revision"] = Json::UInt64(ownerRevision + 1);
	REQUIRE(store.applyReplicatedSnapshot(policyB));
	REQUIRE(store.revision() == ownerRevision + 1);

	Engine::SubjectContext ctx;
	REQUIRE(engine.decide(appsRequest("p-rev", "edit", "team-a", "app", "", 11, ctx)).allow);

	// Coordinator failure rolls the tenancy policy back to the previous content and the previous owner revision.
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

	// A restore that returns to the same revision with different content must still invalidate the compiled cache.
	auto disallow = store.replicationSnapshotJson();
	disallow["bindings"] = Json::Value(Json::arrayValue);
	REQUIRE(store.restoreReplicatedSnapshot(disallow));
	REQUIRE(store.revision() == ownerRevision + 1);
	REQUIRE_FALSE(engine.decide(appsRequest("p-rev", "edit", "team-a", "app", "", 11, ctx)).allow);
}

TEST_CASE("legacy global app registration and run permissions remain subject to explicit deny", "[security][engine]")
{
	auto &store = TenancyStore::instance();
	auto policy = makePolicy(store.revision() + 1);
	policy["bindings"].append(makeInlineBinding("b-deny-edit", "default", "deny", {"apps"}, {"edit"},
												makeSubjects({makeSubject("principal", "p-legacy")}), {"blocked-app"}));
	policy["bindings"].append(makeInlineBinding("b-deny-run", "default", "deny", {"apps"}, {"run"},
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
	policy["bindings"].append(makeRoleBinding("b-limited-admin", "team-a", "allow", "namespace-admin",
											  makeSubjects({makeSubject("principal", "p-admin")}), {"only-app"}));
	policy["bindings"].append(makeRoleBinding("b-full-admin", "team-b", "allow", "namespace-admin",
											  makeSubjects({makeSubject("principal", "p-admin")})));
	REQUIRE(store.applyReplicatedSnapshot(policy));
	REQUIRE_FALSE(store.hasNamespaceAdminBinding("p-admin", "team-a"));
	REQUIRE(store.hasNamespaceAdminBinding("p-admin", "team-b"));
	policy["revision"] = Json::UInt64(store.revision() + 1);
	policy["bindings"][0].removeMember("resourceNames");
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
	group.definition["members"].append("p-roundtrip");
	TenancyStore::PolicyChange binding;
	binding.kind = TenancyStore::PolicyChange::Kind::RoleBinding;
	binding.name = "b-roundtrip";
	binding.definition = makeRoleBinding("b-roundtrip", "team-a", "allow", "app-viewer",
										 makeSubjects({makeSubject("group", "roundtrip-group")}));
	REQUIRE(store.applyPolicyChanges({group, binding}, expected));
	REQUIRE(store.groupJson("roundtrip-group")["members"][0].asString() == "p-roundtrip");
	REQUIRE(store.bindingJson("b-roundtrip")["subjects"][0]["name"].asString() == "roundtrip-group");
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
	REQUIRE(store.namespaceJson("team-a")["uid"].asString() == "generation-one");
	auto recreated = makePolicy(store.revision() + 1);
	recreated["namespaces"]["team-a"]["uid"] = "generation-two";
	REQUIRE(store.applyReplicatedSnapshot(recreated));
	REQUIRE(store.namespaceJson("team-a")["uid"].asString() == "generation-two");
}

TEST_CASE("namespace create mints a fresh uid on each recreation", "[security][tenancy][lifecycle]")
{
	// Regression: the uid was derived from the name alone, so delete+recreate repeated the uid and orphaned Apps could pass the generation check.
	auto &store = TenancyStore::instance();
	Json::Value def;
	def["name"] = "team-gen";
	def["description"] = "generation uid test";
	store.createNamespace(def);
	const auto firstUid = store.namespaceJson("team-gen")["uid"].asString();
	REQUIRE_FALSE(firstUid.empty());
	store.deleteNamespace("team-gen", true);
	store.createNamespace(def);
	const auto secondUid = store.namespaceJson("team-gen")["uid"].asString();
	REQUIRE_FALSE(secondUid.empty());
	REQUIRE(secondUid != firstUid);
	store.deleteNamespace("team-gen", true);
}

// Cluster node discovery: the owner keys every follower by the replication
// token label, online status follows the pull cadence, invalid announcements
// never replace a valid record, and the follower cache survives by age.
#include "../../src/daemon/security/ClusterNodes.h"
#include <catch.hpp>
#include <chrono>
#include <string>

namespace
{
	using Clock = std::chrono::steady_clock;

	Json::Value findNode(const Json::Value &payload, const std::string &name)
	{
		if (payload.isMember("nodes") && payload["nodes"].isArray())
		{
			for (const auto &node : payload["nodes"])
			{
				if (node.isObject() && node.isMember("name") && node["name"].asString() == name)
					return node;
			}
		}
		return Json::Value(Json::nullValue);
	}
} // namespace

TEST_CASE("ClusterNodes validators reject unsafe advertised addresses", "[security][cluster]")
{
	REQUIRE(ClusterNodes::sanitizeHost("appmesh_slave1") == "appmesh_slave1");
	REQUIRE(ClusterNodes::sanitizeHost(" 10.0.0.5 ") == "10.0.0.5");
	REQUIRE(ClusterNodes::sanitizeHost("[fe80::1]") == "[fe80::1]");
	REQUIRE(ClusterNodes::sanitizeHost("").empty());
	REQUIRE(ClusterNodes::sanitizeHost("https://host").empty());
	REQUIRE(ClusterNodes::sanitizeHost("host/path").empty());
	REQUIRE(ClusterNodes::sanitizeHost("host name").empty());
	REQUIRE(ClusterNodes::sanitizeHost("host,evil").empty());
	REQUIRE(ClusterNodes::sanitizeHost("-leading").empty());
	REQUIRE(ClusterNodes::sanitizeHost("double..dot").empty());
	REQUIRE(ClusterNodes::sanitizeHost(std::string(254, 'a')).empty());

	REQUIRE(ClusterNodes::parsePort("6060") == 6060);
	REQUIRE(ClusterNodes::parsePort("65535") == 65535);
	REQUIRE(ClusterNodes::parsePort("0") == 0);
	REQUIRE(ClusterNodes::parsePort("65536") == 0);
	REQUIRE(ClusterNodes::parsePort("60a") == 0);
	REQUIRE(ClusterNodes::parsePort("") == 0);

	REQUIRE(ClusterNodes::parseInterval("30") == 30);
	REQUIRE(ClusterNodes::parseInterval("1") == ClusterNodes::MIN_INTERVAL_SECONDS);
	REQUIRE(ClusterNodes::parseInterval("99999") == ClusterNodes::MAX_INTERVAL_SECONDS);
	REQUIRE(ClusterNodes::parseInterval("0") == 0);
	REQUIRE(ClusterNodes::parseInterval("x") == 0);
}

TEST_CASE("ClusterNodes owner records followers under the credential label", "[security][cluster]")
{
	auto &nodes = ClusterNodes::instance();
	nodes.reset();
	nodes.configure("owner", "appmesh_master", 6060);
	const auto now = Clock::now();

	REQUIRE(nodes.observeFollower("appmesh_slave1", "appmesh_slave1", "6060", "30", now));
	const auto payload = nodes.ownerNodesJson(now);
	REQUIRE(payload["nodes"].size() == 2);
	const auto self = findNode(payload, "appmesh_master");
	REQUIRE_FALSE(self.isNull());
	REQUIRE(self["host"].asString() == "appmesh_master");
	REQUIRE(self["role"].asString() == "owner");
	REQUIRE(self["online"].asBool());
	REQUIRE(self["self"].asBool());
	const auto follower = findNode(payload, "appmesh_slave1");
	REQUIRE_FALSE(follower.isNull());
	REQUIRE(follower["host"].asString() == "appmesh_slave1");
	REQUIRE(follower["address"].asString() == "appmesh_slave1:6060");
	REQUIRE(follower["role"].asString() == "follower");
	REQUIRE(follower["online"].asBool());
	REQUIRE_FALSE(follower["self"].asBool());

	// The node name is the credential label, not anything the follower claims.
	REQUIRE(nodes.observeFollower("vault-label", "10.0.0.7", "6061", "10", now));
	const auto labeled = nodes.ownerNodesJson(now);
	const auto labelNode = findNode(labeled, "vault-label");
	REQUIRE_FALSE(labelNode.isNull());
	REQUIRE(labelNode["host"].asString() == "10.0.0.7");
	REQUIRE(labelNode["port"].asInt() == 6061);
	nodes.reset();
}

TEST_CASE("ClusterNodes rejects invalid announcements without overwriting a valid record", "[security][cluster]")
{
	auto &nodes = ClusterNodes::instance();
	nodes.reset();
	nodes.configure("owner", "appmesh_master", 6060);
	const auto now = Clock::now();
	REQUIRE(nodes.observeFollower("appmesh_slave1", "appmesh_slave1", "6060", "30", now));

	REQUIRE_FALSE(nodes.observeFollower("appmesh_slave1", "https://evil.example", "6060", "30", now));
	REQUIRE_FALSE(nodes.observeFollower("appmesh_slave1", "appmesh_slave1", "99999", "30", now));
	REQUIRE_FALSE(nodes.observeFollower("new-node", "bad host", "6060", "30", now));
	// A pull from a daemon that sends no node headers is not an error record.
	REQUIRE_FALSE(nodes.observeFollower("old-node", "", "", "", now));

	const auto payload = nodes.ownerNodesJson(now);
	REQUIRE(payload["nodes"].size() == 2);
	const auto follower = findNode(payload, "appmesh_slave1");
	REQUIRE_FALSE(follower.isNull());
	REQUIRE(follower["host"].asString() == "appmesh_slave1");
	REQUIRE(follower["port"].asInt() == 6060);
	REQUIRE(findNode(payload, "new-node").isNull());
	REQUIRE(findNode(payload, "old-node").isNull());
	nodes.reset();
}

TEST_CASE("ClusterNodes marks a follower offline after three missed pull intervals", "[security][cluster]")
{
	auto &nodes = ClusterNodes::instance();
	nodes.reset();
	nodes.configure("owner", "appmesh_master", 6060);
	const auto start = Clock::now();
	REQUIRE(nodes.observeFollower("appmesh_slave1", "appmesh_slave1", "6060", "10", start));

	const auto stillOnline = findNode(nodes.ownerNodesJson(start + std::chrono::seconds(29)), "appmesh_slave1");
	REQUIRE_FALSE(stillOnline.isNull());
	REQUIRE(stillOnline["online"].asBool());
	REQUIRE(stillOnline["last_seen_seconds"].asInt64() == 29);

	const auto offline = findNode(nodes.ownerNodesJson(start + std::chrono::seconds(31)), "appmesh_slave1");
	REQUIRE_FALSE(offline.isNull());
	REQUIRE_FALSE(offline["online"].asBool());

	const auto self = findNode(nodes.ownerNodesJson(start + std::chrono::hours(24)), "appmesh_master");
	REQUIRE_FALSE(self.isNull());
	REQUIRE(self["online"].asBool());
	nodes.reset();
}

TEST_CASE("ClusterNodes follower serves the cached owner list and marks itself", "[security][cluster]")
{
	using namespace std::chrono;
	auto &nodes = ClusterNodes::instance();
	nodes.reset();
	nodes.configure("owner", "appmesh_master", 6060);
	const auto start = Clock::now();
	REQUIRE(nodes.observeFollower("appmesh_slave1", "appmesh_slave1", "6060", "30", start));
	REQUIRE(nodes.observeFollower("appmesh_slave2", "appmesh_slave2", "6060", "10", start + seconds(5)));
	const auto snapshot = nodes.ownerNodesJson(start + seconds(5));

	nodes.reset();
	nodes.configure("follower", "appmesh_slave1", 6060, "https://appmesh_master:6063");
	REQUIRE(nodes.applyOwnerSnapshot(snapshot, start + seconds(5)));
	const auto view = nodes.nodesJson(start + seconds(15));
	REQUIRE(view["nodes"].size() == 3);

	const auto self = findNode(view, "appmesh_slave1");
	REQUIRE_FALSE(self.isNull());
	REQUIRE(self["self"].asBool());
	REQUIRE(self["online"].asBool());
	const auto peer = findNode(view, "appmesh_slave2");
	REQUIRE_FALSE(peer.isNull());
	REQUIRE_FALSE(peer["self"].asBool());
	REQUIRE(peer["online"].asBool());
	const auto owner = findNode(view, "appmesh_master");
	REQUIRE_FALSE(owner.isNull());
	REQUIRE(owner["role"].asString() == "owner");
	REQUIRE(owner["online"].asBool());

	// Age continues after the cache write: the peer's 10s cadence expires at 30s,
	// while the local node stays online.
	const auto stale = nodes.nodesJson(start + seconds(40));
	REQUIRE(stale["nodes"].size() == 3);
	REQUIRE(findNode(stale, "appmesh_slave1")["online"].asBool());
	REQUIRE_FALSE(findNode(stale, "appmesh_slave2")["online"].asBool());
	REQUIRE(findNode(stale, "appmesh_master")["online"].asBool());

	// A malformed update is rejected and the previous cache stays intact.
	Json::Value malformed(Json::objectValue);
	malformed["nodes"] = "not-an-array";
	REQUIRE_FALSE(nodes.applyOwnerSnapshot(malformed, start + seconds(41)));
	REQUIRE(nodes.nodesJson(start + seconds(41))["nodes"].size() == 3);
	nodes.reset();
}

TEST_CASE("ClusterNodes falls back to self and the configured owner before the first pull", "[security][cluster]")
{
	auto &nodes = ClusterNodes::instance();
	nodes.reset();
	nodes.configure("follower", "appmesh_slave1", 6060, "https://appmesh_master:6063");
	const auto view = nodes.nodesJson();
	REQUIRE(view["nodes"].size() == 2);
	const auto self = findNode(view, "appmesh_slave1");
	REQUIRE_FALSE(self.isNull());
	REQUIRE(self["role"].asString() == "follower");
	REQUIRE(self["self"].asBool());
	REQUIRE(self["online"].asBool());
	const auto owner = findNode(view, "appmesh_master");
	REQUIRE_FALSE(owner.isNull());
	REQUIRE(owner["role"].asString() == "owner");
	REQUIRE(owner["port"].asInt() == 6060);
	REQUIRE_FALSE(owner["online"].asBool());

	nodes.reset();
	nodes.configure("standalone", "solo-host", 6060);
	const auto solo = nodes.nodesJson();
	REQUIRE(solo["nodes"].size() == 1);
	REQUIRE(solo["nodes"][0]["role"].asString() == "standalone");
	REQUIRE(solo["nodes"][0]["self"].asBool());
	REQUIRE(solo["nodes"][0]["online"].asBool());
	nodes.reset();
}

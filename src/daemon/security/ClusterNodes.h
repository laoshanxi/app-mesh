#pragma once

#include <chrono>
#include <cstddef>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <json/json.h>

/// In-memory cluster membership learned from authorization replication pulls.
///
/// A follower announces its advertised host and port on each pull; the owner
/// keys the announcement by the token label from the pull credential and
/// returns the node list with the policy snapshot. Followers cache that list,
/// so every node answers GET /appmesh/cluster/nodes locally. A node without
/// replication reports itself only.
class ClusterNodes
{
public:
	static constexpr int DEFAULT_PORT = 6060;
	static constexpr int DEFAULT_INTERVAL_SECONDS = 30;
	static constexpr int MIN_INTERVAL_SECONDS = 5;
	static constexpr int MAX_INTERVAL_SECONDS = 3600;
	static constexpr int OFFLINE_INTERVAL_MULTIPLIER = 3;
	static constexpr int STALE_RETENTION_SECONDS = 3600;
	static constexpr std::size_t MAX_FOLLOWERS = 256;

	inline static constexpr const char *ENV_ADVERTISE_HOST = "APPMESH_CLUSTER_ADVERTISE_HOST";
	inline static constexpr const char *ENV_ADVERTISE_PORT = "APPMESH_CLUSTER_ADVERTISE_PORT";

	static ClusterNodes &instance();

	struct LocalNode
	{
		std::string role; // owner | follower | standalone
		std::string host;
		int port = DEFAULT_PORT;
		std::string ownerSource;
	};

	/// Validators; empty string / 0 means invalid.
	static std::string sanitizeHost(const std::string &value);
	static int parsePort(const std::string &value);
	/// Clamped to [MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS]; 0 means invalid.
	static int parseInterval(const std::string &value);

	LocalNode localNode();
	/// Test seam: replace the environment-derived local identity.
	void configure(const std::string &role, const std::string &host, int port, const std::string &ownerSource = "");
	void reset();

	/// Owner side: record a follower from an authorized pull. Invalid input
	/// leaves the previous record untouched.
	bool observeFollower(const std::string &label, const std::string &hostHeader, const std::string &portHeader,
						 const std::string &intervalHeader, std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

	/// Owner side: node list for the replication snapshot.
	Json::Value ownerNodesJson(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());
	/// Follower side: adopt the node list carried by the owner snapshot.
	bool applyOwnerSnapshot(const Json::Value &nodes, std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());
	/// Any node: local view served by GET /appmesh/cluster/nodes.
	Json::Value nodesJson(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

private:
	ClusterNodes() = default;

	struct Follower
	{
		std::string label;
		std::string host;
		int port = DEFAULT_PORT;
		int intervalSeconds = DEFAULT_INTERVAL_SECONDS;
		std::chrono::steady_clock::time_point lastSeen;
	};

	struct CachedNode
	{
		std::string name;
		std::string host;
		std::string role;
		int port = DEFAULT_PORT;
		int intervalSeconds = DEFAULT_INTERVAL_SECONDS;
		bool onlineAtSnapshot = true;
		long long ageSecondsAtSnapshot = 0;
	};

	LocalNode localNodeLocked();
	Json::Value ownerNodesJsonLocked(std::chrono::steady_clock::time_point now);
	Json::Value nodeJson(const std::string &name, const std::string &host, int port, const std::string &role, bool online,
						 bool self, int intervalSeconds, long long ageSeconds) const;

	mutable std::mutex m_mutex;
	bool m_configured = false;
	LocalNode m_local;
	std::map<std::string, Follower> m_followers;
	bool m_hasOwnerSnapshot = false;
	std::vector<CachedNode> m_ownerNodes;
	std::chrono::steady_clock::time_point m_ownerSnapshotAt;
};

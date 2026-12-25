#include "ClusterNodes.h"

#include "../../common/Utility.h"
#include "../../common/os/net.h"
#include "../Configuration.h"
#include "AuthReplicationTokens.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iterator>

namespace
{
	constexpr std::size_t MAX_HOST_LENGTH = 253;
	constexpr std::size_t MAX_NODE_NAME_LENGTH = 128;
	constexpr std::size_t MAX_ROLE_LENGTH = 32;
	const char *ROLE_OWNER = "owner";
	const char *ROLE_FOLLOWER = "follower";
	const char *ROLE_STANDALONE = "standalone";

	bool hostEquals(const std::string &left, const std::string &right)
	{
		const auto lower = [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); };
		return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin(), [&lower](char a, char b)
														 { return lower(a) == lower(b); });
	}

	/// Host part of a replication source URL (scheme://host[:port]/path).
	std::string hostFromSourceUrl(const std::string &source)
	{
		auto start = source.find("://");
		start = start == std::string::npos ? 0 : start + 3;
		const auto end = source.find('/', start);
		auto authority = source.substr(start, end == std::string::npos ? std::string::npos : end - start);
		if (const auto at = authority.rfind('@'); at != std::string::npos)
			authority = authority.substr(at + 1);
		if (!authority.empty() && authority.front() == '[')
		{
			const auto close = authority.find(']');
			return close == std::string::npos ? std::string() : authority.substr(0, close + 1);
		}
		if (const auto colon = authority.find(':'); colon != std::string::npos)
			authority = authority.substr(0, colon);
		return authority;
	}

	bool parseDigits(const std::string &text, long long &value)
	{
		if (text.empty() || text.size() > 10)
			return false;
		value = 0;
		for (const char c : text)
		{
			if (c < '0' || c > '9')
				return false;
			value = value * 10 + (c - '0');
		}
		return true;
	}

	bool isOnline(long long ageSeconds, int intervalSeconds)
	{
		return ageSeconds <= static_cast<long long>(intervalSeconds) * ClusterNodes::OFFLINE_INTERVAL_MULTIPLIER;
	}

	std::string sanitizeRole(const std::string &value)
	{
		const auto role = Utility::stdStringTrim(value);
		if (role.empty() || role.size() > MAX_ROLE_LENGTH)
			return {};
		for (const char c : role)
		{
			const unsigned char uc = static_cast<unsigned char>(c);
			if (!std::isalnum(uc) && c != '-' && c != '_')
				return {};
		}
		return role;
	}

	std::string detectRole(const std::string &ownerSource)
	{
		if (!ownerSource.empty())
			return ROLE_FOLLOWER;
		const auto source = Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_SOURCE);
		const auto vaultAddress = source == "vault" ? Utility::getenvTrimmed(AuthReplication::ENV_VAULT_ADDR) : std::string();
		if (!Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_FILE).empty() || !vaultAddress.empty())
			return ROLE_OWNER;
		return ROLE_STANDALONE;
	}
} // namespace

ClusterNodes &ClusterNodes::instance()
{
	static ClusterNodes nodes;
	return nodes;
}

std::string ClusterNodes::sanitizeHost(const std::string &value)
{
	const auto host = Utility::stdStringTrim(value);
	if (host.empty() || host.size() > MAX_HOST_LENGTH)
		return {};
	if (host.front() == '[')
	{
		if (host.size() < 4 || host.back() != ']')
			return {};
		for (std::size_t i = 1; i + 1 < host.size(); ++i)
		{
			const unsigned char uc = static_cast<unsigned char>(host[i]);
			if (!std::isxdigit(uc) && host[i] != ':' && host[i] != '.')
				return {};
		}
		return host;
	}
	for (const char c : host)
	{
		const unsigned char uc = static_cast<unsigned char>(c);
		if (!std::isalnum(uc) && c != '.' && c != '-' && c != '_')
			return {};
	}
	if (host.front() == '.' || host.front() == '-' || host.back() == '.' || host.back() == '-' ||
		host.find("..") != std::string::npos)
		return {};
	return host;
}

int ClusterNodes::parsePort(const std::string &value)
{
	long long port = 0;
	if (!parseDigits(Utility::stdStringTrim(value), port) || port < 1 || port > 65535)
		return 0;
	return static_cast<int>(port);
}

int ClusterNodes::parseInterval(const std::string &value)
{
	long long seconds = 0;
	if (!parseDigits(Utility::stdStringTrim(value), seconds) || seconds <= 0)
		return 0;
	return static_cast<int>(std::clamp<long long>(seconds, MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS));
}

ClusterNodes::LocalNode ClusterNodes::localNode()
{
	std::lock_guard<std::mutex> guard(m_mutex);
	return localNodeLocked();
}

ClusterNodes::LocalNode ClusterNodes::localNodeLocked()
{
	if (m_configured)
		return m_local;

	const static char fname[] = "ClusterNodes::localNode() ";
	LocalNode local;
	local.ownerSource = Utility::getenvTrimmed(AuthReplication::ENV_FROM);
	local.role = detectRole(local.ownerSource);

	const auto configuredHost = Utility::getenvTrimmed(ENV_ADVERTISE_HOST);
	local.host = sanitizeHost(configuredHost);
	if (local.host.empty() && !configuredHost.empty())
		LOG_WAR << fname << "ignoring invalid " << ENV_ADVERTISE_HOST << " value";
	if (local.host.empty())
	{
		local.host = sanitizeHost(net::hostname());
		if (local.host.empty())
			local.host = "localhost";
	}

	const auto configuredPort = Utility::getenvTrimmed(ENV_ADVERTISE_PORT);
	local.port = parsePort(configuredPort);
	if (local.port == 0 && !configuredPort.empty())
		LOG_WAR << fname << "ignoring invalid " << ENV_ADVERTISE_PORT << " value";
	if (local.port == 0)
	{
		const auto config = Configuration::instance();
		const auto port = config ? config->getRestListenPort() : 0;
		local.port = port > 0 && port <= 65535 ? port : DEFAULT_PORT;
	}
	m_local = local;
	m_configured = true;
	return m_local;
}

void ClusterNodes::configure(const std::string &role, const std::string &host, int port, const std::string &ownerSource)
{
	std::lock_guard<std::mutex> guard(m_mutex);
	m_local.role = role;
	m_local.host = host;
	m_local.port = port;
	m_local.ownerSource = ownerSource;
	m_configured = true;
}

void ClusterNodes::reset()
{
	std::lock_guard<std::mutex> guard(m_mutex);
	m_configured = false;
	m_local = LocalNode{};
	m_followers.clear();
	m_hasOwnerSnapshot = false;
	m_ownerNodes.clear();
	m_ownerSnapshotAt = {};
}

bool ClusterNodes::observeFollower(const std::string &label, const std::string &hostHeader, const std::string &portHeader,
								   const std::string &intervalHeader, std::chrono::steady_clock::time_point now)
{
	const static char fname[] = "ClusterNodes::observeFollower() ";
	const auto hostText = Utility::stdStringTrim(hostHeader);
	const auto portText = Utility::stdStringTrim(portHeader);
	const auto intervalText = Utility::stdStringTrim(intervalHeader);
	// Pulls from daemons without node announcement carry none of the headers.
	if (hostText.empty() && portText.empty() && intervalText.empty())
		return false;
	if (!AuthReplication::isValidLabel(label))
	{
		LOG_WAR << fname << "rejecting node announcement: invalid replication label";
		return false;
	}
	const auto host = sanitizeHost(hostText);
	if (host.empty())
	{
		LOG_WAR << fname << "rejecting node <" << label << ">: missing or invalid advertised host";
		return false;
	}
	int port = DEFAULT_PORT;
	if (!portText.empty())
	{
		port = parsePort(portText);
		if (port == 0)
		{
			LOG_WAR << fname << "rejecting node <" << label << ">: invalid advertised port";
			return false;
		}
	}
	int intervalSeconds = DEFAULT_INTERVAL_SECONDS;
	if (!intervalText.empty())
	{
		const auto parsed = parseInterval(intervalText);
		if (parsed == 0)
			LOG_WAR << fname << "node <" << label << "> sent an invalid pull interval; assuming " << DEFAULT_INTERVAL_SECONDS
					<< "s";
		else
			intervalSeconds = parsed;
	}

	std::lock_guard<std::mutex> guard(m_mutex);
	for (auto it = m_followers.begin(); it != m_followers.end();)
	{
		const auto age = std::chrono::duration_cast<std::chrono::seconds>(now - it->second.lastSeen).count();
		const auto retention = std::max<long long>(STALE_RETENTION_SECONDS, static_cast<long long>(it->second.intervalSeconds) * 10);
		it = age > retention ? m_followers.erase(it) : std::next(it);
	}
	const bool known = m_followers.find(label) != m_followers.end();
	if (!known && m_followers.size() >= MAX_FOLLOWERS)
	{
		LOG_WAR << fname << "rejecting node <" << label << ">: follower table is full";
		return false;
	}
	m_followers[label] = Follower{label, host, port, intervalSeconds, now};
	return true;
}

Json::Value ClusterNodes::nodeJson(const std::string &name, const std::string &host, int port, const std::string &role,
								   bool online, bool self, int intervalSeconds, long long ageSeconds) const
{
	Json::Value node(Json::objectValue);
	node["name"] = name;
	node["host"] = host;
	node["port"] = port;
	node["address"] = host + ":" + std::to_string(port);
	node["role"] = role;
	node["online"] = online;
	node["self"] = self;
	node["interval_seconds"] = intervalSeconds;
	if (ageSeconds >= 0)
		node["last_seen_seconds"] = Json::Int64(ageSeconds);
	return node;
}

Json::Value ClusterNodes::ownerNodesJsonLocked(std::chrono::steady_clock::time_point now)
{
	const auto &local = localNodeLocked();
	Json::Value nodes(Json::arrayValue);
	nodes.append(nodeJson(local.host, local.host, local.port, local.role, true, true, DEFAULT_INTERVAL_SECONDS, 0));
	for (const auto &entry : m_followers)
	{
		const auto &follower = entry.second;
		const auto age = std::max<long long>(
			0, std::chrono::duration_cast<std::chrono::seconds>(now - follower.lastSeen).count());
		nodes.append(nodeJson(follower.label, follower.host, follower.port, ROLE_FOLLOWER, isOnline(age, follower.intervalSeconds),
							  false, follower.intervalSeconds, age));
	}
	Json::Value result(Json::objectValue);
	result["nodes"] = nodes;
	return result;
}

Json::Value ClusterNodes::ownerNodesJson(std::chrono::steady_clock::time_point now)
{
	std::lock_guard<std::mutex> guard(m_mutex);
	return ownerNodesJsonLocked(now);
}

bool ClusterNodes::applyOwnerSnapshot(const Json::Value &nodes, std::chrono::steady_clock::time_point now)
{
	const static char fname[] = "ClusterNodes::applyOwnerSnapshot() ";
	if (!nodes.isObject() || !nodes.isMember("nodes") || !nodes["nodes"].isArray())
	{
		LOG_WAR << fname << "ignoring malformed ClusterNodes section in the owner snapshot";
		return false;
	}
	std::vector<CachedNode> parsed;
	for (const auto &node : nodes["nodes"])
	{
		if (parsed.size() >= MAX_FOLLOWERS)
			break;
		if (!node.isObject() || !node["name"].isString() || !node["host"].isString() || !node["port"].isIntegral())
		{
			LOG_WAR << fname << "skipping malformed node entry";
			continue;
		}
		const auto name = Utility::stdStringTrim(node["name"].asString());
		const auto host = sanitizeHost(node["host"].asString());
		const auto portValue = node["port"].asInt64();
		const auto role = node.isMember("role") && node["role"].isString() ? sanitizeRole(node["role"].asString()) : std::string();
		if (name.empty() || name.size() > MAX_NODE_NAME_LENGTH || host.empty() || portValue < 1 || portValue > 65535 ||
			role.empty())
		{
			LOG_WAR << fname << "skipping invalid node entry";
			continue;
		}
		CachedNode cached;
		cached.name = name;
		cached.host = host;
		cached.port = static_cast<int>(portValue);
		cached.role = role;
		if (node.isMember("interval_seconds") && node["interval_seconds"].isIntegral())
			cached.intervalSeconds = static_cast<int>(std::clamp<std::int64_t>(
				node["interval_seconds"].asInt64(), MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS));
		if (node.isMember("online") && node["online"].isBool())
			cached.onlineAtSnapshot = node["online"].asBool();
		if (node.isMember("last_seen_seconds") && node["last_seen_seconds"].isIntegral())
			cached.ageSecondsAtSnapshot = std::max<std::int64_t>(0, node["last_seen_seconds"].asInt64());
		parsed.push_back(std::move(cached));
	}
	std::lock_guard<std::mutex> guard(m_mutex);
	m_ownerNodes = std::move(parsed);
	m_ownerSnapshotAt = now;
	m_hasOwnerSnapshot = true;
	return true;
}

Json::Value ClusterNodes::nodesJson(std::chrono::steady_clock::time_point now)
{
	std::lock_guard<std::mutex> guard(m_mutex);
	const auto local = localNodeLocked();
	if (local.role == ROLE_OWNER)
		return ownerNodesJsonLocked(now);

	Json::Value nodes(Json::arrayValue);
	if (local.role == ROLE_FOLLOWER && m_hasOwnerSnapshot)
	{
		const auto elapsed =
			std::max<long long>(0, std::chrono::duration_cast<std::chrono::seconds>(now - m_ownerSnapshotAt).count());
		bool selfSeen = false;
		for (const auto &cached : m_ownerNodes)
		{
			const auto self = hostEquals(cached.host, local.host) && cached.port == local.port;
			selfSeen = selfSeen || self;
			const auto age = self ? 0 : cached.ageSecondsAtSnapshot + elapsed;
			const auto online = self || (cached.onlineAtSnapshot && isOnline(age, cached.intervalSeconds));
			nodes.append(nodeJson(cached.name, cached.host, cached.port, cached.role, online, self, cached.intervalSeconds, age));
		}
		if (!selfSeen)
			nodes.append(nodeJson(local.host, local.host, local.port, ROLE_FOLLOWER, true, true, DEFAULT_INTERVAL_SECONDS, 0));
	}
	else if (local.role == ROLE_FOLLOWER)
	{
		// First start before the first owner snapshot: self plus the configured owner.
		nodes.append(nodeJson(local.host, local.host, local.port, ROLE_FOLLOWER, true, true, DEFAULT_INTERVAL_SECONDS, 0));
		const auto ownerHost = sanitizeHost(hostFromSourceUrl(local.ownerSource));
		if (!ownerHost.empty())
		{
			Json::Value owner(Json::objectValue);
			owner["name"] = ownerHost;
			owner["host"] = ownerHost;
			owner["port"] = DEFAULT_PORT;
			owner["address"] = ownerHost + ":" + std::to_string(DEFAULT_PORT);
			owner["role"] = ROLE_OWNER;
			owner["online"] = false;
			owner["self"] = false;
			owner["interval_seconds"] = DEFAULT_INTERVAL_SECONDS;
			nodes.append(owner);
		}
	}
	else
	{
		nodes.append(nodeJson(local.host, local.host, local.port, ROLE_STANDALONE, true, true, DEFAULT_INTERVAL_SECONDS, 0));
	}

	Json::Value result(Json::objectValue);
	result["nodes"] = nodes;
	return result;
}

#pragma once

#include <cstdint>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

class AuthorizationStore;
class TenancyStore;

/// Deployment env names for the policy replication source; the single
/// spelling of every key. The legacy line has no pull worker (AuthReplicator)
/// yet; the stores and the snapshot journal honor the same knobs so the
/// owner/follower semantics match main when the REST surface wires them.
namespace AuthReplication
{
const char *const ENV_FROM = "APPMESH_AUTH_REPLICATION_FROM";
const char *const ENV_TOKEN_FILE = "APPMESH_AUTH_REPLICATION_TOKEN_FILE";
const char *const ENV_CA = "APPMESH_AUTH_REPLICATION_CA";
const char *const ENV_INTERVAL = "APPMESH_AUTH_REPLICATION_INTERVAL";
} // namespace AuthReplication

class ReplicationSnapshot
{
public:
	static const std::int64_t VERSION = 2;
	static const char *const ATOMIC_CAPABILITY;

	static std::recursive_mutex &mutex();
	static nlohmann::json capture(const AuthorizationStore &authorization, const TenancyStore &tenancy);
	static bool apply(AuthorizationStore &authorization, TenancyStore &tenancy, const nlohmann::json &root);
	static nlohmann::json recoveredSection(const char *section);
	static std::string contentHash(const nlohmann::json &root);
};

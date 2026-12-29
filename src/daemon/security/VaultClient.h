#pragma once

#include <string>
#include <vector>

#include "AuthReplicationTokens.h"

class VaultClient
{
public:
	struct Config
	{
		std::string address;   ///< scheme://host:port, e.g. http://appmesh_vault:8200
		std::string tokenFile; ///< credential file: one line static token, two lines AppRole (role_id, secret_id)
		/// HTTPS verify on by default (APPMESH_VAULT_TLS_SKIP_VERIFY opts out); caPath falls back to APPMESH_VAULT_CACERT.
		bool verifyServer = true;
		std::string caPath;
	};

	/// Throws std::runtime_error on transport/HTTP failure; revoked entries are skipped, an empty store lists as none.
	static std::vector<AuthReplication::AcceptedToken> listReplicationTokens(const Config &config);

	/// Reads one follower's token (label = KV key); throws on failure, a missing entry returns empty.
	static std::string readReplicationToken(const Config &config, const std::string &label);

	/// TLS posture follows `config` (https verifies by default).
	static std::string loginAppRole(const Config &config, const std::string &roleId, const std::string &secretId);

	static constexpr const char *KV_MOUNT = "secret";
	static constexpr const char *KV_PATH = "appmesh/replication";
};

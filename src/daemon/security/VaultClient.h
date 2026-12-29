#pragma once

#include <string>
#include <vector>

#include "AuthReplicationTokens.h"

class VaultClient
{
public:
	struct Config
	{
		std::string address;   // scheme://host:port, e.g. http://appmesh_vault:8200
		std::string tokenFile; // access credential file: one line = static service
							   // token; two lines = AppRole (role_id, secret_id)
		/// https verification, on by default; APPMESH_VAULT_TLS_SKIP_VERIFY opts out,
		/// an empty caPath falls back to APPMESH_VAULT_CACERT then the system store.
		bool verifyServer = true;
		std::string caPath;
	};

	/// Throws std::runtime_error on transport or HTTP failure; an entry whose
	/// data was deleted (revoked) is skipped, an empty store lists as none.
	static std::vector<AuthReplication::AcceptedToken> listReplicationTokens(const Config &config);

	/// Reads one follower's own token (label = KV key). Throws on transport
	/// or HTTP failure; a missing entry returns an empty token.
	static std::string readReplicationToken(const Config &config, const std::string &label);

	/// TLS posture follows `config` (https verifies by default).
	static std::string loginAppRole(const Config &config, const std::string &roleId, const std::string &secretId);

	static constexpr const char *KV_MOUNT = "secret";
	static constexpr const char *KV_PATH = "appmesh/replication";
};

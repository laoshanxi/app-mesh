#pragma once

#include <string>
#include <vector>

#include "AuthReplicationTokens.h"

/// Thin Vault KV-v2 reader for the replication token source; the daemon never writes, so Vault
/// stays the single source of truth. Every call fails closed: an outage rejects pulls.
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

	/// Lists every follower token as (token, label); one KV entry per label.
	/// Throws std::runtime_error on transport/HTTP failure; revoked entries are skipped, an empty store lists as none.
	static std::vector<AuthReplication::AcceptedToken> listReplicationTokens(const Config &config);

	/// Reads one follower's token (label = KV key); throws on failure, a missing entry returns empty.
	static std::string readReplicationToken(const Config &config, const std::string &label);

	/// AppRole machine login: exchanges (role_id, secret_id) for a Vault client token, the standard
	/// issuance path for non-human identities. TLS posture follows `config` (https verifies by default).
	static std::string loginAppRole(const Config &config, const std::string &roleId, const std::string &secretId);

	/// KV v2 mount and path prefix used by both the engine and the operator tooling.
	static constexpr const char *KV_MOUNT = "secret";
	static constexpr const char *KV_PATH = "appmesh/replication";
};

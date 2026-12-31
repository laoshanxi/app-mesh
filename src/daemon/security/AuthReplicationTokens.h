#pragma once

#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

/// Per-follower tokens for the owner's policy snapshot endpoint; one bearer per line, re-read on every request.
namespace AuthReplication
{
	// Deployment env names for the replication token source; the single spelling of every key
	// (daemon reads live in AuthReplicator, RestHandler, AuthorizationStore and VaultClient).
	inline constexpr const char *ENV_FROM = "APPMESH_AUTH_REPLICATION_FROM";
	inline constexpr const char *ENV_TOKEN_FILE = "APPMESH_AUTH_REPLICATION_TOKEN_FILE";
	inline constexpr const char *ENV_CA = "APPMESH_AUTH_REPLICATION_CA";
	inline constexpr const char *ENV_INTERVAL = "APPMESH_AUTH_REPLICATION_INTERVAL";
	inline constexpr const char *ENV_TOKEN_SOURCE = "APPMESH_AUTH_REPLICATION_TOKEN_SOURCE";
	inline constexpr const char *ENV_VAULT_ADDR = "APPMESH_AUTH_REPLICATION_TOKEN_VAULT_ADDR";
	inline constexpr const char *ENV_VAULT_TOKEN_FILE = "APPMESH_AUTH_REPLICATION_TOKEN_VAULT_TOKEN_FILE";
	inline constexpr const char *ENV_LABEL = "APPMESH_AUTH_REPLICATION_LABEL";

	struct AcceptedToken
	{
		std::string token;
		std::string label;
	};

	/// Parse the token file; unlabeled tokens get the audit label "shared".
	std::vector<AcceptedToken> parseTokenFile(const std::string &fileContent);

	/// Constant-time match of the bearer against the accepted set; returns the matched label or empty.
	std::string matchToken(const std::vector<AcceptedToken> &tokens, const std::string &presented);

	std::string matchToken(const std::string &fileContent, const std::string &presented);

	/// True when the follower label holds only letters, digits, '.', '_' or '-'.
	/// Same whitelist the shell tooling applies, so an operator typo fails in the tooling
	/// instead of building a Vault URL the label was never meant for.
	bool isValidLabel(const std::string &label);

	// Vault read pacing of the labeled replication match; both stay below the follower pull
	// interval, so legit pulls re-verify while sub-spacing bursts dedupe.
	inline constexpr std::chrono::seconds LABEL_READ_SPACING{3};
	inline constexpr std::chrono::seconds LABEL_VERIFY_BACKSTOP{15};

	/// Owner-side per-label cache of Vault-read replication tokens: spacing and backstop key
	/// off each label's own last read, never a shared timestamp.
	class ReplicationLabelCache
	{
	public:
		/// Cached token with both gates evaluated at now; empty token when absent, mayReadVault grants a Vault read.
		struct Entry
		{
			std::string token;
			bool verifiedRecently = false;
			bool mayReadVault = true;
		};
		Entry lookup(const std::string &label, std::chrono::steady_clock::time_point now) const;
		/// Record a Vault read as the label's fresh value; bounded map resists unknown-label floods.
		void store(const std::string &label, const std::string &token, std::chrono::steady_clock::time_point now);
		void clear();
		/// Test seam: assert the flood bound; production code never polls sizes.
		size_t size() const;

	private:
		struct Cached
		{
			std::string token;
			std::chrono::steady_clock::time_point refreshedAt;
		};
		static constexpr size_t LABEL_LIMIT = 64;
		mutable std::mutex m_mutex;
		std::unordered_map<std::string, Cached> m_labels;
	};
}

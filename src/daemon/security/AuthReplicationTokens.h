#pragma once

#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

/// Per-follower replication tokens for the owner's policy snapshot endpoint.
///
/// The token file holds one accepted bearer per line, with an audit label
/// after whitespace:
///
///     77a1...d0 slave1     per-follower token, revocable alone
///     9f3c...e1            unlabeled shared or per-follower token
///     # comment lines are ignored
///
/// A single-token line without a label is accepted (the shared file and the
/// per-follower single-token files have no label column) and audited as
/// "shared". Revoking one follower is a file edit: the endpoint re-reads the
/// file on every request.
namespace AuthReplication
{
// Deployment env names for the replication token source; the single spelling
// of every key (daemon reads live in AuthReplicator, RestHandler,
// AuthorizationStore and VaultClient).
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

/// Parses the token file content; unlabeled tokens get the audit label "shared".
std::vector<AcceptedToken> parseTokenFile(const std::string &fileContent);

/// Constant-time match of the presented bearer against an explicit accepted
/// set (file or Vault sourced). Every entry is compared, without early exit,
/// so the matching position is not observable through timing. Returns the
/// matched label, or an empty string when nothing matches.
std::string matchToken(const std::vector<AcceptedToken> &tokens, const std::string &presented);

/// File-content convenience wrapper: parse, then match.
std::string matchToken(const std::string &fileContent, const std::string &presented);

/// True when the follower label holds only letters, digits, '.', '_' or '-'.
/// The same whitelist the shell tooling applies, so an operator typo fails in
/// the tooling instead of building a Vault URL the label was never meant for.
bool isValidLabel(const std::string &label);

// Vault read pacing of the labeled replication match; both stay below the
// follower pull interval, so legit pulls re-verify while sub-spacing bursts dedupe.
inline constexpr std::chrono::seconds LABEL_READ_SPACING{3};
inline constexpr std::chrono::seconds LABEL_VERIFY_BACKSTOP{15};

/// Owner-side per-label cache of Vault-read replication tokens: spacing and
/// backstop key off each label's own last read, never a shared timestamp.
class ReplicationLabelCache
{
public:
	/// The label's cached token with both gates evaluated at now; token is
	/// empty without an entry, mayReadVault grants a Vault read.
	struct Entry
	{
		std::string token;
		bool verifiedRecently = false;
		bool mayReadVault = true;
	};
	Entry lookup(const std::string &label, std::chrono::steady_clock::time_point now) const;
	/// Record a Vault read as the label's fresh value; bounds the map so an
	/// unknown-label flood cannot grow it without limit.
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
} // namespace AuthReplication

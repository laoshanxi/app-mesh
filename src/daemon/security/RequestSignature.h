#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>

/// Canonical signing string: METHOD, raw path, sorted query, body sha256 hex, timestamp, and nonce joined by "\n".
class RequestSignature
{
public:
	struct Verification
	{
		bool signedRequest = false; ///< the four signature headers were present
		bool valid = false;
		std::string principalId; ///< API key owner, set when valid
		std::string reason;
	};

	/// Verify one request; `window` bounds |now - X-Timestamp| (clamped to [1, 3600] by configuration).
	static Verification verify(const std::string &method, const std::string &path, const std::string &query,
							   const std::uint8_t *body, std::size_t bodySize, const std::string &keyId,
							   const std::string &timestamp, const std::string &nonce, const std::string &signature,
							   std::chrono::seconds window);
	static Verification verifyWithSecret(const std::string &secret, const std::string &method, const std::string &path,
										 const std::string &query, const std::uint8_t *body, std::size_t bodySize,
										 const std::string &timestamp, const std::string &nonce,
										 const std::string &signature, std::chrono::seconds window);

	static std::string canonicalQuery(const std::map<std::string, std::string> &query);
	static std::string canonicalString(const std::string &method, const std::string &path, const std::string &query,
									   const std::string &bodySha256Hex, const std::string &timestamp,
									   const std::string &nonce);
	static std::string sign(const std::string &secret, const std::string &canonical);
	static std::string sha256Hex(const void *data, std::size_t size);

	/// Nonce wire shape: non-empty, at most 128 bytes, no embedded whitespace.
	static bool isNonceShape(const std::string &value);
};

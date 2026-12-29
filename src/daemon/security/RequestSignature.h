#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>

/// Canonical string (both sides must build this byte-for-byte):
///   METHOD + "\n" + path + "\n" + sortedQuery + "\n" + sha256hex(body) + "\n"
///   + timestamp + "\n" + nonce
/// - path: the request URI path as carried (before '?', not percent-decoded)
/// - sortedQuery: query map entries "k=v" joined with '&', sorted by key then
///   value; empty string when there is no query
/// - body: raw request bytes; streamed file uploads sign the empty string
///   (documented exemption)
class RequestSignature
{
public:
	struct Verification
	{
		bool signedRequest = false; // the four signature headers were present
		bool valid = false;
		std::string principalId; // API key owner, set when valid
		std::string reason;
	};

	/// Verifies one request. `window` bounds the accepted |now - X-Timestamp|
	/// distance; it is clamped to [1, 3600] seconds by the caller configuration.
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

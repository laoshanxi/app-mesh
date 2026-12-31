#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

#include "../security/HMACVerifier.h"

/// HTTP header carrying the upload ticket on the redeem request.
#define UPLOAD_TICKET_HTTP_HEADER "X-File-Upload-Ticket"

/// Node-local, single-use upload ticket; redeem must reach the issuing node, so both hops forward to the same target.
/// The signing key lives only in process memory: a daemon restart invalidates every outstanding ticket.
class UploadTicket
{
public:
	/// Wire prefix of every issued ticket.
	static constexpr const char *PREFIX = "amupl1.";
	static constexpr std::int64_t MIN_TTL_SECONDS = 30;
	static constexpr std::int64_t MAX_TTL_SECONDS = 300;
	static constexpr std::size_t MAX_TICKET_SIZE = 4096;

	struct Claims
	{
		std::string filePath;
		bool overwrite = false;
		std::string principalId;
		std::string jti;
		std::int64_t issuedAt = 0;
		std::int64_t expiresAt = 0;
	};

	static UploadTicket &instance();

	/// Signs a ticket bound to (filePath, overwrite, principalId) and records its jti as redeemable;
	/// throws std::invalid_argument on bad input, std::runtime_error when the pending cache is full.
	std::pair<std::string, Claims> issue(const std::string &filePath, bool overwrite, const std::string &principalId,
										 std::int64_t ttlSeconds);

	/// Verifies signature, lifetime and the (path, overwrite) binding, then consumes the ticket
	/// atomically (a second redeem of the same jti fails); throws std::domain_error with the reason.
	Claims redeem(const std::string &ticket, const std::string &expectedPath, bool expectedOverwrite);

	std::size_t pendingCount() const;

private:
	UploadTicket() = default;

	UploadTicket(const UploadTicket &) = delete;
	UploadTicket &operator=(const UploadTicket &) = delete;

	static std::string base64UrlEncode(const std::string &value);
	static std::string base64UrlDecode(const std::string &value);

	void sweepLocked(std::int64_t nowSeconds);

	// Hard cap so issued-but-never-redeemed tickets cannot grow the cache unbounded; expired entries sweep first.
	static constexpr std::size_t MAX_PENDING_TICKETS = 10000;

	// Process-local signing key (generatePassword-backed, memory only).
	HMACVerifier m_hmac;
	mutable std::mutex m_mutex;
	std::unordered_map<std::string, std::int64_t> m_pending;
};

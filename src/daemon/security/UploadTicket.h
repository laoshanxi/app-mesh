// src/daemon/security/UploadTicket.h
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <utility>

#include "HMACVerifier.h"

/// HTTP header carrying the upload ticket on the redeem request.
#define UPLOAD_TICKET_HTTP_HEADER "X-File-Upload-Ticket"

/// Daemon-local, single-use upload ticket for the signed-upload flow.
///
/// POST /appmesh/files/upload-url (bearer + file-upload permission) issues a
/// ticket bound to (path, overwrite, issuing principal, one-time jti) with a
/// short TTL; the redeem route POST /appmesh/files/redeem accepts it in lieu
/// of the bearer. The signing key lives in the HMACVerifier member: generated
/// in process memory and never persisted or shared, so a daemon restart
/// invalidates every outstanding ticket (harmless at this TTL).
///
/// Tickets are node-local: the redeem request must reach the node that issued
/// the ticket. Forwarding both hops to the same target keeps that invariant.
class UploadTicket
{
public:
	static UploadTicket &instance();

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

	/// Signs a ticket bound to (filePath, overwrite, principalId) and records
	/// its jti as redeemable. Throws std::invalid_argument on bad input and
	/// std::runtime_error when the pending-ticket cache is full.
	std::pair<std::string, Claims> issue(const std::string &filePath, bool overwrite, const std::string &principalId,
										 std::int64_t ttlSeconds);

	/// Verifies signature, lifetime and the (path, overwrite) binding, then
	/// consumes the ticket atomically: a second redeem of the same jti fails.
	/// Throws std::domain_error with the rejection reason.
	Claims redeem(const std::string &ticket, const std::string &expectedPath, bool expectedOverwrite);

	/// Exposed for tests: tickets currently awaiting redemption.
	std::size_t pendingCount() const;

private:
	UploadTicket() = default;

	static std::string base64UrlEncode(const std::string &value);
	static std::string base64UrlDecode(const std::string &value);

	void sweepLocked(std::int64_t nowSeconds);

	/// Hard cap so issued-but-never-redeemed tickets cannot grow the cache
	/// unbounded; expired entries are swept first (ReplayGuard precedent).
	static constexpr std::size_t MAX_PENDING_TICKETS = 10000;

	// Process-local signing key (generatePassword-backed, memory only).
	HMACVerifier m_hmac;

	mutable std::mutex m_mutex;
	std::map<std::string, std::int64_t> m_pending; // jti -> expiresAt

	UploadTicket(const UploadTicket &) = delete;
	UploadTicket &operator=(const UploadTicket &) = delete;
};

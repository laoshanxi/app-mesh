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

/// Daemon-local, single-use upload ticket for the signed-upload flow.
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

	std::pair<std::string, Claims> issue(const std::string &filePath, bool overwrite, const std::string &principalId,
										 std::int64_t ttlSeconds);

	Claims redeem(const std::string &ticket, const std::string &expectedPath, bool expectedOverwrite);

	std::size_t pendingCount() const;

private:
	UploadTicket() = default;

	static std::string base64UrlEncode(const std::string &value);
	static std::string base64UrlDecode(const std::string &value);

	void sweepLocked(std::int64_t nowSeconds);

	static constexpr std::size_t MAX_PENDING_TICKETS = 10000;

	HMACVerifier m_hmac;

	mutable std::mutex m_mutex;
	std::unordered_map<std::string, std::int64_t> m_pending;

	UploadTicket(const UploadTicket &) = delete;
	UploadTicket &operator=(const UploadTicket &) = delete;
};

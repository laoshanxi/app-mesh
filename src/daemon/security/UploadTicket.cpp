// src/daemon/security/UploadTicket.cpp
#include "UploadTicket.h"

#include <algorithm>
#include <chrono>
#include <stdexcept>

#include <nlohmann/json.hpp>

#include "../../common/Utility.h"
#include "../../common/json.h"

namespace
{
	constexpr std::int64_t MAX_CLOCK_SKEW_SECONDS = 30;

	std::int64_t nowSeconds()
	{
		return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
	}
}

UploadTicket &UploadTicket::instance()
{
	static UploadTicket singleton;
	return singleton;
}

std::pair<std::string, UploadTicket::Claims> UploadTicket::issue(const std::string &filePath, bool overwrite,
																 const std::string &principalId, std::int64_t ttlSeconds)
{
	if (filePath.empty() || principalId.empty())
		throw std::invalid_argument("upload ticket bindings must be non-empty");
	if (ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS)
		throw std::invalid_argument("upload ticket lifetime must be between 30 and 300 seconds");

	Claims claims;
	claims.filePath = filePath;
	claims.overwrite = overwrite;
	claims.principalId = principalId;
	claims.jti = Utility::uuid();
	claims.issuedAt = nowSeconds();
	claims.expiresAt = claims.issuedAt + ttlSeconds;

	{
		std::lock_guard<std::mutex> lock(m_mutex);
		sweepLocked(claims.issuedAt);
		if (m_pending.size() >= MAX_PENDING_TICKETS)
			throw std::runtime_error("too many pending upload tickets");
		m_pending.emplace(claims.jti, claims.expiresAt);
	}

	nlohmann::json payload;
	payload["v"] = 1;
	payload["path"] = claims.filePath;
	payload["overwrite"] = claims.overwrite;
	payload["sub"] = claims.principalId;
	payload["jti"] = claims.jti;
	payload["iat"] = claims.issuedAt;
	payload["exp"] = claims.expiresAt;

	const auto encoded = base64UrlEncode(JSON::dump(payload));
	const std::string signingInput = std::string(PREFIX) + encoded;
	return std::make_pair(signingInput + "." + m_hmac.generateHMAC(signingInput), claims);
}

UploadTicket::Claims UploadTicket::redeem(const std::string &ticket, const std::string &expectedPath, bool expectedOverwrite)
{
	static const auto prefixLength = std::char_traits<char>::length(PREFIX);
	if (ticket.size() <= prefixLength || ticket.size() > MAX_TICKET_SIZE ||
		ticket.compare(0, prefixLength, PREFIX) != 0)
		throw std::domain_error("upload ticket format is invalid");

	const auto signatureSeparator = ticket.rfind('.');
	if (signatureSeparator == std::string::npos || signatureSeparator <= prefixLength ||
		signatureSeparator + 1 >= ticket.size())
		throw std::domain_error("upload ticket format is invalid");

	const auto signingInput = ticket.substr(0, signatureSeparator);
	if (!m_hmac.verifyHMAC(signingInput, ticket.substr(signatureSeparator + 1)))
		throw std::domain_error("upload ticket signature is invalid");

	Claims claims;
	try
	{
		const auto payload = nlohmann::json::parse(base64UrlDecode(signingInput.substr(prefixLength)));
		if (!payload.is_object() || payload.value("v", 0) != 1)
			throw std::domain_error("upload ticket version is invalid");

		claims.filePath = payload.at("path").get<std::string>();
		claims.overwrite = payload.at("overwrite").get<bool>();
		claims.principalId = payload.at("sub").get<std::string>();
		claims.jti = payload.at("jti").get<std::string>();
		claims.issuedAt = payload.at("iat").get<std::int64_t>();
		claims.expiresAt = payload.at("exp").get<std::int64_t>();

		if (claims.filePath.empty() || claims.principalId.empty() || claims.jti.empty())
			throw std::domain_error("upload ticket binding is invalid");
		const auto now = nowSeconds();
		if (claims.issuedAt > now + MAX_CLOCK_SKEW_SECONDS || claims.expiresAt <= now ||
			claims.expiresAt <= claims.issuedAt || claims.expiresAt - claims.issuedAt > MAX_TTL_SECONDS)
			throw std::domain_error("upload ticket is expired or has an invalid lifetime");
		if (claims.filePath != expectedPath || claims.overwrite != expectedOverwrite)
			throw std::domain_error("upload ticket does not match this upload");

		std::lock_guard<std::mutex> lock(m_mutex);
		sweepLocked(now);
		const auto pending = m_pending.find(claims.jti);
		if (pending == m_pending.end())
			// Replay, a ticket issued before a daemon restart, or a forged jti.
			throw std::domain_error("upload ticket was already used or is unknown");
		m_pending.erase(pending);
		return claims;
	}
	catch (const std::domain_error &)
	{
		throw;
	}
	catch (const std::exception &)
	{
		throw std::domain_error("upload ticket payload is invalid");
	}
}

std::size_t UploadTicket::pendingCount() const
{
	std::lock_guard<std::mutex> lock(m_mutex);
	return m_pending.size();
}

void UploadTicket::sweepLocked(std::int64_t now)
{
	for (auto it = m_pending.begin(); it != m_pending.end();)
	{
		if (it->second <= now)
			it = m_pending.erase(it);
		else
			++it;
	}
}

std::string UploadTicket::base64UrlEncode(const std::string &value)
{
	auto encoded = Utility::encode64(value);
	std::replace(encoded.begin(), encoded.end(), '+', '-');
	std::replace(encoded.begin(), encoded.end(), '/', '_');
	while (!encoded.empty() && encoded.back() == '=')
		encoded.pop_back();
	return encoded;
}

std::string UploadTicket::base64UrlDecode(const std::string &value)
{
	if (value.empty() ||
		value.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != std::string::npos)
		throw std::domain_error("upload ticket encoding is invalid");
	auto encoded = value;
	std::replace(encoded.begin(), encoded.end(), '-', '+');
	std::replace(encoded.begin(), encoded.end(), '_', '/');
	encoded.append((4 - encoded.size() % 4) % 4, '=');
	return Utility::decode64(encoded);
}

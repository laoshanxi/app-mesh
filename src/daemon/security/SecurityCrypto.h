// src/daemon/security/SecurityCrypto.h
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "../../common/Utility.h"

/// Digest, HMAC, and clock helpers shared by the daemon security modules.
namespace SecurityCrypto
{
	inline std::int64_t nowSeconds()
	{
		return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
			.count();
	}

	// Bound std::stoll input and reject non-decimal timestamps.
	inline bool isDigits(const std::string &value)
	{
		return !value.empty() && value.size() <= 12 &&
			   std::all_of(value.begin(), value.end(), [](unsigned char c) { return c >= '0' && c <= '9'; });
	}

	// Lowercase hex SHA-256 over a byte range; false when OpenSSL fails.
	inline bool sha256Hex(const void *data, std::size_t size, std::string &hexOutput)
	{
		unsigned char digest[EVP_MAX_MD_SIZE] = {0};
		unsigned int digestLength = 0;
		if (EVP_Digest(data, size, digest, &digestLength, EVP_sha256(), nullptr) != 1)
			return false;
		hexOutput = Utility::toHex(digest, digestLength);
		return true;
	}

	// Lowercase hex HMAC-SHA256 over a byte range; false when OpenSSL fails.
	inline bool hmacSha256Hex(const std::string &key, const void *data, std::size_t size, std::string &hexOutput)
	{
		unsigned char mac[EVP_MAX_MD_SIZE] = {0};
		unsigned int macLength = 0;
		if (HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), static_cast<const unsigned char *>(data), size,
				 mac, &macLength) == nullptr)
			return false;
		hexOutput = Utility::toHex(mac, macLength);
		return true;
	}
} // namespace SecurityCrypto

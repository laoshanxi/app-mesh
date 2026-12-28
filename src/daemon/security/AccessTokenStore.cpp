#include "AccessTokenStore.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <stdexcept>

#include "../../common/Utility.h"

namespace
{
	const size_t MAX_TOKEN_LENGTH = 512;
	const char *TOKEN_ID_CHARS = "0123456789abcdef";

	bool validTokenId(const std::string &id)
	{
		if (id.size() < 16 || id.size() > 64)
			return false;
		return id.find_first_not_of(TOKEN_ID_CHARS) == std::string::npos;
	}

	bool hexString(const std::string &value, size_t length)
	{
		if (value.size() != length)
			return false;
		for (const char ch : value)
		{
			const bool digit = ch >= '0' && ch <= '9';
			const bool lower = ch >= 'a' && ch <= 'f';
			if (!digit && !lower)
				return false;
		}
		return true;
	}

	bool constantTimeEqual(const std::string &left, const std::string &right)
	{
		if (left.size() != right.size())
			return false;
		unsigned char diff = 0;
		for (size_t i = 0; i < left.size(); ++i)
			diff |= static_cast<unsigned char>(left[i] ^ right[i]);
		return diff == 0;
	}

	std::map<std::string, std::string> readFields(const std::filesystem::path &path)
	{
		std::ifstream input(path, std::ios::binary);
		if (!input)
			throw std::domain_error("access token is invalid or expired");
		std::map<std::string, std::string> fields;
		std::string line;
		size_t total = 0;
		while (std::getline(input, line))
		{
			total += line.size() + 1;
			if (total > 4096)
				throw std::domain_error("access token is invalid or expired");
			if (!line.empty() && line.back() == '\r')
				line.pop_back();
			const auto equals = line.find('=');
			if (equals == std::string::npos)
				continue;
			fields[line.substr(0, equals)] = line.substr(equals + 1);
		}
		return fields;
	}

	std::int64_t parseTimestamp(const std::string &value)
	{
		try
		{
			size_t consumed = 0;
			const auto parsed = std::stoll(value, &consumed);
			if (consumed != value.size() || parsed <= 0)
				throw std::domain_error("access token is invalid or expired");
			return parsed;
		}
		catch (const std::domain_error &)
		{
			throw;
		}
		catch (const std::exception &)
		{
			throw std::domain_error("access token is invalid or expired");
		}
	}
} // namespace

AccessTokenStore::AccessTokenStore(std::string directory) : m_directory(std::move(directory)) {}

std::string AccessTokenStore::defaultDirectory()
{
	return (std::filesystem::path(Utility::getWorkDir()) / "auth" / "tokens").string();
}

bool AccessTokenStore::isAccessToken(const std::string &token)
{
	return token.compare(0, std::string(PREFIX).size(), PREFIX) == 0;
}

const std::string &AccessTokenStore::directory() const { return m_directory; }

std::string AccessTokenStore::resolve(const std::string &token) const
{
	if (!isAccessToken(token) || token.size() > MAX_TOKEN_LENGTH)
		throw std::domain_error("access token is invalid or expired");
	const std::string rest = token.substr(std::string(PREFIX).size());
	const auto separator = rest.find('_');
	if (separator == std::string::npos || separator == 0 || separator + 1 >= rest.size())
		throw std::domain_error("access token is invalid or expired");
	const std::string tokenId = rest.substr(0, separator);
	if (!validTokenId(tokenId))
		throw std::domain_error("access token is invalid or expired");

	const std::filesystem::path path = std::filesystem::path(m_directory) / (tokenId + ".token");
	std::error_code ec;
	const auto status = std::filesystem::symlink_status(path, ec);
	if (ec || !std::filesystem::is_regular_file(status))
		throw std::domain_error("access token is invalid or expired");

	const auto fields = readFields(path);
	const auto tokenIdField = fields.find("token_id");
	const auto principalField = fields.find("principal");
	const auto hashField = fields.find("token_sha256");
	const auto expiresField = fields.find("expires_at");
	if (tokenIdField == fields.end() || principalField == fields.end() || hashField == fields.end() ||
		expiresField == fields.end() || tokenIdField->second != tokenId || !hexString(hashField->second, 64) ||
		principalField->second.empty() || principalField->second == "system:appmesh")
		throw std::domain_error("access token is invalid or expired");

	const std::string digest = Utility::sha256Hex(token);
	if (!constantTimeEqual(digest, hashField->second))
		throw std::domain_error("access token is invalid or expired");

	const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
						 .count();
	if (now >= parseTimestamp(expiresField->second))
		throw std::domain_error("access token is invalid or expired");
	return principalField->second;
}

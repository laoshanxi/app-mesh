#pragma once

#include <string>

/// Node-local bearer tokens (appmesh-auth.sh access-token) backed by SHA-256 hash files with expiry and principal status.
class AccessTokenStore
{
public:
	static constexpr const char *PREFIX = "ampt_";

	explicit AccessTokenStore(std::string directory = defaultDirectory());

	static std::string defaultDirectory();
	static bool isAccessToken(const std::string &token);

	/// Bound principal ID for a valid, unexpired, unrevoked token; throws std::domain_error otherwise.
	std::string resolve(const std::string &token) const;
	const std::string &directory() const;

private:
	std::string m_directory;
};

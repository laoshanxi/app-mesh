#pragma once

#include <string>

/// Node-local bearer access tokens issued by the local admin command
/// (appmesh-auth.sh access-token). Each token is stored as a SHA-256 hash
/// file under <WorkDir>/auth/tokens; validity follows the file's existence,
/// expiry timestamp, and the bound principal's status.
class AccessTokenStore
{
public:
	static constexpr const char *PREFIX = "ampt_";

	explicit AccessTokenStore(std::string directory = defaultDirectory());

	static std::string defaultDirectory();
	static bool isAccessToken(const std::string &token);

	/// Return the bound principal ID for a valid, unexpired, unrevoked token;
	/// throw std::domain_error otherwise.
	std::string resolve(const std::string &token) const;

	const std::string &directory() const;

private:
	std::string m_directory;
};

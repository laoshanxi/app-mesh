
#include "user.h"

#include <limits>
#include <memory>
#include <pwd.h>
#include <unistd.h>
#include <vector>

#include "../Utility.h"

namespace os
{

	std::optional<std::pair<unsigned int, unsigned int>> getUidByName(const std::string &userName)
	{
		const static char fname[] = "os::getUidByName() ";

		if (userName.empty())
		{
			LOG_ERR << fname << "Empty username provided";
			return std::nullopt;
		}

		struct passwd pwd;
		struct passwd *result = nullptr;
		static auto bufsize = ::sysconf(_SC_GETPW_R_SIZE_MAX);
		if (bufsize == -1)
			bufsize = 16384;
		std::shared_ptr<char> buff(new char[bufsize], std::default_delete<char[]>());
		::getpwnam_r(userName.c_str(), &pwd, buff.get(), bufsize, &result);
		if (result)
		{
			return std::make_pair(static_cast<unsigned int>(pwd.pw_uid), static_cast<unsigned int>(pwd.pw_gid));
		}

		if (const auto numeric = parseNumericId(userName))
		{
			if (*numeric > std::numeric_limits<uid_t>::max())
			{
				LOG_ERR << fname << "Numeric UID out of range: " << userName;
				return std::nullopt;
			}
			::getpwuid_r(static_cast<uid_t>(*numeric), &pwd, buff.get(), bufsize, &result);
			if (result)
			{
				return std::make_pair(static_cast<unsigned int>(pwd.pw_uid), static_cast<unsigned int>(pwd.pw_gid));
			}
			const auto numericUid = static_cast<unsigned int>(*numeric);
			LOG_DBG << fname << "User name not in passwd db, accepting numeric UID: " << userName;
			return std::make_pair(numericUid, numericUid);
		}

		LOG_ERR << fname << "User does not exist: " << userName;
		return std::nullopt;
	}

	uid_t getUid() { return ::getuid(); }

	std::string getUsernameByUid(uid_t uid)
	{
		const static char fname[] = "os::getUsernameByUid() ";

		if (uid == static_cast<uid_t>(-1))
		{
			LOG_WAR << fname << "Invalid UID provided";
			return "";
		}

		long bufsize = sysconf(_SC_GETPW_R_SIZE_MAX);
		if (bufsize == -1)
			bufsize = 16384;

		std::vector<char> buffer(bufsize);
		struct passwd pwd;
		struct passwd *result = nullptr;

		int ret = getpwuid_r(uid, &pwd, buffer.data(), buffer.size(), &result);

		if (ret == 0 && result != nullptr)
		{
			LOG_DBG << fname << "User name for " << uid << " is " << pwd.pw_name;
			return std::string(pwd.pw_name);
		}

		LOG_WAR << fname << "User not found for UID: " << uid;
		return "";
	}

}

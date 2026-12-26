// src/common/os/user.h
#pragma once

#include <algorithm>
#include <exception>
#include <optional>
#include <string>
#include <utility>

#include "models.h" // for uid_t

namespace os
{
	/// Decimal-only numeric user/group id; no value for non-digits or overflow.
	inline std::optional<unsigned long> parseNumericId(const std::string &value)
	{
		if (value.empty() || !std::all_of(value.begin(), value.end(), [](char c) { return c >= '0' && c <= '9'; }))
			return std::nullopt;
		try
		{
			return std::stoul(value);
		}
		catch (const std::exception &)
		{
			return std::nullopt;
		}
	}

	/// SID to UID conversion for Windows simulation.
	unsigned int hashSidToUid(const std::string &sidString);

	/// Resolve a user name to its (uid, gid); no value when the user is unknown.
	std::optional<std::pair<unsigned int, unsigned int>> getUidByName(const std::string &userName);

	/// Get uid for current process.
	uid_t getUid();

	std::string getUsernameByUid(uid_t uid = getUid());

} // namespace os

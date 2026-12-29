#pragma once

#if !defined(_WIN32)
#include <string>
#include <sys/types.h>

namespace os
{
	bool chown(const std::string &path, uid_t uid, gid_t gid, bool recursive = false);
	bool chown(const std::string &path, std::string user, std::string group = "", bool recursive = false);
	/// Ownership change through an open descriptor, immune to path swaps.
	bool fchown(int fd, std::string user, std::string group = "");
}
#endif

#pragma once

#if !defined(_WIN32)
#include <string>
#include <sys/types.h>

namespace os
{
	bool chown(const std::string &path, uid_t uid, gid_t gid, bool recursive = false);
	bool chown(const std::string &path, std::string user, std::string group = "", bool recursive = false);
	// Same ownership change through an already-open descriptor: no path resolution, so a jail-verified fd cannot be redirected by a path swap.
	bool fchown(int fd, std::string user, std::string group = "");
}
#endif

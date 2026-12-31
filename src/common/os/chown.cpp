#include "chown.h"

#if !defined(_WIN32)
#include <cstring>
#include <fts.h>
#include <grp.h>
#include <limits>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#endif

#include "../Utility.h"
#include "linux.h"

namespace
{
	// Resolves user/group names against the baseline uid/gid; returns false on unknown user, keeps the baseline gid when the group is unresolvable.
	bool resolveOwnership(uid_t &uid, gid_t &gid, const std::string &user, const std::string &group)
	{
		if (!user.empty())
		{
			if (auto ids = os::getUidByName(user))
			{
				uid = ids->first;
				gid = ids->second;
			}
			else
			{
				LOG_ERR << "os::resolveOwnership() Failed to get user information for '" << user << "'";
				return false;
			}
		}

		if (!group.empty())
		{
			static const auto bufsize = []()
			{
				long size = sysconf(_SC_GETGR_R_SIZE_MAX);
				return (size == -1) ? 16384 : size;
			}();

			std::vector<char> buffer(bufsize);
			struct group grp;
			struct group *result = nullptr;

			int err = ::getgrnam_r(group.c_str(), &grp, buffer.data(), buffer.size(), &result);
			if (err != 0)
			{
				LOG_WAR << "os::resolveOwnership() Failed to get group information for '" << group << "': "
						<< std::strerror(err);
			}
			else if (result == nullptr)
			{
				// Mirror getUidByName: a purely numeric group name is accepted as a literal GID, since containers
				// often lack a passwd/group entry for the host UID/GID but chown(2) still takes the raw value.
				if (const auto numeric = os::parseNumericId(group))
				{
					if (*numeric > std::numeric_limits<gid_t>::max())
					{
						LOG_WAR << "os::resolveOwnership() Numeric GID out of range: " << group;
					}
					else
					{
						gid = static_cast<gid_t>(*numeric);
						LOG_DBG << "os::resolveOwnership() Group not in passwd db, accepting numeric GID: " << group;
					}
				}
				else
				{
					LOG_WAR << "os::resolveOwnership() Group '" << group << "' not found";
				}
			}
			else
			{
				gid = grp.gr_gid;
			}
		}

		return true;
	}
}

namespace os
{

	/**
	 * @brief Changes owner and group of a file or directory
	 * @param path Path to the file or directory
	 * @param uid User id of the new owner
	 * @param gid Group id of the new group
	 * @param recursive If true, applies changes recursively for directories
	 * @return true if successful, false otherwise
	 */
	bool chown(const std::string &path, uid_t uid, gid_t gid, bool recursive)
	{
		constexpr char fname[] = "os::chown() ";
#if !defined(_WIN32)
		if (path.empty() || !fs::exists(path))
		{
			LOG_ERR << fname << "Path does not exist: " << path;
			return false;
		}
		char *const path_arr[] = {const_cast<char *>(path.c_str()), nullptr};

		const int fts_options = FTS_NOCHDIR | FTS_PHYSICAL;
		std::unique_ptr<FTS, decltype(&::fts_close)> tree(::fts_open(path_arr, fts_options, nullptr), ::fts_close);
		if (tree == nullptr)
		{
			LOG_ERR << fname << "Failed to open path: " << path << ", error: " << last_error_msg();
			return false;
		}

		FTSENT *node;
		while ((node = ::fts_read(tree.get())) != nullptr)
		{
			if (node->fts_level > FTS_ROOTLEVEL && !recursive)
			{
				break;
			}

			switch (node->fts_info)
			{
			case FTS_D:
			case FTS_F:
			case FTS_SL:
			case FTS_SLNONE:
			{
				if (::lchown(node->fts_path, uid, gid) < 0)
				{
					LOG_ERR << fname << "Failed to change ownership of " << node->fts_path
							<< ", error: " << last_error_msg();
					return false;
				}
				LOG_DBG << fname << "Changed ownership of " << node->fts_path << " to uid=" << uid << " gid=" << gid;
				break;
			}

			case FTS_DNR:
			case FTS_ERR:
			case FTS_DC:
			case FTS_NS:
			{
				LOG_ERR << fname << "Failed to process " << node->fts_path << ", error type: " << node->fts_info
						<< ", error: " << std::strerror(node->fts_errno);
				return false;
			}

			default:
				break;
			}
		}

		LOG_DBG << fname << "Successfully changed ownership" << (recursive ? " recursively" : "") << " for " << path;
#endif
		return true;
	}

	/**
	 * @brief Changes owner and group of a file or directory
	 * @param path Path to the file or directory
	 * @param user Username of the new owner (can be empty to keep current)
	 * @param group Group name of the new group (can be empty to keep current)
	 * @param recursive If true, applies changes recursively for directories
	 * @return true if successful, false otherwise
	 */
	bool chown(const std::string &path, std::string user, std::string group, bool recursive)
	{
		constexpr char fname[] = "os::chown() ";
#if !defined(_WIN32)
		if (path.empty())
		{
			LOG_ERR << fname << "Empty path provided";
			return false;
		}

		if (!fs::exists(path))
		{
			LOG_ERR << fname << "Path does not exist: " << path;
			return false;
		}

		struct stat st;
		if (::lstat(path.c_str(), &st) != 0)
		{
			LOG_ERR << fname << "Failed to get file stats for <" << path << ">: " << last_error_msg();
			return false;
		}

		uid_t uid = st.st_uid;
		gid_t gid = st.st_gid;
		if (!resolveOwnership(uid, gid, user, group))
		{
			return false;
		}

		LOG_DBG << fname << "Attempting to change ownership of " << path << " to "
				<< (user.empty() ? "current user" : user) << " (uid=" << uid << ")"
				<< ", group=" << (group.empty() ? "current group" : group) << " (gid=" << gid << ")"
				<< (recursive ? " recursively" : "");

		return chown(path, uid, gid, recursive);
#else
		LOG_DBG << fname << "Skipping ownership change on Windows for path: " << path;
		return true;
#endif
	}

	bool fchown(int fd, std::string user, std::string group)
	{
		constexpr char fname[] = "os::fchown() ";
#if !defined(_WIN32)
		struct stat st;
		if (::fstat(fd, &st) != 0)
		{
			LOG_ERR << fname << "Failed to get file stats for fd <" << fd << ">: " << last_error_msg();
			return false;
		}

		uid_t uid = st.st_uid;
		gid_t gid = st.st_gid;
		if (!resolveOwnership(uid, gid, user, group))
		{
			return false;
		}
		if (::fchown(fd, uid, gid) != 0)
		{
			LOG_ERR << fname << "Failed to change ownership of fd <" << fd << ">: " << last_error_msg();
			return false;
		}
		LOG_DBG << fname << "Changed ownership of fd <" << fd << "> to uid=" << uid << " gid=" << gid;
		return true;
#else
		LOG_DBG << fname << "Skipping ownership change on Windows for fd: " << fd;
		return true;
#endif
	}

}

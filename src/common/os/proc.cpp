#include "proc.h"

#include <chrono>
#include <fstream>
#include <list>
#include <memory>
#include <numeric>
#include <ostream>
#include <sstream>
#include <string>

#if defined(_WIN32)
#include <windows.h>

#include <io.h>
#include <process.h>
#include <psapi.h>
#include <tlhelp32.h>
#else
#include <cerrno>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <libproc.h>
#endif

#include <filesystem>

#include "../Utility.h"
#include "handler.hpp"
#include "malloc.hpp"
#include "models.h"

namespace os
{

	size_t getOpenFileDescriptorCount(pid_t pid)
	{
		const static char fname[] = "os::getOpenFileDescriptorCount() ";
		size_t result = 0;

		if (pid <= 0)
		{
			LOG_WAR << fname << "Invalid PID provided: " << pid << ". PID must be greater than zero.";
			return result;
		}

#if defined(_WIN32)
		HandleRAII hProcess(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid));
		if (!hProcess.valid())
		{
			LOG_WAR << fname << "Failed to open process " << pid << ", error: " << GetLastError();
			return result;
		}

		DWORD handleCount = 0;
		// Windows: handle count approximates open file descriptors.
		if (GetProcessHandleCount(hProcess.get(), &handleCount))
		{
			result = handleCount;
			LOG_DBG << fname << "Found " << result << " handles for process " << pid;
		}
		else
		{
			LOG_WAR << fname << "Failed to get handle count for process " << pid << ", error: " << GetLastError();
		}

#elif defined(__APPLE__)
		// Two-call pattern: query the exact size first; a fixed buffer would truncate when the process holds more fds.
		const int needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
		if (needed <= 0)
		{
			if (errno == ESRCH)
				LOG_WAR << fname << "Process " << pid << " does not exist";
			else
				LOG_WAR << fname << "Failed to size fd list for pid " << pid << ", error: " << last_error_msg();
		}
		else
		{
			std::vector<proc_fdinfo> fdinfo(static_cast<size_t>(needed) / sizeof(proc_fdinfo));
			const int got =
				proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fdinfo.data(), static_cast<int>(fdinfo.size() * sizeof(proc_fdinfo)));
			if (got <= 0)
			{
				LOG_WAR << fname << "Failed to read fd list for pid " << pid << ", error: " << last_error_msg();
			}
			else
			{
				// PROC_PIDLISTFDS already counts every open fd; do NOT add pbi_nfiles from PROC_PIDTASKALLINFO — same count, not a distinct metric.
				result = static_cast<size_t>(got) / sizeof(proc_fdinfo);
				LOG_DBG << fname << "Found " << result << " file descriptors for process " << pid;
			}
		}

#else
		// Count only /proc/pid/fd entries; /proc/pid/maps lines are memory regions, not fds, and would inflate the count.
		const auto procFdPath = std::string("/proc/") + std::to_string(pid) + "/fd";
		try
		{
			if (fs::exists(procFdPath) && ::access(procFdPath.c_str(), R_OK) == 0)
			{
				result = static_cast<size_t>(std::distance(fs::directory_iterator(procFdPath), fs::directory_iterator()));
				LOG_DBG << fname << "Found " << result << " file descriptors for process " << pid;
			}
			else
			{
				LOG_WAR << fname << "Path does not exist or is not readable: " << procFdPath;
			}
		}
		catch (const std::exception &e)
		{
			LOG_WAR << fname << "Error accessing " << procFdPath << ": " << e.what();
		}
#endif

		return result;
	}

	std::optional<uid_t> getProcessUid(pid_t pid)
	{
		const static char fname[] = "os::getProcessUid() ";

		if (pid <= 0)
		{
			LOG_WAR << fname << "Invalid PID: " << pid;
			return std::nullopt;
		}

#if defined(_WIN32)
		HandleRAII hProcess(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid));
		if (!hProcess.valid())
		{
			DWORD error = GetLastError();
			if (error == ERROR_INVALID_PARAMETER)
			{
				LOG_WAR << fname << "Process " << pid << " does not exist";
			}
			else
			{
				LOG_WAR << fname << "Failed to open process " << pid << ", error: " << error;
			}
			return std::nullopt;
		}

		HandleRAII hToken;
		HANDLE tempToken = NULL;
		if (!OpenProcessToken(hProcess.get(), TOKEN_QUERY, &tempToken))
		{
			LOG_WAR << fname << "Failed to open process token for PID " << pid << ", error: " << GetLastError();
			return std::nullopt;
		}
		hToken.reset(tempToken);

		DWORD tokenLength = 0;
		GetTokenInformation(hToken.get(), TokenUser, NULL, 0, &tokenLength);
		if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
		{
			LOG_WAR << fname << "Failed to get token information size for PID " << pid << ", error: " << GetLastError();
			return std::nullopt;
		}

		MallocRAII<TOKEN_USER> tokenUser(static_cast<TOKEN_USER *>(malloc(tokenLength)));
		if (!tokenUser.valid())
		{
			LOG_WAR << fname << "Failed to allocate memory for token user";
			return std::nullopt;
		}

		if (!GetTokenInformation(hToken.get(), TokenUser, tokenUser.get(), tokenLength, &tokenLength))
		{
			LOG_WAR << fname << "Failed to get token information for PID " << pid << ", error: " << GetLastError();
			return std::nullopt;
		}

		// Windows has no UIDs: use the SID's relative identifier (RID) as the UID equivalent.
		PSID_IDENTIFIER_AUTHORITY pIdentifierAuthority = GetSidIdentifierAuthority(tokenUser->User.Sid);
		DWORD subAuthorityCount = *GetSidSubAuthorityCount(tokenUser->User.Sid);
		uid_t uid = 0;

		if (subAuthorityCount > 0)
		{
			uid = *GetSidSubAuthority(tokenUser->User.Sid, subAuthorityCount - 1);
		}

		LOG_DBG << fname << "UID equivalent for process " << pid << " is " << uid;
		return uid;

#elif defined(__linux__)
		std::string procPath = std::string("/proc/") + std::to_string(pid);
		struct stat statBuf;

		if (lstat(procPath.c_str(), &statBuf) != 0)
		{
			if (errno == ENOENT)
			{
				LOG_WAR << fname << "Process " << pid << " does not exist";
			}
			else
			{
				LOG_WAR << fname << "Failed to stat " << procPath << ": " << last_error_msg();
			}
			return std::nullopt;
		}

		if (S_ISLNK(statBuf.st_mode))
		{
			LOG_WAR << fname << "Path is a symbolic link: " << procPath;
			return std::nullopt;
		}

		LOG_DBG << fname << "UID for process " << pid << " is " << statBuf.st_uid;
		return statBuf.st_uid;

#elif defined(__APPLE__)
		struct proc_bsdinfo procInfo;
		if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &procInfo, sizeof(procInfo)) <= 0)
		{
			if (errno == ESRCH)
			{
				LOG_WAR << fname << "Process " << pid << " does not exist";
			}
			else
			{
				LOG_WAR << fname << "Failed to get process info for PID " << pid << ": " << last_error_msg();
			}
			return std::nullopt;
		}

		LOG_DBG << fname << "UID for process " << pid << " is " << procInfo.pbi_uid;
		return procInfo.pbi_uid;

#else
		LOG_WAR << fname << "Unsupported platform";
		return std::nullopt;
#endif
	}

}

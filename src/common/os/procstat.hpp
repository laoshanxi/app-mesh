#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <mutex>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__linux__) || defined(__APPLE__)
#include <sys/types.h>
#include <unistd.h>
#endif

namespace os
{

	// Snapshot of a process (cross-platform process status).
	struct ProcessStatus
	{
		ProcessStatus(pid_t _pid, const std::string &_comm, char _state, pid_t _ppid, pid_t _pgrp, pid_t _session,
					  uint64_t _utime, uint64_t _stime, int64_t _cutime, int64_t _cstime, uint64_t _starttime,
					  uint64_t _vsize, int64_t _rss)
			: pid(_pid), comm(_comm), state(_state), ppid(_ppid), pgrp(_pgrp), session(_session), utime(_utime),
			  stime(_stime), cutime(_cutime), cstime(_cstime), starttime(_starttime), vsize(_vsize), rss(_rss)
		{
		}

		// Get process start time (platform-specific)
		std::chrono::system_clock::time_point getStartTime() const
		{
#if defined(_WIN32)
			return std::chrono::system_clock::from_time_t(static_cast<time_t>(starttime));

#elif defined(__linux__)
			static const long ticks_per_second = []
			{
				long tps = sysconf(_SC_CLK_TCK);
				return (tps > 0) ? tps : 100;
			}();

			double uptime_seconds = 0.0;
			std::ifstream uptime_file("/proc/uptime");
			if (uptime_file)
			{
				uptime_file >> uptime_seconds;
			}

			const time_t system_boot_time = time(nullptr) - static_cast<time_t>(uptime_seconds);

			const double start_time_seconds =
				static_cast<double>(system_boot_time) + (static_cast<double>(starttime) / ticks_per_second);

			return std::chrono::system_clock::from_time_t(static_cast<time_t>(start_time_seconds));

#elif defined(__APPLE__)
			return std::chrono::system_clock::from_time_t(static_cast<time_t>(starttime));
#endif
		}

		const pid_t pid;
		const std::string comm;
		const char state;
		const pid_t ppid;
		const pid_t pgrp;
		const pid_t session;

		const uint64_t utime;
		const uint64_t stime;
		const int64_t cutime;
		const int64_t cstime;
		const uint64_t starttime;
		const uint64_t vsize;
		const int64_t rss;
	};

}

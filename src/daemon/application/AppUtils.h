#pragma once

#include <algorithm>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

enum class STATUS : int
{
	DISABLED = 0,
	ENABLED,
	NOTAVAILABLE
};

enum class PERMISSION : int
{
	GROUP_DENY = 1,
	GROUP_READ = 2,
	GROUP_WRITE = 3,
	OTHER_DENY = 10,
	OTHER_READ = 20,
	OTHER_WRITE = 30
};

/// Crash-loop restart backoff: exponential delay on short-lived runs, reset after a stable run; not thread-safe.
class RestartBackoff
{
public:
	std::chrono::seconds onExit(std::chrono::seconds ranFor)
	{
		constexpr long BASE_SECONDS = 1;
		constexpr long MAX_SECONDS = 300;
		constexpr long STABLE_SECONDS = 60;
		constexpr int MAX_SHIFT = 9;

		if (ranFor.count() >= STABLE_SECONDS)
		{
			m_failures = 0;
			return std::chrono::seconds(0);
		}

		const long secs = BASE_SECONDS << std::min(m_failures, MAX_SHIFT);
		++m_failures;
		return std::chrono::seconds(std::min(secs, MAX_SECONDS));
	}

private:
	int m_failures = 0;
};

std::string normalizeAppName(const std::string &name);

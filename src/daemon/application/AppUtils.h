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
	// Used for temp apps from AppHandler::parseAndRegRunApp and destroyed apps.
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
		constexpr long BASE_SECONDS = 1;    // first backoff step
		constexpr long MAX_SECONDS = 300;   // cap (5 min), as in k8s CrashLoopBackOff
		constexpr long STABLE_SECONDS = 60; // a run lasting this long is healthy -> reset
		constexpr int MAX_SHIFT = 9;        // 1<<9 already exceeds the cap; avoids overflow

		if (ranFor.count() >= STABLE_SECONDS)
		{
			m_failures = 0; // healthy run: next restart is immediate
			return std::chrono::seconds(0);
		}

		const long secs = BASE_SECONDS << std::min(m_failures, MAX_SHIFT);
		++m_failures;
		return std::chrono::seconds(std::min(secs, MAX_SECONDS));
	}

private:
	int m_failures = 0; // consecutive short-lived runs
};

std::string normalizeAppName(const std::string &name);

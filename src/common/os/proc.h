#pragma once

#include <cstddef>
#include <optional>
#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

#include "models.h"

namespace os
{
	inline pid_t getpid()
	{
#if defined(_WIN32)
		return _getpid();
#else
		return ::getpid();
#endif
	}

	size_t getOpenFileDescriptorCount(pid_t pid = getpid());

	std::optional<uid_t> getProcessUid(pid_t pid);

}

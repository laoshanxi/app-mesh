#pragma once

#include <list>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "models.h"
#include "procstat.hpp"

constexpr pid_t INVALID_PID = -1;

namespace os
{
	std::shared_ptr<ProcessStatus> status(pid_t pid);

	std::string cmdline(pid_t pid = 0);

	size_t pagesize();

	/// System-wide snapshot; callers build the subtree they need, which also covers recovered processes that are not our child.
	std::list<Process> processes();
	std::list<Process> processes(const std::vector<pid_t> &rootPids);

	/// Bulk snapshot of rootPid and its descendants; zero returns all visible processes.
	std::list<Process> processSnapshot(pid_t rootPid);
#if defined(__APPLE__)
	std::list<Process> processSnapshot(const std::vector<pid_t> &rootPids);
#endif

	/// Build a Process from a status snapshot (command falls back to comm when cmdline is empty).
	Process makeProcess(const ProcessStatus &status, const std::string &cmdline);

	/// BFS a parent->children map; returns every descendant of rootPid (rootPid excluded).
	std::unordered_set<pid_t> collectDescendants(pid_t rootPid,
												 const std::unordered_map<pid_t, std::vector<pid_t>> &children);
}

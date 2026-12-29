#pragma once

#include <list>
#include <memory>
#include <ostream>
#include <set>

#include "../Utility.h"
#include "linux.h"
#include "proc.h"

namespace os
{
	class ProcessTree
	{
	public:
		const Process process;
		const std::list<ProcessTree> children;

		/// Process subtree rooted at pid, or none if pid is not found in this tree.
		std::shared_ptr<ProcessTree> find(pid_t pid) const;
		bool contains(pid_t pid) const;
		pid_t findLeafPid() const;

		uint64_t totalRssMemBytes() const;
		uint64_t totalFileDescriptors() const;
		uint64_t totalCpuTime() const;

		std::list<os::Process> getProcesses() const;

		operator Process() const;
		operator pid_t() const;

	private:
		friend std::shared_ptr<ProcessTree> pstree(pid_t, const std::list<Process> &);

		ProcessTree(const Process &_process, const std::list<ProcessTree> &_children);

		uint64_t totalFileDescriptors(const std::string &rootCommand) const;
	};

	std::ostream &operator<<(std::ostream &stream, const ProcessTree &tree);
	std::ostream &operator<<(std::ostream &stream, const std::list<os::ProcessTree> &list);

	/// Process tree rooted at pid built from processes.
	std::shared_ptr<ProcessTree> pstree(pid_t pid, const std::list<Process> &processes);

	/// Process tree for pid (all processes if pid is none, current process if 0).
	std::shared_ptr<ProcessTree> pstree(pid_t pid = 0, void *ptree = nullptr);
}

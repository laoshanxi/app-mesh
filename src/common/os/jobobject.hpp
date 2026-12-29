#pragma once

#include <memory>
#include <string>
#include <windows.h>

#include "../Utility.h"
#include "models.h"

const unsigned int SIGKILL = 0x00000009;

class SharedHandle : public std::shared_ptr<void>
{
	static_assert(std::is_same<HANDLE, void *>::value, "Expected `HANDLE` to be of type `void*`.");

public:
	SharedHandle() = delete;

	template <typename Deleter> SharedHandle(HANDLE handle, Deleter deleter) : std::shared_ptr<void>(handle, deleter) {}

	HANDLE get_handle() const { return this->get(); }
};

namespace os
{
	/// Map a pid to a job object name.
	inline std::string name_job(pid_t pid) { return Utility::stringFormat("APPMESH_JOB_%d", pid); }

	inline SharedHandle open_job(const DWORD desired_access, const BOOL inherit_handles, const std::string &name)
	{
		const static char fname[] = "os::open_job() ";

		SharedHandle job_handle(::OpenJobObjectA(desired_access, inherit_handles, name.data()), ::CloseHandle);

		if (job_handle.get_handle() == nullptr)
		{
			LOG_ERR << fname << "Call to `OpenJobObject` failed for job: " << name << ", error: " << last_error_msg();
		}

		return job_handle;
	}

	inline SharedHandle open_job(const DWORD desired_access, const BOOL inherit_handles, const pid_t pid)
	{
		return open_job(desired_access, inherit_handles, os::name_job(pid));
	}

	inline SharedHandle create_job(const std::string &name)
	{
		const static char fname[] = "os::create_job() ";

		SharedHandle job_handle(::CreateJobObjectA(nullptr, name.data()), ::CloseHandle);

		if (job_handle.get_handle() == nullptr)
		{
			throw std::runtime_error(
				Utility::stringFormat("os::create_job: Call to `CreateJobObject` failed for job: %s, error code: %s",
									  name.c_str(), last_error_msg()));
		}

		return job_handle;
	}

	/// Assign a process to a job object; children started by it belong to the same job.
	inline bool assign_job(SharedHandle job_handle, pid_t pid)
	{
		const static char fname[] = "os::assign_job() ";

		if (pid <= 0 || job_handle.get_handle() == nullptr)
		{
			LOG_WAR << fname << "Invalid pid or job handle";
			return false;
		}

		SharedHandle process_handle(::OpenProcess(
										// Required access rights to assign to a Job Object.
										PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid),
									::CloseHandle);

		if (process_handle.get_handle() == nullptr)
		{
			throw std::runtime_error(Utility::stringFormat(
				"os::assign_job: Call to `OpenProcess` failed for pid: %d, error code: %s", pid, last_error_msg()));
		}

		const BOOL result = ::AssignProcessToJobObject(job_handle.get_handle(), process_handle.get_handle());

		if (result == FALSE)
		{
			LOG_WAR << fname << "Call to `AssignProcessToJobObject` failed for pid: " << pid
					<< ", error: " << last_error_msg();
		}

		return result == TRUE;
	}

	/// Terminate every process in a job object.
	inline bool kill_job(SharedHandle job_handle)
	{
		const static char fname[] = "os::kill_job() ";

		if (job_handle.get_handle() == nullptr)
		{
			LOG_WAR << fname << "Invalid job handle";
			return false;
		}

		const BOOL result = ::TerminateJobObject(job_handle.get_handle(), 1);

		if (result == FALSE)
		{
			LOG_WAR << fname << "Call to `TerminateJobObject` failed, error: " << last_error_msg();
		}
		return result == TRUE;
	}
}

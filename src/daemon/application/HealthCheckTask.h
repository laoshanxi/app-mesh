#pragma once

#include <memory>
#include <thread>

class HealthCheckTask
{
public:
	HealthCheckTask();
	virtual ~HealthCheckTask();
	void doHealthCheck();
	/// Start the worker thread (checks spawn/wait, off the scheduler loop); call once after inline checks.
	void start();

private:
	void run();

	std::thread m_worker;
};

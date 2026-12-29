#pragma once

#include <memory>
#include <thread>

class HealthCheckTask
{
public:
	HealthCheckTask();
	virtual ~HealthCheckTask();
	void doHealthCheck();
	/// Health checks spawn processes and wait, so they must stay off the
	/// scheduler loop. Call once, after the startup readiness phases (which
	/// run doHealthCheck() inline).
	void start();

private:
	void run();

	std::thread m_worker;
};

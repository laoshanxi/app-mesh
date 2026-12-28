#include "HealthCheckTask.h"
#include "../../common/QuitHandler.h"
#include "../../common/Utility.h"
#include "../Configuration.h"
#include "Application.h"
#include "../process/AppProcess.h"

#include <thread>

void HealthCheckTask::doHealthCheck()
{
	const static char fname[] = "HealthCheckTask::doHealthCheck() ";
	auto apps = Configuration::instance()->getApps();
	for (auto &app : apps)
	{
		if (!app->isContainerized() && app->healthCheckCmd().empty())
			continue;
		try
		{
			if (app->available())
			{
				int exitCode = 1;
				const auto containerVerdict = app->probeContainerHealth();
				if (containerVerdict)
				{
					exitCode = *containerVerdict;
					LOG_DBG << fname << "Container health for <" << app->getName() << "> verdict <" << exitCode << ">";
				}
				else if (!app->isContainerized())
				{
					auto proc = app->startHealthCheck();
					const auto pid = proc->getpid();
					pid_t waited = 0;
					if (pid > 1)
					{
						const auto deadline =
							std::chrono::steady_clock::now() + std::chrono::seconds(DEFAULT_HEALTH_CHECK_INTERVAL);
						do
						{
							waited = proc->wait(std::chrono::milliseconds(200), &exitCode);
						} while (waited == 0 && !QuitHandler::instance()->shouldExit() &&
								 std::chrono::steady_clock::now() < deadline);
					}
					if (pid > 1 && waited <= 0)
					{
						proc->terminate();
						exitCode = proc->returnValue();
					}
					LOG_DBG << fname << "Health check for <" << app->getName() << "> command <" << app->healthCheckCmd()
							<< "> returned <" << exitCode << ">, last error: " << proc->startError();
				}
				else if (app->healthCheckCmd().empty())
				{
					continue;
				}
				else
				{
					LOG_WAR << fname << "Container health check for <" << app->getName()
							<< "> could not reach the container; marking unhealthy";
				}
				app->health(0 == exitCode);
			}
			else
			{
				app->health(false);
			}
		}
		catch (const std::exception &ex)
		{
			LOG_WAR << fname << "Health check for <" << app->getName() << "> got exception: " << ex.what();
		}
		catch (...)
		{
			LOG_WAR << fname << "Health check for <" << app->getName() << "> got unknown exception";
		}
	}
}

HealthCheckTask::HealthCheckTask() {}

HealthCheckTask::~HealthCheckTask()
{
	QuitHandler::instance()->markExit();
	if (m_worker.joinable())
		m_worker.join();
}

void HealthCheckTask::start()
{
	if (m_worker.joinable())
		return;
	m_worker = std::thread(&HealthCheckTask::run, this);
}

void HealthCheckTask::run()
{
	const static char fname[] = "HealthCheckTask::run() ";
	LOG_INF << fname << "health check worker started";
	while (!QuitHandler::instance()->shouldExit())
	{
		try
		{
			doHealthCheck();
		}
		catch (const std::exception &ex)
		{
			LOG_WAR << fname << "health check round failed: " << ex.what();
		}
		catch (...)
		{
			LOG_WAR << fname << "health check round failed with unknown exception";
		}
		QuitHandler::instance()->waitForExit(
			std::chrono::seconds(Configuration::instance()->getScheduleInterval() * 30));
	}
	LOG_INF << fname << "health check worker exited";
}

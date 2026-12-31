#pragma once

#include <memory>

#include "PersistManager.h"
#include "application/HealthCheckTask.h"
#include "rest/RestHandler.h"
#include "rest/event/EventDispatcher.h"
#include "rest/event/Worker.h"

class Configuration;
class Security;

class DaemonContext
{
public:
	DaemonContext(std::shared_ptr<Configuration> configuration, std::shared_ptr<Security> security);
	~DaemonContext();

	DaemonContext(const DaemonContext &) = delete;
	DaemonContext &operator=(const DaemonContext &) = delete;
	DaemonContext(DaemonContext &&) = delete;
	DaemonContext &operator=(DaemonContext &&) = delete;

	// Transitional global for unmigrated leaf code; set by the constructor.
	static DaemonContext *instance();

	const std::shared_ptr<Configuration> &configuration() const { return m_configuration; }
	const std::shared_ptr<Security> &security() const { return m_security; }
	EventDispatcher &eventDispatcher() { return m_eventDispatcher; }
	RestHandler &restHandler() { return m_restHandler; }
	Worker &worker() { return m_worker; }
	PersistManager &persistManager() { return m_persistManager; }
	HealthCheckTask &healthCheckTask() { return m_healthCheckTask; }

private:
	static DaemonContext *m_instance;

	std::shared_ptr<Configuration> m_configuration;
	std::shared_ptr<Security> m_security;
	EventDispatcher m_eventDispatcher;
	// m_restHandler takes *this; its handlers only dereference the context at
	// request time, after construction completed.
	RestHandler m_restHandler;
	Worker m_worker;
	PersistManager m_persistManager;
	HealthCheckTask m_healthCheckTask;
};

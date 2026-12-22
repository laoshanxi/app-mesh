// src/daemon/DaemonContext.cpp
#include "DaemonContext.h"

#include "../common/Utility.h"
#include "Configuration.h"
#include "security/Security.h"

DaemonContext *DaemonContext::m_instance = nullptr;

DaemonContext *DaemonContext::instance()
{
	return m_instance;
}

DaemonContext::DaemonContext(std::shared_ptr<Configuration> configuration, std::shared_ptr<Security> security)
	: m_configuration(std::move(configuration)),
	  m_security(std::move(security)),
	  m_eventDispatcher(m_configuration),
	  m_restHandler(*this),
	  m_worker(m_restHandler, m_configuration)
{
	const static char fname[] = "DaemonContext::DaemonContext() ";
	m_instance = this;
	LOG_DBG << fname << "Daemon context constructed";
}

DaemonContext::~DaemonContext()
{
	if (m_instance == this)
		m_instance = nullptr;
}

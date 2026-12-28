// src/daemon/rest/RestHandler.h
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <string>

#include "handler/AppHandler.h"
#include "handler/ConfigHandler.h"
#include "handler/DockerHandler.h"
#include "handler/FileHandler.h"
#include "handler/MetricsHandler.h"
#include "metrics/PrometheusRest.h"
#include "RestBase.h"
#include "RestRouter.h"
#include "handler/SecurityHandler.h"
#include "handler/StaticContentHandler.h"
#include "handler/TaskHandler.h"
#include "handler/TenancyHandler.h"
#include "handler/WorkflowHandler.h"

class DaemonContext;
class HttpRequest;

/// REST service entrypoint: owns the route table and the domain handlers, and
/// forwards the Prometheus exporter so callers keep using the facade. Routing
/// itself lives in RestRouter (exact method+path match, no regex).
class RestHandler : public RestBase
{
public:
	explicit RestHandler(DaemonContext &context);
	virtual ~RestHandler();

	// Non-copyable, non-movable
	RestHandler(const RestHandler &) = delete;
	RestHandler &operator=(const RestHandler &) = delete;
	RestHandler(RestHandler &&) = delete;
	RestHandler &operator=(RestHandler &&) = delete;

	void handle_get(const std::shared_ptr<HttpRequest> &message);
	void handle_put(const std::shared_ptr<HttpRequest> &message);
	void handle_post(const std::shared_ptr<HttpRequest> &message);
	void handle_patch(const std::shared_ptr<HttpRequest> &message);
	void handle_delete(const std::shared_ptr<HttpRequest> &message);
	void handle_options(const std::shared_ptr<HttpRequest> &message);
	void handle_head(const std::shared_ptr<HttpRequest> &message);

	// Prometheus metrics, forwarded to the owned exporter
	std::shared_ptr<CounterMetric> createPromCounter(const std::string &metricName, const std::string &metricHelp,
													 const std::map<std::string, std::string> &labels);
	std::shared_ptr<GaugeMetric> createPromGauge(const std::string &metricName, const std::string &metricHelp,
												 const std::map<std::string, std::string> &labels);
	uint64_t prometheusScrapeGeneration() const;
	void refreshPrometheusProcessMetrics(void *processSnapshot);
	void observeHttpRequest(const std::shared_ptr<HttpRequest> &message);

private:
	// Prometheus metrics exporter (composition, was a base class before)
	std::shared_ptr<PrometheusRest> m_metrics;

	RestRouter m_router;

	// Domain handlers; m_tenancyHandler delegates to the app/task handlers, so
	// it must be constructed last.
	StaticContentHandler m_staticContentHandler;
	AppHandler m_appHandler;
	TaskHandler m_taskHandler;
	FileHandler m_fileHandler;
	SecurityHandler m_securityHandler;
	WorkflowHandler m_workflowHandler;
	ConfigHandler m_configHandler;
	DockerHandler m_dockerHandler;
	MetricsHandler m_metricsHandler;
	TenancyHandler m_tenancyHandler;
};

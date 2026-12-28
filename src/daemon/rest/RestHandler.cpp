// src/daemon/rest/RestHandler.cpp
#include "RestHandler.h"

#include <chrono>

#include "../../common/Utility.h"
#include "../DaemonContext.h"
#include "http/HttpRequest.h"

RestHandler::RestHandler(DaemonContext &context)
	: RestBase(context),
	  m_metrics(std::make_shared<PrometheusRest>()),
	  m_staticContentHandler(context),
	  m_appHandler(context),
	  m_taskHandler(context),
	  m_fileHandler(context),
	  m_securityHandler(context),
	  m_workflowHandler(context),
	  m_configHandler(context),
	  m_dockerHandler(context),
	  m_metricsHandler(context, m_metrics),
	  m_tenancyHandler(context, m_appHandler, m_taskHandler)
{
	m_router.setPermissionChecker(
		[this](const std::shared_ptr<HttpRequest> &message, const std::string &permission)
		{ return permissionCheck(message, permission); });

	m_staticContentHandler.registerRoutes(m_router);
	m_appHandler.registerRoutes(m_router);
	m_taskHandler.registerRoutes(m_router);
	m_fileHandler.registerRoutes(m_router);
	m_securityHandler.registerRoutes(m_router);
	m_workflowHandler.registerRoutes(m_router);
	m_configHandler.registerRoutes(m_router);
	m_dockerHandler.registerRoutes(m_router);
	m_metricsHandler.registerRoutes(m_router);
	m_tenancyHandler.registerRoutes(m_router);
}

RestHandler::~RestHandler()
{
	const static char fname[] = "RestHandler::~RestHandler() ";
	LOG_INF << fname << "RestHandler destroyed";
}

void RestHandler::handle_get(const std::shared_ptr<HttpRequest> &message) { m_router.dispatch(message); }

void RestHandler::handle_put(const std::shared_ptr<HttpRequest> &message) { m_router.dispatch(message); }

void RestHandler::handle_post(const std::shared_ptr<HttpRequest> &message) { m_router.dispatch(message); }

void RestHandler::handle_patch(const std::shared_ptr<HttpRequest> &message) { m_router.dispatch(message); }

void RestHandler::handle_delete(const std::shared_ptr<HttpRequest> &message) { m_router.dispatch(message); }

void RestHandler::handle_options(const std::shared_ptr<HttpRequest> &message)
{
	message->reply(web::http::status_codes::OK);
}

void RestHandler::handle_head(const std::shared_ptr<HttpRequest> &message) { message->reply(web::http::status_codes::OK); }

std::shared_ptr<CounterMetric> RestHandler::createPromCounter(const std::string &metricName, const std::string &metricHelp,
															  const std::map<std::string, std::string> &labels)
{
	return m_metrics->createPromCounter(metricName, metricHelp, labels);
}

std::shared_ptr<GaugeMetric> RestHandler::createPromGauge(const std::string &metricName, const std::string &metricHelp,
														  const std::map<std::string, std::string> &labels)
{
	return m_metrics->createPromGauge(metricName, metricHelp, labels);
}

uint64_t RestHandler::prometheusScrapeGeneration() const { return m_metrics->scrapeGeneration(); }

void RestHandler::refreshPrometheusProcessMetrics(void *processSnapshot)
{
	m_metrics->refreshProcessMetrics(processSnapshot);
}

void RestHandler::observeHttpRequest(const std::shared_ptr<HttpRequest> &message)
{
	const auto queryPosition = message->m_relative_uri.find('?');
	auto path = message->m_relative_uri.substr(0, queryPosition);
	for (auto pos = path.find("//"); pos != std::string::npos; pos = path.find("//", pos))
		path.erase(pos, 1);
	if (path == METRIC_PATH || path == METRIC_APP_PATH)
		return;

	// Match the former method bucketing: HEAD reads the GET table and unknown
	// methods report as OTHER with an unmatched route.
	const auto &m = message->m_method;
	std::string method = "OTHER";
	if (m == web::http::methods::GET || m == web::http::methods::HEAD || m == web::http::methods::PUT ||
		m == web::http::methods::POST || m == web::http::methods::PATCH || m == web::http::methods::DEL ||
		m == web::http::methods::OPTIONS)
		method = m;
	const auto route = method == "OTHER" ? std::string("unmatched") : m_router.normalizedRoute(m, path);
	const auto started = std::chrono::steady_clock::now();
	const auto metrics = m_metrics;
	m_metrics->httpRequestStarted(method, route);
	message->setReplyMetricCallback(
		[metrics, method = std::move(method), route = std::move(route), started](int status)
		{
			const auto duration = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
			metrics->httpRequestFinished(method, route, status, duration);
		});
}

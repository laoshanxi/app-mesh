// src/daemon/rest/handler/MetricsHandler.cpp
#include "MetricsHandler.h"

#include "../../Configuration.h"
#include "../../DaemonContext.h"
#include "../../ResourceCollection.h"
#include "../http/HttpRequest.h"

MetricsHandler::MetricsHandler(DaemonContext &context, std::shared_ptr<PrometheusRest> metrics)
	: RestBase(context), m_metrics(std::move(metrics))
{
}

void MetricsHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::GET, METRIC_PATH, "", std::bind(&MetricsHandler::apiRestMetrics, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_PROMETHEUS_METRICS, "",
					std::bind(&MetricsHandler::apiRestMetrics, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_RESOURCE_VIEW, PERMISSION_KEY_view_host_resource,
					std::bind(&MetricsHandler::apiResourceView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_CLOUD_RESOURCES_VIEW, "",
					std::bind(&MetricsHandler::apiCloudResourceView, this, _1, _2));
}

void MetricsHandler::apiRestMetrics(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "MetricsHandler::apiRestMetrics() ";
	LOG_DBG << fname << "Entered";
	// Metrics expose host/runtime internals (host name, PID, fd counts, per-route
	// counters) like the config view, so require the same permission by default;
	// REST.MetricsRequireAuth=false is the trusted-network scraper escape hatch.
	if (m_context.configuration()->metricsRequireAuth())
	{
		const auto tokenUser = permissionCheck(message, PERMISSION_KEY_config_view);
		LOG_DBG << fname << "Metrics scraped by principal <" << tokenUser << ">";
	}

	auto body = m_metrics->collectData();
	message->reply(web::http::status_codes::OK, body, METRIC_CONTENT_TYPE);
}

void MetricsHandler::apiResourceView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, ResourceCollection::instance()->AsJson());
}

void MetricsHandler::apiCloudResourceView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->verifyHMAC();
	message->reply(web::http::status_codes::OK, ResourceCollection::instance()->AsJson());
}

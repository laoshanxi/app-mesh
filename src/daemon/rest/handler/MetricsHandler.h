// src/daemon/rest/handler/MetricsHandler.h
#pragma once

#include <memory>

#include "../metrics/PrometheusRest.h"
#include "../RestBase.h"
#include "../RestRouter.h"

// Route templates registered by MetricsHandler.
constexpr auto REST_PATH_PROMETHEUS_METRICS = "/appmesh/metrics";
constexpr auto REST_PATH_RESOURCE_VIEW = "/appmesh/resources";
constexpr auto REST_PATH_CLOUD_RESOURCES_VIEW = "/appmesh/cloud/resources";

/// Metrics and host-resource routes: the Prometheus scrape endpoints and the
/// host/cloud resource views. Shares the PrometheusRest exporter owned by
/// RestHandler.
class MetricsHandler : public RestBase
{
public:
	MetricsHandler(DaemonContext &context, std::shared_ptr<PrometheusRest> metrics);

	void registerRoutes(RestRouter &router);

private:
	void apiRestMetrics(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiResourceView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiCloudResourceView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	std::shared_ptr<PrometheusRest> m_metrics;
};

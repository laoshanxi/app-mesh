// src/daemon/rest/MetricsHandler.h
#pragma once

#include <memory>

#include "../PrometheusRest.h"
#include "../RestBase.h"
#include "../RestRouter.h"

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

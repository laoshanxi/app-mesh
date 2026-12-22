// src/daemon/rest/ConfigHandler.h
#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

/// Configuration and label routes. The config-set payload is validated
/// against the current configuration view before the hot update.
class ConfigHandler : public RestBase
{
public:
	explicit ConfigHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

private:
	void apiBasicConfigView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiBasicConfigSet(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiLabelsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiLabelAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiLabelDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
};

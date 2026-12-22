// src/daemon/rest/handler/ConfigHandler.h
#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

// Route templates registered by ConfigHandler.
// 1. Label Management
constexpr auto REST_PATH_LABEL_VIEW_ALL = "/appmesh/labels";
// A key holding a decoded '/' or '*' is rejected by the parameter validation
// instead of silently truncating to the segment before it.
constexpr auto REST_PATH_LABEL_ADD = "/appmesh/labels/{key}";
constexpr auto REST_PATH_LABEL_DELETE = "/appmesh/labels/{key}";

// 2. Config
constexpr auto REST_PATH_CONFIG_VIEW = "/appmesh/config";
constexpr auto REST_PATH_CONFIG_SET = "/appmesh/config";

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

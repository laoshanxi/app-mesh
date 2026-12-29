#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

constexpr auto REST_PATH_LABEL_VIEW_ALL = "/appmesh/labels";
constexpr auto REST_PATH_LABEL_ADD = "/appmesh/labels/{key}";
constexpr auto REST_PATH_LABEL_DELETE = "/appmesh/labels/{key}";

constexpr auto REST_PATH_CONFIG_VIEW = "/appmesh/config";
constexpr auto REST_PATH_CONFIG_SET = "/appmesh/config";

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

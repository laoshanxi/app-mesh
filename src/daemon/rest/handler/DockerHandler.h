#pragma once

#include "../RestBase.h"
#include "../RestRouter.h"

// Docker routes manage images only; container lifecycle stays under /appmesh/apps
// (the managed-application model owns naming, labels, logs, and security).
constexpr auto REST_PATH_DOCKER_IMAGES = "/appmesh/docker/images";
constexpr auto REST_PATH_DOCKER_IMAGE_INSPECT = "/appmesh/docker/images/inspect";
constexpr auto REST_PATH_DOCKER_IMAGE_PULL = "/appmesh/docker/images/pull";

class DockerHandler : public RestBase
{
public:
	explicit DockerHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

private:
	void apiImagesList(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiImageInspect(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiImagePull(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiImagePullStatus(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiImageRemove(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
};

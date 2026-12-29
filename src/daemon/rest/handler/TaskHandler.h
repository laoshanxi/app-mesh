#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

constexpr auto REST_PATH_APP_TASK = "/appmesh/apps/{app}/task";
// Streaming task RPC (SSE): partials ride the same parking as /task.
constexpr auto REST_PATH_APP_TASK_STREAM = "/appmesh/apps/{app}/task/stream";
constexpr auto REST_PATH_APP_TASK_PARTIAL = "/appmesh/apps/{app}/task/partial";

class TaskHandler : public RestBase
{
public:
	explicit TaskHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

	void apiSendTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiDeleteTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFetchTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiReplyTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

private:
	void apiSendTaskStream(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiSendTaskPartial(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
};

// src/daemon/rest/handler/TaskHandler.h
#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

// Route templates registered by TaskHandler.
constexpr auto REST_PATH_APP_TASK = "/appmesh/apps/{app}/task";
// Streaming task RPC (SSE): partials ride the same parking as /task.
constexpr auto REST_PATH_APP_TASK_STREAM = "/appmesh/apps/{app}/task/stream";
constexpr auto REST_PATH_APP_TASK_PARTIAL = "/appmesh/apps/{app}/task/partial";

/// Task RPC routes: clients send tasks and wait for a reply; managed worker
/// processes fetch, reply and push incremental results over the same path.
/// The namespace sub-resource wrapper in TenancyHandler delegates here.
class TaskHandler : public RestBase
{
public:
	explicit TaskHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

	void apiSendTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);  // client send task and wait
	void apiDeleteTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params); // client delete task
	void apiFetchTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);  // server fetch task
	void apiReplyTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);  // server reply task

private:
	void apiSendTaskStream(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);  // SSE variant
	void apiSendTaskPartial(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params); // worker partial result
};

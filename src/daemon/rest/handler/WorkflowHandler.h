// src/daemon/rest/WorkflowHandler.h
#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

/// Internal workflow engine routes and the agent's signed container-event
/// push. These endpoints authenticate with loopback transport plus managed
/// process proofs, or with internal capabilities.
class WorkflowHandler : public RestBase
{
public:
	explicit WorkflowHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

private:
	void apiWorkflowCapability(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiWorkflowCleanupOrphans(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiWorkflowRegistry(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiWorkflowSecret(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	// Signed agent push: container die events and liveness markers.
	void apiAgentContainerEvent(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
};

// src/daemon/rest/TenancyHandler.h
#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

class AppHandler;
class TaskHandler;

/// Multi-tenancy routes: namespaces, namespace roles and bindings, groups,
/// and the policy export/apply documents. Namespace app sub-resources rewrite
/// the request to the legacy path and delegate to AppHandler/TaskHandler with
/// the X-AppMesh-Namespace header pinned.
class TenancyHandler : public RestBase
{
public:
	TenancyHandler(DaemonContext &context, AppHandler &appHandler, TaskHandler &taskHandler);

	void registerRoutes(RestRouter &router);

private:
	void apiNamespacesView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceCreate(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiNamespaceAppsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppsAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppRun(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppOutputView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppEnable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppDisable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceAppTask(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiNamespaceRolesView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceRoleView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceRolePut(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceRoleDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiNamespaceBindingsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceBindingsEffective(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceBindingView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceBindingPut(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiNamespaceBindingDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiGroupsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiGroupView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiGroupPut(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiGroupDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	void apiPolicyExport(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiPolicyApply(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	AppHandler &m_appHandler;
	TaskHandler &m_taskHandler;
};

// src/daemon/rest/handler/TenancyHandler.h
#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

class AppHandler;
class TaskHandler;

// Route templates registered by TenancyHandler: namespaces, roles, bindings,
// groups, policy. "{name:!literal}" excludes one literal value a more specific
// sibling route owns.
// 1. Namespaces and namespace app sub-resources. Sub-resources reuse the
// legacy handlers: the wrapper rewrites the request to the legacy path and
// injects the X-AppMesh-Namespace header. "run" is a collection-level POST
// whose name lives in the body, mirroring /appmesh/apps/run.
constexpr auto REST_PATH_NAMESPACES = "/appmesh/namespaces";
constexpr auto REST_PATH_NAMESPACE = "/appmesh/namespaces/{namespace}";
constexpr auto REST_PATH_NAMESPACE_APPS = "/appmesh/namespaces/{namespace}/apps";
constexpr auto REST_PATH_NAMESPACE_APP = "/appmesh/namespaces/{namespace}/apps/{app}";
constexpr auto REST_PATH_NAMESPACE_APP_RUN = "/appmesh/namespaces/{namespace}/apps/run";
constexpr auto REST_PATH_NAMESPACE_APP_OUTPUT = "/appmesh/namespaces/{namespace}/apps/{app}/output";
constexpr auto REST_PATH_NAMESPACE_APP_ENABLE = "/appmesh/namespaces/{namespace}/apps/{app}/enable";
constexpr auto REST_PATH_NAMESPACE_APP_DISABLE = "/appmesh/namespaces/{namespace}/apps/{app}/disable";
constexpr auto REST_PATH_NAMESPACE_APP_TASK = "/appmesh/namespaces/{namespace}/apps/{app}/task";

// 2. Namespace roles and bindings
constexpr auto REST_PATH_NAMESPACE_ROLES = "/appmesh/namespaces/{namespace}/roles";
constexpr auto REST_PATH_NAMESPACE_ROLE = "/appmesh/namespaces/{namespace}/roles/{role}";
constexpr auto REST_PATH_NAMESPACE_BINDINGS = "/appmesh/namespaces/{namespace}/bindings";
constexpr auto REST_PATH_NAMESPACE_BINDINGS_EFFECTIVE = "/appmesh/namespaces/{namespace}/bindings/effective";
constexpr auto REST_PATH_NAMESPACE_BINDING = "/appmesh/namespaces/{namespace}/bindings/{binding:!effective}";

// 3. Groups and policy documents
constexpr auto REST_PATH_SEC_GROUPS = "/appmesh/security/groups";
constexpr auto REST_PATH_SEC_GROUP = "/appmesh/security/groups/{group}";
constexpr auto REST_PATH_SEC_POLICY = "/appmesh/security/policy";
constexpr auto REST_PATH_SEC_POLICY_APPLY = "/appmesh/security/policy/apply";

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

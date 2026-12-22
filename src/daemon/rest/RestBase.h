// src/daemon/rest/RestBase.h
#pragma once

#include <map>
#include <memory>
#include <string>

#include "../../common/JwtHelper.h"
#include "../../common/Utility.h"

class Application;
class DaemonContext;
class HttpRequest;

// Route table of the daemon REST API. Parameterized paths use Drogon-style
// {name} segments matched exactly by RestRouter; "{name:!literal}" excludes
// one literal value a more specific sibling route owns.
// 1. Authentication
constexpr auto REST_PATH_AUTH_CONFIG = "/appmesh/auth/config";
constexpr auto REST_PATH_LOGO = "/appmesh/logo.svg";
constexpr auto REST_PATH_FAVICON = "/appmesh/favicon.png";
constexpr auto REST_PATH_OAUTH_CALLBACK = "/oauth/callback";
constexpr auto REST_PATH_PROTECTED_RESOURCE_METADATA = "/.well-known/oauth-protected-resource";
constexpr auto REST_PATH_INTERNAL_WORKFLOW_CAPABILITY = "/appmesh/internal/workflow/capability";
constexpr auto REST_PATH_INTERNAL_WORKFLOW_CLEANUP_ORPHANS = "/appmesh/internal/workflow/cleanup-orphans";
constexpr auto REST_PATH_INTERNAL_WORKFLOW_REGISTRY = "/appmesh/internal/workflow/registry";
constexpr auto REST_PATH_INTERNAL_WORKFLOW_SECRET = "/appmesh/internal/workflow/secret";
constexpr auto REST_PATH_INTERNAL_AGENT_CONTAINER_EVENT = "/appmesh/internal/container-event";
constexpr auto REST_PATH_ENROLL_FIRST_ADMIN = "/appmesh/auth/enroll-first-admin";

// 2. View Application
constexpr auto REST_PATH_APP_VIEW = "/appmesh/apps/{app}";
constexpr auto REST_PATH_APP_OUT_VIEW = "/appmesh/apps/{app}/output";
constexpr auto REST_PATH_APP_ALL_VIEW = "/appmesh/apps";
constexpr auto REST_PATH_APP_HEALTH = "/appmesh/apps/{app}/health";

// 3. Cloud Application
constexpr auto REST_PATH_CLOUD_RESOURCES_VIEW = "/appmesh/cloud/resources";

// 4. Manage Application
constexpr auto REST_PATH_APP_ADD = "/appmesh/apps/{app}";
constexpr auto REST_PATH_APP_ENABLE = "/appmesh/apps/{app}/enable";
constexpr auto REST_PATH_APP_DISABLE = "/appmesh/apps/{app}/disable";
constexpr auto REST_PATH_APP_DELETE = "/appmesh/apps/{app}";

// 5. Operate Application
// ?sync=1 selects the blocking variant; without it the reply returns the process uuid immediately.
constexpr auto REST_PATH_APP_RUN = "/appmesh/apps/run";
constexpr auto REST_PATH_APP_TASK = "/appmesh/apps/{app}/task";
// Streaming task RPC (SSE): partials ride the same parking as /task.
constexpr auto REST_PATH_APP_TASK_STREAM = "/appmesh/apps/{app}/task/stream";
constexpr auto REST_PATH_APP_TASK_PARTIAL = "/appmesh/apps/{app}/task/partial";
// Interactive stdin injection for pipe-stdin apps.
constexpr auto REST_PATH_APP_INPUT = "/appmesh/apps/{app}/input";

// 6. File Management: the file is addressed by the X-File-Path header.
constexpr auto REST_PATH_FILE_DOWNLOAD = "/appmesh/files";
constexpr auto REST_PATH_FILE_UPLOAD = "/appmesh/files";
constexpr auto REST_PATH_FILE_DELETE = "/appmesh/files";
// Signed one-time upload: the issue route mints an HMAC-signed ticket (bound to
// path, overwrite, principal, jti; short TTL, single-use) that the redeem route
// accepts in lieu of the bearer.
constexpr auto REST_PATH_FILE_UPLOAD_URL = "/appmesh/files/upload-url";
constexpr auto REST_PATH_FILE_REDEEM = "/appmesh/files/redeem";

// 7. Label Management
constexpr auto REST_PATH_LABEL_VIEW_ALL = "/appmesh/labels";
// A key holding a decoded '/' or '*' is rejected by the parameter validation
// instead of silently truncating to the segment before it.
constexpr auto REST_PATH_LABEL_ADD = "/appmesh/labels/{key}";
constexpr auto REST_PATH_LABEL_DELETE = "/appmesh/labels/{key}";

// 8. Config
constexpr auto REST_PATH_CONFIG_VIEW = "/appmesh/config";
constexpr auto REST_PATH_CONFIG_SET = "/appmesh/config";

// 9. Security
constexpr auto REST_PATH_PRINCIPAL_SELF = "/appmesh/principals/self";
constexpr auto REST_PATH_SEC_ROLE_VIEW_ALL = "/appmesh/roles";
constexpr auto REST_PATH_SEC_ROLE_UPDATE = "/appmesh/roles/{role}";
constexpr auto REST_PATH_SEC_ROLE_DELETE = "/appmesh/roles/{role}";
constexpr auto REST_PATH_PRINCIPAL_PERMISSIONS = "/appmesh/principals/self/permissions";
constexpr auto REST_PATH_SEC_PERM_VIEW_ALL = "/appmesh/permissions";
constexpr auto REST_PATH_PRINCIPALS = "/appmesh/principals";
constexpr auto REST_PATH_PRINCIPAL = "/appmesh/principals/{principal}";
constexpr auto REST_PATH_SEC_API_KEYS = "/appmesh/security/apikeys";
constexpr auto REST_PATH_SEC_API_KEY = "/appmesh/security/apikeys/{key}";
// Cluster authorization replication: the owner serves its policy snapshot to
// followers authenticated by the shared replication token (no principal).
constexpr auto REST_PATH_AUTH_REPLICATION_POLICY = "/appmesh/auth/replication/policy";
constexpr auto REST_PATH_AUTH_REPLICATION_STATUS = "/appmesh/security/replication/status";

// 10. resources
constexpr auto REST_PATH_PROMETHEUS_METRICS = "/appmesh/metrics";
constexpr auto REST_PATH_RESOURCE_VIEW = "/appmesh/resources";

// 11. Subscribe
constexpr auto REST_PATH_APP_SUBSCRIBE = "/appmesh/apps/{app}/subscribe";
constexpr auto REST_PATH_APP_SUBSCRIBE_ALL = "/appmesh/apps/subscribe";

// 12. Multi-tenancy: namespaces, roles, bindings, groups, policy.
constexpr auto REST_PATH_NAMESPACES = "/appmesh/namespaces";
constexpr auto REST_PATH_NAMESPACE = "/appmesh/namespaces/{namespace}";
constexpr auto REST_PATH_NAMESPACE_APPS = "/appmesh/namespaces/{namespace}/apps";
constexpr auto REST_PATH_NAMESPACE_APP = "/appmesh/namespaces/{namespace}/apps/{app}";
// Sub-resources reuse the legacy handlers: the wrapper rewrites the request to
// the legacy path and injects the X-AppMesh-Namespace header. "run" is a
// collection-level POST whose name lives in the body, mirroring /appmesh/apps/run.
constexpr auto REST_PATH_NAMESPACE_APP_RUN = "/appmesh/namespaces/{namespace}/apps/run";
constexpr auto REST_PATH_NAMESPACE_APP_OUTPUT = "/appmesh/namespaces/{namespace}/apps/{app}/output";
constexpr auto REST_PATH_NAMESPACE_APP_ENABLE = "/appmesh/namespaces/{namespace}/apps/{app}/enable";
constexpr auto REST_PATH_NAMESPACE_APP_DISABLE = "/appmesh/namespaces/{namespace}/apps/{app}/disable";
constexpr auto REST_PATH_NAMESPACE_APP_TASK = "/appmesh/namespaces/{namespace}/apps/{app}/task";
constexpr auto REST_PATH_NAMESPACE_ROLES = "/appmesh/namespaces/{namespace}/roles";
constexpr auto REST_PATH_NAMESPACE_ROLE = "/appmesh/namespaces/{namespace}/roles/{role}";
constexpr auto REST_PATH_NAMESPACE_BINDINGS = "/appmesh/namespaces/{namespace}/bindings";
constexpr auto REST_PATH_NAMESPACE_BINDINGS_EFFECTIVE = "/appmesh/namespaces/{namespace}/bindings/effective";
constexpr auto REST_PATH_NAMESPACE_BINDING = "/appmesh/namespaces/{namespace}/bindings/{binding:!effective}";
constexpr auto REST_PATH_SEC_GROUPS = "/appmesh/security/groups";
constexpr auto REST_PATH_SEC_GROUP = "/appmesh/security/groups/{group}";
constexpr auto REST_PATH_SEC_POLICY = "/appmesh/security/policy";
constexpr auto REST_PATH_SEC_POLICY_APPLY = "/appmesh/security/policy/apply";

/// REST base class: Dex bearer extraction and permission checking shared by
/// the domain handlers. Dependencies come from the DaemonContext injected at
/// construction; stores and engines outside it are reached transitionally.
class RestBase
{
public:
	explicit RestBase(DaemonContext &context);
	virtual ~RestBase();

protected:
	/// Check permission for the request, returns the authenticated principal ID.
	std::string permissionCheck(const std::shared_ptr<HttpRequest> &message, const std::string &permission);
	/// Extract and normalize the Dex bearer token from the Authorization header.
	std::string getBearerToken(const std::shared_ptr<HttpRequest> &message);
	/// Resolve the namespace of a legacy /appmesh/apps* request from the
	/// X-AppMesh-Namespace header or the namespace query parameter (default "default").
	std::string resolveNamespace(const std::shared_ptr<HttpRequest> &message) const;
	/// Resolve a namespace from raw header and query values; throws on mismatch,
	/// invalid syntax, or an unknown namespace.
	static std::string resolveNamespaceValue(const std::string &headerValue, const std::string &queryValue);
	/// Resource-level application authorization through the AuthorizationEngine.
	void checkAppAccessPermission(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &app,
								  const std::string &action, const std::string &authenticatedPrincipal = "");

	DaemonContext &m_context;
};

#define REST_INFO_PRINT                                                                                                     \
	LOG_DBG << "Function: " << __FUNCTION__ << " Method: " << message->m_method << " URI: " << message->m_relative_uri      \
			<< " Remote: " << message->m_remote_address;

// src/daemon/rest/RestHandler.h
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "../security/AuthReplicationTokens.h"
#include "EventDispatcher.h"
#include "PrometheusRest.h"
#include "RestBase.h"

class Application;
/// <summary>
/// REST service handle class, all REST request entrypoint
/// </summary>
class RestHandler : public RestBase
{
public:
	static RestHandler *instance();

	explicit RestHandler();
	virtual ~RestHandler();

	static long getHttpQueryValue(const HttpRequest &message, const std::string &key, long defaultValue, long min, long max);
	// Position/index params parse as plain integers, never as durations.
	static long getHttpQueryPosition(const HttpRequest &message, const std::string &key, long defaultValue, long min,
										 long max);
	static std::string getHttpQueryString(const HttpRequest &message, const std::string &key);

	// POST /appmesh/apps/run picks its variant by the sync VALUE, never by key
	// presence: only sync=1 blocks until exit. sync=0 must stay asynchronous —
	// the agent forwards a run with the prompt-reply client exactly when the
	// value is not "1", and the OpenAPI schema declares the query boolean.
	static bool isSyncRunRequest(const HttpRequest &message);

	// Static content serving utilities
	static const std::string &getOpenApiContent();
	static const std::string &getIndexHtmlContent();
	static const std::string &getLogoContent();
	static const std::string &getFaviconContent();

	// Prometheus metrics, forwarded to the owned exporter so that callers keep using RESTHANDLER
	std::shared_ptr<CounterMetric> createPromCounter(const std::string &metricName, const std::string &metricHelp,
													 const std::map<std::string, std::string> &labels);
	std::shared_ptr<GaugeMetric> createPromGauge(const std::string &metricName, const std::string &metricHelp,
												 const std::map<std::string, std::string> &labels);
	uint64_t prometheusScrapeGeneration() const;
	void refreshPrometheusProcessMetrics(void *processSnapshot);
	void observeHttpRequest(const std::shared_ptr<HttpRequest> &message);

protected:
	std::string normalizedHttpRoute(const std::string &path,
									const std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>>
										*preferredFunctions = nullptr) const;

	void checkAppAccessPermission(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &app,
								  const std::string &action, const std::string &authenticatedPrincipal = "");
	// Client-facing error defaults to a neutral message; callers may pass a
	// resource-specific one (regex internals never reach the reply).
	std::string regexSearch(const std::string &value, const char *regex, const char *clientError = "Invalid request path");

	void apiAuthConfig(const std::shared_ptr<HttpRequest> &message);
	void apiLogo(const std::shared_ptr<HttpRequest> &message);
	void apiFavicon(const std::shared_ptr<HttpRequest> &message);
	void apiOauthCallback(const std::shared_ptr<HttpRequest> &message);
	void apiProtectedResourceMetadata(const std::shared_ptr<HttpRequest> &message);
	void apiWorkflowCapability(const std::shared_ptr<HttpRequest> &message);
	// Signed agent push: container die events and liveness markers.
	void apiAgentContainerEvent(const std::shared_ptr<HttpRequest> &message);
	void apiWorkflowCleanupOrphans(const std::shared_ptr<HttpRequest> &message);
	void apiWorkflowRegistry(const std::shared_ptr<HttpRequest> &message);
	void apiWorkflowSecret(const std::shared_ptr<HttpRequest> &message);
	void apiEnrollFirstAdmin(const std::shared_ptr<HttpRequest> &message);

	void apiAppView(const std::shared_ptr<HttpRequest> &message);
	void apiAppOutputView(const std::shared_ptr<HttpRequest> &message);
	void apiAppsView(const std::shared_ptr<HttpRequest> &message);

	std::shared_ptr<Application> parseAndRegRunApp(const std::shared_ptr<HttpRequest> &message, int &runTimeout,
												   const std::string &routePermission);
	// Single POST /appmesh/apps/run endpoint: ?sync=1 selects the blocking variant.
	void apiRun(const std::shared_ptr<HttpRequest> &message);
	void apiRunAsync(const std::shared_ptr<HttpRequest> &message);
	void apiRunSync(const std::shared_ptr<HttpRequest> &message);

	void
	apiSendTask(const std::shared_ptr<HttpRequest> &message); // client send task and wait for response with async REST call
	void apiDeleteTask(const std::shared_ptr<HttpRequest> &message); // client delete task
	void apiFetchTask(const std::shared_ptr<HttpRequest> &message);  // server fetch task with block and iterator REST call
	void apiReplyTask(const std::shared_ptr<HttpRequest> &message); // server reply task (responds to the client apiSendTask)
	void apiSendTaskStream(const std::shared_ptr<HttpRequest> &message); // SSE variant: partials + final over one stream
	void apiSendTaskPartial(const std::shared_ptr<HttpRequest> &message); // worker pushes an incremental task result
	void apiAppInput(const std::shared_ptr<HttpRequest> &message);        // inject bytes into a pipe-stdin process

	void apiCloudResourceView(const std::shared_ptr<HttpRequest> &message);

	void apiResourceView(const std::shared_ptr<HttpRequest> &message);

	void apiAppAdd(const std::shared_ptr<HttpRequest> &message);
	void apiAppEnable(const std::shared_ptr<HttpRequest> &message);
	void apiAppDisable(const std::shared_ptr<HttpRequest> &message);
	void apiAppDelete(const std::shared_ptr<HttpRequest> &message);

	void apiFileDownload(const std::shared_ptr<HttpRequest> &message);
	void apiFileUpload(const std::shared_ptr<HttpRequest> &message);
	void apiFileDelete(const std::shared_ptr<HttpRequest> &message);

	void apiLabelsView(const std::shared_ptr<HttpRequest> &message);
	void apiLabelAdd(const std::shared_ptr<HttpRequest> &message);
	void apiLabelDelete(const std::shared_ptr<HttpRequest> &message);

	void apiBasicConfigView(const std::shared_ptr<HttpRequest> &message);
	void apiBasicConfigSet(const std::shared_ptr<HttpRequest> &message);

	void apiPermissionsView(const std::shared_ptr<HttpRequest> &message);
	void apiPrincipalPermissionsView(const std::shared_ptr<HttpRequest> &message);
	void apiPrincipalSelf(const std::shared_ptr<HttpRequest> &message);
	void apiPrincipalsView(const std::shared_ptr<HttpRequest> &message);
	void apiPrincipalUpdate(const std::shared_ptr<HttpRequest> &message);
	void apiPrincipalDelete(const std::shared_ptr<HttpRequest> &message);

	void apiRolesView(const std::shared_ptr<HttpRequest> &message);
	void apiRoleUpdate(const std::shared_ptr<HttpRequest> &message);
	void apiRoleDelete(const std::shared_ptr<HttpRequest> &message);

	void apiApiKeysView(const std::shared_ptr<HttpRequest> &message);
	void apiApiKeyIssue(const std::shared_ptr<HttpRequest> &message);
	void apiApiKeyDelete(const std::shared_ptr<HttpRequest> &message);

	void apiAuthReplicationPolicy(const std::shared_ptr<HttpRequest> &message);
	void apiAuthReplicationStatus(const std::shared_ptr<HttpRequest> &message);

	void apiHealth(const std::shared_ptr<HttpRequest> &message);
	void apiRestMetrics(const std::shared_ptr<HttpRequest> &message);

	void apiAppSubscribe(const std::shared_ptr<HttpRequest> &message);
	void apiAppUnsubscribe(const std::shared_ptr<HttpRequest> &message);

	// Multi-tenancy endpoints
	void apiNamespacesView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceCreate(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceDelete(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppsView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppAdd(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppDelete(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppsAdd(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppRun(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppOutputView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppEnable(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppDisable(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceAppTask(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceRolesView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceRoleView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceRolePut(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceRoleDelete(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceBindingsView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceBindingsEffective(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceBindingView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceBindingPut(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceBindingDelete(const std::shared_ptr<HttpRequest> &message);
	void apiGroupsView(const std::shared_ptr<HttpRequest> &message);
	void apiGroupView(const std::shared_ptr<HttpRequest> &message);
	void apiGroupPut(const std::shared_ptr<HttpRequest> &message);
	void apiGroupDelete(const std::shared_ptr<HttpRequest> &message);
	void apiPolicyExport(const std::shared_ptr<HttpRequest> &message);
	void apiPolicyApply(const std::shared_ptr<HttpRequest> &message);

	static bool buildDeliveryCallback(const std::shared_ptr<HttpRequest> &message, ConnectionKey &connKey,
									  DeliveryCallback &deliveryCb);

	// Static content handlers
	void apiOpenApi(const std::shared_ptr<HttpRequest> &message);
	void apiSwagger(const std::shared_ptr<HttpRequest> &message);
	void apiIndex(const std::shared_ptr<HttpRequest> &message);

private:
	// Prometheus metrics exporter (composition, was a base class before)
	std::shared_ptr<PrometheusRest> m_metrics;

	/// Vault-sourced replication accept list (unlabeled set match) for
	/// apiAuthReplicationPolicy; labeled reads pace in m_replicationLabelCache.
	struct VaultTokenCache
	{
		std::mutex mutex;
		// Last successful Vault read; it serves both the re-read spacing and
		// the unlabeled verify backstop, since a refresh writes it for both.
		std::chrono::steady_clock::time_point lastVaultRead;
		std::string address;
		std::string tokenFile;
		std::vector<AuthReplication::AcceptedToken> tokens;
		bool valid = false;
	};
	VaultTokenCache m_vaultTokenCache;
	AuthReplication::ReplicationLabelCache m_replicationLabelCache;
};

using RESTHANDLER = RestHandler;

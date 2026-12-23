// src/daemon/rest/RestHandler.h
#pragma once

#include <cstdint>
#include <functional>

#include <ace/Null_Mutex.h>
#include <ace/Singleton.h>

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
	explicit RestHandler();
	virtual ~RestHandler();

	static long getHttpQueryValue(const HttpRequest &message, const std::string &key, long defaultValue, long min, long max);
	// Position/index params parse as plain integers, never as durations.
	static long getHttpQueryPosition(const HttpRequest &message, const std::string &key, long defaultValue, long min,
									 long max);
	static std::string getHttpQueryString(const HttpRequest &message, const std::string &key);

	// Static content serving utilities
	static const std::string &getOpenApiContent();
	static const std::string &getIndexHtmlContent();
	static const std::string &getLogoContent();
	static const std::string &getFaviconContent();

	// Prometheus metrics, forwarded to the owned exporter so that callers keep using RESTHANDLER
	std::shared_ptr<CounterMetric> createPromCounter(const std::string &metricName, const std::string &metricHelp, const std::map<std::string, std::string> &labels);
	std::shared_ptr<GaugeMetric> createPromGauge(const std::string &metricName, const std::string &metricHelp, const std::map<std::string, std::string> &labels);
	uint64_t prometheusScrapeGeneration() const;
	void refreshPrometheusProcessMetrics(void *processSnapshot);
	void observeHttpRequest(const std::shared_ptr<HttpRequest> &message);

protected:
	std::string normalizedHttpRoute(const std::string &path,
		const std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> *preferredFunctions = nullptr) const;

	// Client-facing error defaults to a neutral message; callers may pass a
	// resource-specific one (regex internals never reach the reply).
	std::string regexSearch(const std::string &value, const char *regex,
						 const char *clientError = "Invalid request path");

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
	void apiAppOutputStream(const std::shared_ptr<HttpRequest> &message); // SSE stdout replay + live follow
	void apiAppsView(const std::shared_ptr<HttpRequest> &message);

	std::shared_ptr<Application> parseAndRegRunApp(const std::shared_ptr<HttpRequest> &message, int &runTimeout,
												   const std::string &routePermission);
	// Single POST /appmesh/apps/run endpoint: ?sync=1 selects the blocking variant.
	void apiRun(const std::shared_ptr<HttpRequest> &message);
	void apiRunAsync(const std::shared_ptr<HttpRequest> &message);
	void apiRunSync(const std::shared_ptr<HttpRequest> &message);

	void apiSendMessage(const std::shared_ptr<HttpRequest> &message);		  // client send message and wait for response with async REST call
	void apiSendMessageStream(const std::shared_ptr<HttpRequest> &message);   // SSE variant: partials + final over one stream
	void apiSendMessagePartial(const std::shared_ptr<HttpRequest> &message);  // worker pushes an incremental task result
	void apiAppInput(const std::shared_ptr<HttpRequest> &message);			  // inject bytes into a pipe-stdin process
	void apiRemoveMessage(const std::shared_ptr<HttpRequest> &message);		  // client remove message
	void apiGetMessage(const std::shared_ptr<HttpRequest> &message);		  // server get message with block and iterator REST call
	void apiSendMessageResponse(const std::shared_ptr<HttpRequest> &message); // server send response (then server response to client apiSendMessage)

	void apiCloudResourceView(const std::shared_ptr<HttpRequest> &message);

	void apiResourceView(const std::shared_ptr<HttpRequest> &message);

	void apiAppAdd(const std::shared_ptr<HttpRequest> &message);
	void apiAppEnable(const std::shared_ptr<HttpRequest> &message);
	void apiAppDisable(const std::shared_ptr<HttpRequest> &message);
	void apiAppDelete(const std::shared_ptr<HttpRequest> &message);

	void apiFileDownload(const std::shared_ptr<HttpRequest> &message);
	void apiFileUpload(const std::shared_ptr<HttpRequest> &message);
	void apiFileDelete(const std::shared_ptr<HttpRequest> &message);
	/// Issue a single-use signed upload ticket for the requested target path.
	void apiFileUploadUrl(const std::shared_ptr<HttpRequest> &message);
	/// Redeem the ticket in lieu of the bearer, then run the plain upload flow.
	void apiFileRedeem(const std::shared_ptr<HttpRequest> &message);
	/// Shared upload implementation of the bearer and ticket-redeem flows.
	void processFileUpload(const std::shared_ptr<HttpRequest> &message);

	void apiLabelsView(const std::shared_ptr<HttpRequest> &message);
	void apiLabelAdd(const std::shared_ptr<HttpRequest> &message);
	void apiLabelDel(const std::shared_ptr<HttpRequest> &message);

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

	void apiHealth(const std::shared_ptr<HttpRequest> &message);
	void apiRestMetrics(const std::shared_ptr<HttpRequest> &message);

	void apiAppSubscribe(const std::shared_ptr<HttpRequest> &message);
	void apiAppUnsubscribe(const std::shared_ptr<HttpRequest> &message);

	// 12. Multi-tenancy (implemented in RestHandlerTenancy.cpp): namespaces,
	// namespace roles and bindings, groups, and the policy export/apply
	// documents. Namespace app sub-resources rewrite the request to the legacy
	// path and delegate to the app handlers with the namespace header pinned.
	void bindTenancyRoutes();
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
	void apiNamespaceBindingView(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceBindingPut(const std::shared_ptr<HttpRequest> &message);
	void apiNamespaceBindingDelete(const std::shared_ptr<HttpRequest> &message);
	void apiGroupsView(const std::shared_ptr<HttpRequest> &message);
	void apiGroupView(const std::shared_ptr<HttpRequest> &message);
	void apiGroupPut(const std::shared_ptr<HttpRequest> &message);
	void apiGroupDelete(const std::shared_ptr<HttpRequest> &message);
	void apiPolicyExport(const std::shared_ptr<HttpRequest> &message);
	void apiPolicyApply(const std::shared_ptr<HttpRequest> &message);

	static bool buildDeliveryCallback(const std::shared_ptr<HttpRequest> &message, ConnectionKey &connKey, DeliveryCallback &deliveryCb);

	// Static content handlers
	void apiOpenApi(const std::shared_ptr<HttpRequest> &message);
	void apiSwagger(const std::shared_ptr<HttpRequest> &message);
	void apiIndex(const std::shared_ptr<HttpRequest> &message);

private:
	// Prometheus metrics exporter (composition, was a base class before)
	std::shared_ptr<PrometheusRest> m_metrics;
};

typedef ACE_Singleton<RestHandler, ACE_Null_Mutex> RESTHANDLER;

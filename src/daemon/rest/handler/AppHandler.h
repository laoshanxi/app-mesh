// src/daemon/rest/AppHandler.h
#pragma once

#include <memory>
#include <string>

#include "../EventDispatcher.h"
#include "../RestBase.h"
#include "../RestRouter.h"

class Application;

/// Application domain routes: view/manage/operate applications, on-demand
/// runs, health, stdin injection, and event subscriptions. The namespace
/// sub-resource wrappers in TenancyHandler delegate to these methods after
/// pinning the namespace.
class AppHandler : public RestBase
{
public:
	explicit AppHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

	void apiAppView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppOutputView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppEnable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppDisable(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	// Single POST /appmesh/apps/run endpoint: ?sync=1 selects the blocking variant.
	void apiRun(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

private:
	void apiHealth(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppInput(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppSubscribe(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiAppUnsubscribe(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);

	std::shared_ptr<Application> parseAndRegRunApp(const std::shared_ptr<HttpRequest> &message, int &runTimeout,
												   const std::string &routePermission);
	void apiRunAsync(const std::shared_ptr<HttpRequest> &message);
	void apiRunSync(const std::shared_ptr<HttpRequest> &message);

	static bool buildDeliveryCallback(const std::shared_ptr<HttpRequest> &message, ConnectionKey &connKey,
									  DeliveryCallback &deliveryCb);
};

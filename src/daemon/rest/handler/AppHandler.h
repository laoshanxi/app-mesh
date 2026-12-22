// src/daemon/rest/handler/AppHandler.h
#pragma once

#include <memory>
#include <string>

#include "../event/EventDispatcher.h"
#include "../RestBase.h"
#include "../RestRouter.h"

class Application;

// Route templates registered by AppHandler. Parameterized paths use
// Drogon-style {name} segments matched exactly by RestRouter.
// 1. View Application
constexpr auto REST_PATH_APP_VIEW = "/appmesh/apps/{app}";
constexpr auto REST_PATH_APP_OUT_VIEW = "/appmesh/apps/{app}/output";
constexpr auto REST_PATH_APP_ALL_VIEW = "/appmesh/apps";
constexpr auto REST_PATH_APP_HEALTH = "/appmesh/apps/{app}/health";

// 2. Manage Application
constexpr auto REST_PATH_APP_ADD = "/appmesh/apps/{app}";
constexpr auto REST_PATH_APP_ENABLE = "/appmesh/apps/{app}/enable";
constexpr auto REST_PATH_APP_DISABLE = "/appmesh/apps/{app}/disable";
constexpr auto REST_PATH_APP_DELETE = "/appmesh/apps/{app}";

// 3. Operate Application
// ?sync=1 selects the blocking variant; without it the reply returns the process uuid immediately.
constexpr auto REST_PATH_APP_RUN = "/appmesh/apps/run";
// Interactive stdin injection for pipe-stdin apps.
constexpr auto REST_PATH_APP_INPUT = "/appmesh/apps/{app}/input";

// 4. Subscribe
constexpr auto REST_PATH_APP_SUBSCRIBE = "/appmesh/apps/{app}/subscribe";
constexpr auto REST_PATH_APP_SUBSCRIBE_ALL = "/appmesh/apps/subscribe";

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

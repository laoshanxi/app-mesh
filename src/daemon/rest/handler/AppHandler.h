#pragma once

#include <memory>
#include <string>

#include "../RestBase.h"
#include "../RestRouter.h"
#include "../event/EventDispatcher.h"

class Application;

// Route templates registered by AppHandler; parameterized paths use Drogon-style
// {name} segments matched exactly by RestRouter.
constexpr auto REST_PATH_APP_VIEW = "/appmesh/apps/{app}";
constexpr auto REST_PATH_APP_OUT_VIEW = "/appmesh/apps/{app}/output";
constexpr auto REST_PATH_APP_ALL_VIEW = "/appmesh/apps";
constexpr auto REST_PATH_APP_HEALTH = "/appmesh/apps/{app}/health";

constexpr auto REST_PATH_APP_ADD = "/appmesh/apps/{app}";
constexpr auto REST_PATH_APP_ENABLE = "/appmesh/apps/{app}/enable";
constexpr auto REST_PATH_APP_DISABLE = "/appmesh/apps/{app}/disable";
constexpr auto REST_PATH_APP_DELETE = "/appmesh/apps/{app}";

// ?sync=1 selects the blocking variant; without it the reply returns the process uuid immediately.
constexpr auto REST_PATH_APP_RUN = "/appmesh/apps/run";
// Interactive stdin injection for pipe-stdin apps.
constexpr auto REST_PATH_APP_INPUT = "/appmesh/apps/{app}/input";

constexpr auto REST_PATH_APP_SUBSCRIBE = "/appmesh/apps/{app}/subscribe";
constexpr auto REST_PATH_APP_SUBSCRIBE_ALL = "/appmesh/apps/subscribe";

// Application domain routes: view/manage/operate applications, on-demand runs, health,
// stdin injection, event subscriptions. TenancyHandler's namespace wrappers delegate here.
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

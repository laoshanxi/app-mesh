#pragma once

#include <memory>
#include <string>

#include "../RestBase.h"
#include "../RestRouter.h"

constexpr auto REST_PATH_LOGO = "/appmesh/logo.svg";
constexpr auto REST_PATH_FAVICON = "/appmesh/favicon.png";
constexpr auto REST_PATH_OAUTH_CALLBACK = "/oauth/callback";

class StaticContentHandler : public RestBase
{
public:
	explicit StaticContentHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

	static const std::string &getOpenApiContent();
	static const std::string &getLogoContent();
	static const std::string &getFaviconContent();
	static const std::string &getIndexHtmlContent();

private:
	void apiOpenApi(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiLogo(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFavicon(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiOauthCallback(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiSwagger(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiIndex(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
};

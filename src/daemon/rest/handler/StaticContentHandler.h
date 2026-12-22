// src/daemon/rest/handler/StaticContentHandler.h
#pragma once

#include <memory>
#include <string>

#include "../RestBase.h"
#include "../RestRouter.h"

// Route templates registered by StaticContentHandler.
constexpr auto REST_PATH_LOGO = "/appmesh/logo.svg";
constexpr auto REST_PATH_FAVICON = "/appmesh/favicon.png";
constexpr auto REST_PATH_OAUTH_CALLBACK = "/oauth/callback";

/// Static content routes: the bundled OpenAPI spec, branding assets, the web
/// UI entry page, and the OAuth callback relay page.
class StaticContentHandler : public RestBase
{
public:
	explicit StaticContentHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

	// Static content serving utilities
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

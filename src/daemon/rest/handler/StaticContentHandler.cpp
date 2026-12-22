// src/daemon/rest/handler/StaticContentHandler.cpp
#include "StaticContentHandler.h"

#include "../../DaemonContext.h"

#include "../../../common/Utility.h"
#include "../../Configuration.h"
#include "../http/HttpRequest.h"

// Content-type constants
constexpr auto CONTENT_TYPE_HTML = "text/html; charset=utf-8";
constexpr auto CONTENT_TYPE_YAML = "application/x-yaml";
constexpr auto CONTENT_TYPE_SVG = "image/svg+xml";
constexpr auto CONTENT_TYPE_PNG = "image/png";

StaticContentHandler::StaticContentHandler(DaemonContext &context) : RestBase(context) {}

void StaticContentHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;
	router.addRoute(web::http::methods::GET, "/swagger/", "", std::bind(&StaticContentHandler::apiSwagger, this, _1, _2));
	router.addRoute(web::http::methods::GET, "/openapi.yaml", "", std::bind(&StaticContentHandler::apiOpenApi, this, _1, _2));
	router.addRoute(web::http::methods::GET, "/index.html", "", std::bind(&StaticContentHandler::apiIndex, this, _1, _2));
	router.addRoute(web::http::methods::GET, "/", "", std::bind(&StaticContentHandler::apiIndex, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_LOGO, "", std::bind(&StaticContentHandler::apiLogo, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_FAVICON, "", std::bind(&StaticContentHandler::apiFavicon, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_OAUTH_CALLBACK, "",
					std::bind(&StaticContentHandler::apiOauthCallback, this, _1, _2));
}

const std::string &StaticContentHandler::getOpenApiContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "openapi.yaml").string());
	return content;
}

const std::string &StaticContentHandler::getLogoContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "logo.svg").string());
	return content;
}

const std::string &StaticContentHandler::getFaviconContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "favicon.png").string());
	return content;
}

const std::string &StaticContentHandler::getIndexHtmlContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "index.html").string());
	return content;
}

void StaticContentHandler::apiOpenApi(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "StaticContentHandler::apiOpenApi() ";
	LOG_DBG << fname << "Serving OpenAPI specification";

	std::string content = getOpenApiContent();
	message->reply(web::http::status_codes::OK, content, CONTENT_TYPE_YAML);
}

// Branding asset for the authentication-service login page: frontend.logoURL
// in dex.yaml is issuer-path relative, and public entries proxy it here, so
// the asset follows whatever host and port the browser used. Public like the
// login page itself.
void StaticContentHandler::apiLogo(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "StaticContentHandler::apiLogo() ";
	LOG_DBG << fname << "Serving logo";

	std::string content = getLogoContent();
	message->reply(web::http::status_codes::OK, content, CONTENT_TYPE_SVG);
}

void StaticContentHandler::apiFavicon(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "StaticContentHandler::apiFavicon() ";
	LOG_DBG << fname << "Serving favicon";

	std::string content = getFaviconContent();
	message->reply(web::http::status_codes::OK, content, CONTENT_TYPE_PNG);
}

// Static relay page for the browser OAuth callback. Byte-identical copy in the
// Go agent (auth_relay.go); change both together.
constexpr auto OAUTH_CALLBACK_RELAY_HTML = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<title>App Mesh sign-in</title>
</head>
<body>
<p id="message">Completing the sign-in.</p>
<script>
(function () {
  "use strict";
  var fail = function () {
    document.getElementById("message").textContent =
      "The sign-in link is not valid. Start the sign-in again from the App Mesh page.";
  };
  var query = new URLSearchParams(window.location.search);
  var state = query.get("state");
  var code = query.get("code");
  if (!state || !code) {
    fail();
    return;
  }
  var decoded = state.replace(/-/g, "+").replace(/_/g, "/");
  while (decoded.length % 4 !== 0) {
    decoded += "=";
  }
  var payload;
  try {
    payload = JSON.parse(atob(decoded));
  } catch (error) {
    fail();
    return;
  }
  var target;
  try {
    target = new URL(payload && typeof payload.o === "string" ? payload.o : "");
  } catch (error) {
    target = null;
  }
  if (!target || (target.protocol !== "https:" && target.protocol !== "http:") || !target.host) {
    fail();
    return;
  }
  window.location.replace(target.origin + "/oauth/callback" + window.location.search);
})();
</script>
</body>
</html>)HTML";

// The relay page runs one pinned inline script; the daemon-wide
// "default-src 'none'" CSP would block it, so this response overrides the
// policy with the script's SHA-256 hash (base64 of the exact bytes between
// <script> and </script>, leading and trailing newlines included). Byte-identical
// copy in the Go agent (auth_relay.go); the hash must match on both sides.
constexpr auto OAUTH_CALLBACK_RELAY_CSP =
	"default-src 'none'; script-src 'sha256-WJHBkicVdWDq2OxtXiYCx4BCaK7EV2KyjwBP8/UzM6Q='; frame-ancestors 'none'";

// The browser lands on <browser_entry-origin>/oauth/callback after the
// authorization-code flow. The static page hands the unchanged query string to
// the web UI origin carried in the state parameter, and only to the fixed
// /oauth/callback path on that origin. PKCE keeps a relayed code useless to any
// other origin. Public like the login page itself.
void StaticContentHandler::apiOauthCallback(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "StaticContentHandler::apiOauthCallback() ";
	LOG_DBG << fname << "Serving the OAuth callback relay page";

	std::string content(OAUTH_CALLBACK_RELAY_HTML);
	std::map<std::string, std::string> headers;
	headers[web::http::header_names::content_security_policy] = OAUTH_CALLBACK_RELAY_CSP;
	message->reply(web::http::status_codes::OK, content, headers, CONTENT_TYPE_HTML);
}

void StaticContentHandler::apiSwagger(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "StaticContentHandler::apiSwagger() ";
	LOG_DBG << fname << "Redirecting to Swagger UI";

	auto host = message->m_headers.get(web::http::header_names::host);

	// The openapi URL must use the scheme this daemon actually serves.
	const std::string scheme = m_context.configuration()->getSslEnabled() ? "https" : "http";
	std::string swaggerUrl = "https://petstore.swagger.io/?url=" + scheme + "://" + host + "/openapi.yaml";
	std::map<std::string, std::string> headers;
	headers[web::http::header_names::location] = std::move(swaggerUrl);

	std::string emptyBody;
	message->reply(web::http::status_codes::TemporaryRedirect, emptyBody, headers, CONTENT_TYPE_HTML);
}

void StaticContentHandler::apiIndex(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "StaticContentHandler::apiIndex() ";
	LOG_DBG << fname << "Serving index.html";

	std::string content = getIndexHtmlContent();
	std::map<std::string, std::string> headers;
	// The page is a static installed file (no reflection, operators may customize
	// it), so inline style/script is allowed here only; everything else stays denied.
	headers[web::http::header_names::content_security_policy] =
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'";
	message->reply(web::http::status_codes::OK, content, headers, CONTENT_TYPE_HTML);
}

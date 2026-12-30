#include "../../src/daemon/Configuration.h"
#include "../../src/daemon/DaemonContext.h"
#include "../../src/daemon/rest/RestRouter.h"
#include "../../src/daemon/rest/handler/ConfigHandler.h"
#include "../../src/daemon/rest/http/HttpRequest.h"
#include <catch.hpp>

#include <memory>
#include <string>
#include <vector>

namespace
{
	class CapturingRequest : public HttpRequest
	{
	public:
		using HttpRequest::HttpRequest;

		bool reply(const std::string &, const std::string &, const std::vector<std::uint8_t> &body,
				   const std::map<std::string, std::string> &, const web::http::status_code &status,
				   const std::string &) const override
		{
			m_status = status;
			m_body.assign(body.begin(), body.end());
			return true;
		}

		mutable int m_status{-1};
		mutable std::string m_body;
	};

	std::shared_ptr<CapturingRequest> configPut(const Json::Value &document)
	{
		Request req;
		req.uuid = "config-handler-test";
		req.http_method = web::http::methods::PUT;
		req.request_uri = REST_PATH_CONFIG_SET;
		const auto text = document.toStyledString();
		req.body.assign(text.begin(), text.end());
		return std::make_shared<CapturingRequest>(std::move(req));
	}
}

TEST_CASE("ConfigHandler rejects startup-only REST.SSL changes", "[rest][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	DaemonContext context(Configuration::instance(), nullptr);
	ConfigHandler handler(context);
	RestRouter router;
	router.setPermissionChecker([](const std::shared_ptr<HttpRequest> &, const std::string &)
								{ return std::string("test-principal"); });
	handler.registerRoutes(router);

	const auto current = Configuration::instance()->AsJson();
	for (const auto &key : Configuration::startupOnlySslKeys())
	{
		Json::Value document = current;
		auto &ssl = document[JSON_KEY_REST][JSON_KEY_SSL];
		if (key == JSON_KEY_SSLEnabled)
			ssl[key] = !Configuration::instance()->getSslEnabled();
		else if (key == JSON_KEY_SSLVerifyClient)
			ssl[key] = !Configuration::instance()->getSslVerifyClient();
		else
			ssl[key] = ssl[key].asString() + "-changed";

		auto request = configPut(document);
		router.dispatch(request);
		REQUIRE(request->m_status == web::http::status_codes::BadRequest);
		REQUIRE(request->m_body.find(key) != std::string::npos);
	}
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("ConfigHandler accepts an unchanged REST.AnonymousRoles round-trip", "[rest][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	DaemonContext context(Configuration::instance(), nullptr);
	ConfigHandler handler(context);
	RestRouter router;
	router.setPermissionChecker([](const std::shared_ptr<HttpRequest> &, const std::string &)
								{ return std::string("test-principal"); });
	handler.registerRoutes(router);

	const auto configPath = (fs::temp_directory_path() / "appmesh-config-handler-test.yaml").string();
	Configuration::setExplicitConfigPath(configPath);

	SECTION("an unchanged value from a full round-trip is accepted")
	{
		auto request = configPut(Configuration::instance()->AsJson());
		router.dispatch(request);
		REQUIRE(request->m_status == web::http::status_codes::OK);
	}
	SECTION("a changed value is rejected")
	{
		Json::Value document = Configuration::instance()->AsJson();
		document[JSON_KEY_REST][JSON_KEY_AnonymousRoles].append("appmesh-admin");
		auto request = configPut(document);
		router.dispatch(request);
		REQUIRE(request->m_status == web::http::status_codes::BadRequest);
		REQUIRE(request->m_body.find(JSON_KEY_AnonymousRoles) != std::string::npos);
	}

	Configuration::setExplicitConfigPath("");
	Utility::removeFile(configPath);
	Configuration::instance(std::make_shared<Configuration>());
}

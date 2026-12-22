// test/process/request_body.cpp
// REST request bodies: malformed JSON is a client fault (400) with a stable
// message, jsoncpp internals stay in the server log, and object-only routes
// reject non-object roots without taking the array-bodied role routes with them.
#include "../../src/daemon/rest/event/Data.h"
#include "../../src/daemon/rest/http/HttpRequest.h"
#include <catch.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace
{
	std::shared_ptr<HttpRequest> bodyRequest(const std::string &body)
	{
		Request req;
		req.uuid = "request-body-test";
		req.http_method = "PUT";
		req.request_uri = "/appmesh/apps/x";
		req.body = std::vector<std::uint8_t>(body.begin(), body.end());
		return std::make_shared<HttpRequest>(std::move(req));
	}
} // namespace

TEST_CASE("request body parse errors hide jsoncpp internals", "[rest][json]")
{
	SECTION("malformed JSON")
	{
		REQUIRE_THROWS_WITH(bodyRequest("{")->extractJson(), "request body is not valid JSON");
		REQUIRE_THROWS_WITH(bodyRequest("{")->extractJsonObject(), "request body is not valid JSON");
	}
	SECTION("nesting beyond the reader stack limit")
	{
		std::string deep(1500, '[');
		deep.append(1500, ']');
		REQUIRE_THROWS_WITH(bodyRequest(deep)->extractJson(), "request body is not valid JSON");
		REQUIRE_THROWS_WITH(bodyRequest(deep)->extractJsonObject(), "request body is not valid JSON");
	}
	SECTION("object root still parses")
	{
		REQUIRE(bodyRequest("{\"name\":\"x\"}")->extractJson()["name"].asString() == "x");
		REQUIRE(bodyRequest("{\"name\":\"x\"}")->extractJsonObject()["name"].asString() == "x");
	}
}

TEST_CASE("role permission arrays stay valid request bodies", "[rest][json]")
{
	SECTION("extractJson accepts an array root")
	{
		// PUT /appmesh/roles/{role} takes an array of permission strings; the
		// handler feeds it to AuthorizationStore::updateRole, which requires one.
		const auto permissions = bodyRequest("[\"app-view\"]")->extractJson();
		REQUIRE(permissions.isArray());
		REQUIRE(permissions.size() == 1);
		REQUIRE(permissions[0].asString() == "app-view");
	}
	SECTION("extractJsonObject rejects an array root")
	{
		REQUIRE_THROWS_WITH(bodyRequest("[\"app-view\"]")->extractJsonObject(),
							"request body must be a JSON object");
	}
}

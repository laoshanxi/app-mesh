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

TEST_CASE("request frame peek reads string fields without decoding the body", "[rest][msgpack]")
{
	Request req;
	req.uuid = "frame-1";
	req.http_method = "POST";
	req.body = {0x00, 0x01, 0xff};
	const auto frame = req.serialize();

	REQUIRE(Request::peekStringField(frame, "http_method") == "POST");
	REQUIRE(Request::peekStringField(frame, "uuid") == "frame-1");
	// A non-string field is not returned as text, and missing or malformed frames
	// yield empty instead of throwing.
	REQUIRE(Request::peekStringField(frame, "body").empty());
	REQUIRE(Request::peekStringField(frame, "missing").empty());
	REQUIRE(Request::peekStringField("{", "uuid").empty());
}

TEST_CASE("response packs to a caller-provided sink", "[rest][msgpack]")
{
	Response resp;
	resp.uuid = "u1";
	resp.request_uri = "/appmesh/apps";
	resp.http_status = 200;
	resp.body_msg_type = "application/json";
	resp.body = {1, 2, 3};
	std::string packed;
	struct Sink
	{
		std::string &out;
		void write(const char *data, std::size_t len) { out.append(data, len); }
	} sink{packed};
	resp.serializeTo(sink);
	REQUIRE(packed == resp.serialize());
}

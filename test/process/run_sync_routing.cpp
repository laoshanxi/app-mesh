// test/process/run_sync_routing.cpp
// POST /appmesh/apps/run must pick its variant from the sync query VALUE:
// only sync=1 blocks until process exit. The merged endpoint used to route on
// key presence, so an explicit sync=0 (async per the OpenAPI boolean schema
// and the agent's forwarding classification) was misrouted into the blocking
// variant and its reply was deferred until process exit.
#include "../../src/daemon/rest/Data.h"
#include "../../src/daemon/rest/HttpRequest.h"
#include "../../src/daemon/rest/RestHandler.h"
#include <catch.hpp>

#include <map>
#include <memory>
#include <string>
#include <utility>

namespace
{
	std::shared_ptr<HttpRequest> runRequestWithQuery(std::map<std::string, std::string> query)
	{
		Request req;
		req.uuid = "run-routing-test";
		req.http_method = web::http::methods::POST;
		req.request_uri = "/appmesh/apps/run";
		req.query = std::move(query);
		return std::make_shared<HttpRequest>(std::move(req));
	}
} // namespace

TEST_CASE("run endpoint sync routing follows the sync query value", "[rest][run]")
{
	// sync=1 keeps the blocking variant (reply at exit by design).
	CHECK(RestHandler::isSyncRunRequest(*runRequestWithQuery({{"sync", "1"}})));
	CHECK(RestHandler::isSyncRunRequest(*runRequestWithQuery({{"sync", "1"}, {"timeout", "4"}})));

	// No parameter is the SDK run_app_nowait shape: prompt accept.
	CHECK_FALSE(RestHandler::isSyncRunRequest(*runRequestWithQuery({})));
	CHECK_FALSE(RestHandler::isSyncRunRequest(*runRequestWithQuery({{"timeout", "4"}, {"lifecycle", "216000"}})));

	// The regression: an explicit sync=0 must not select the blocking variant.
	CHECK_FALSE(RestHandler::isSyncRunRequest(*runRequestWithQuery({{"sync", "0"}})));
	CHECK_FALSE(RestHandler::isSyncRunRequest(*runRequestWithQuery({{"sync", "0"}, {"timeout", "4"}})));

	// Empty or non-1 values stay async, matching the agent's long-run
	// classification (value == "1") so forwarding never picks the wrong client.
	CHECK_FALSE(RestHandler::isSyncRunRequest(*runRequestWithQuery({{"sync", ""}})));
	CHECK_FALSE(RestHandler::isSyncRunRequest(*runRequestWithQuery({{"sync", "true"}})));
}

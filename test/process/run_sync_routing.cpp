#include "../../src/daemon/rest/RestParams.h"
#include "../../src/daemon/rest/event/Data.h"
#include "../../src/daemon/rest/http/HttpRequest.h"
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
}

TEST_CASE("run endpoint sync routing follows the sync query value", "[rest][run]")
{
	// sync=1 keeps the blocking variant (reply at exit by design).
	CHECK(RestParams(*runRequestWithQuery({{"sync", "1"}})).isSyncRun());
	CHECK(RestParams(*runRequestWithQuery({{"sync", "1"}, {"timeout", "4"}})).isSyncRun());

	// No parameter is the SDK run_app_nowait shape: prompt accept.
	CHECK_FALSE(RestParams(*runRequestWithQuery({})).isSyncRun());
	CHECK_FALSE(RestParams(*runRequestWithQuery({{"timeout", "4"}, {"lifecycle", "216000"}})).isSyncRun());

	// The regression: an explicit sync=0 must not select the blocking variant.
	CHECK_FALSE(RestParams(*runRequestWithQuery({{"sync", "0"}})).isSyncRun());
	CHECK_FALSE(RestParams(*runRequestWithQuery({{"sync", "0"}, {"timeout", "4"}})).isSyncRun());

	// Empty or non-1 values stay async, matching the agent's long-run classification (value == "1") so forwarding never picks the wrong client.
	CHECK_FALSE(RestParams(*runRequestWithQuery({{"sync", ""}})).isSyncRun());
	CHECK_FALSE(RestParams(*runRequestWithQuery({{"sync", "true"}})).isSyncRun());
}

// test/rest/rest_params.cpp
// RestParams query parsing: string/duration/integer values, defaults and
// invalid inputs. isSyncRun() is covered by test/process/run_sync_routing.cpp
// and deliberately not repeated here.
#include "../../src/daemon/rest/event/Data.h"
#include "../../src/daemon/rest/http/HttpRequest.h"
#include "../../src/daemon/rest/RestParams.h"
#include <catch.hpp>

#include <initializer_list>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace
{
	// RestParams borrows the request; keep both alive for the whole check.
	struct QueryFixture
	{
		QueryFixture(std::initializer_list<std::pair<const std::string, std::string>> query)
			: request(makeRequest(std::map<std::string, std::string>(query.begin(), query.end()))), params(*request)
		{
		}

		static std::shared_ptr<HttpRequest> makeRequest(std::map<std::string, std::string> query)
		{
			Request req;
			req.uuid = "params-test";
			req.http_method = web::http::methods::GET;
			req.request_uri = "/appmesh/apps/web/output";
			req.query = std::move(query);
			return std::make_shared<HttpRequest>(std::move(req));
		}

		std::shared_ptr<HttpRequest> request;
		RestParams params;
	};
} // namespace

TEST_CASE("RestParams::string returns the raw query value verbatim", "[rest][params]")
{
	QueryFixture empty({});
	CHECK(empty.params.string("lifecycle").empty());

	QueryFixture spaced({{"tag", "  spaced value  "}});
	CHECK(spaced.params.string("tag") == "  spaced value  "); // no trimming
	CHECK(spaced.params.string("absent").empty());
}

TEST_CASE("RestParams::duration parses plain seconds and ISO8601 durations", "[rest][params]")
{
	QueryFixture plain({{"timeout", "45"}});
	CHECK(plain.params.duration("timeout", 9, 0, 300) == 45);

	QueryFixture iso({{"timeout", "PT30S"}, {"lifecycle", "PT5M"}, {"retention", "P1W"}});
	CHECK(iso.params.duration("timeout", 9, 0, 300) == 30);
	CHECK(iso.params.duration("lifecycle", 9, 0, 3600) == 300);
	CHECK(iso.params.duration("retention", 9, 0, 700000) == 604800);

	QueryFixture absent({});
	CHECK(absent.params.duration("timeout", 9, 0, 300) == 9);
}

TEST_CASE("RestParams::duration falls back to the default on negative or out-of-range values", "[rest][params]")
{
	QueryFixture negative({{"timeout", "-5"}});
	CHECK(negative.params.duration("timeout", 9, 0, 300) == 9);

	QueryFixture high({{"timeout", "301"}});
	CHECK(high.params.duration("timeout", 9, 0, 300) == 9);

	QueryFixture low({{"timeout", "4"}});
	CHECK(low.params.duration("timeout", 9, 5, 300) == 9);

	// Bounds are inclusive.
	QueryFixture edge({{"timeout", "5"}, {"other", "300"}});
	CHECK(edge.params.duration("timeout", 9, 5, 300) == 5);
	CHECK(edge.params.duration("other", 9, 5, 300) == 300);

	// min >= max disables the range gate entirely.
	QueryFixture unbounded({{"timeout", "99999"}});
	CHECK(unbounded.params.duration("timeout", 9, 0, 0) == 99999);

	// An empty value parses as zero (DurationParse maps "" to 0), not the default.
	QueryFixture blank({{"timeout", ""}});
	CHECK(blank.params.duration("timeout", 9, 0, 0) == 0);
}

TEST_CASE("RestParams::duration surfaces malformed values as invalid_argument", "[rest][params]")
{
	QueryFixture garbage({{"timeout", "abc"}});
	CHECK_THROWS_AS(garbage.params.duration("timeout", 9, 0, 300), std::invalid_argument);

	// The RestParams header advertises "30s"/"5m" shapes; the ISO8601 parser
	// rejects them — pinned so the doc/behavior gap is explicit.
	QueryFixture suffix({{"timeout", "30s"}});
	CHECK_THROWS_AS(suffix.params.duration("timeout", 9, 0, 300), std::invalid_argument);

	// Beyond int range the parser refuses instead of wrapping.
	QueryFixture huge({{"timeout", "999999999999"}});
	CHECK_THROWS_AS(huge.params.duration("timeout", 9, 0, 0), std::invalid_argument);
}

TEST_CASE("RestParams::integer parses byte offsets and log cursors", "[rest][params]")
{
	QueryFixture plain({{"position", "100"}});
	CHECK(plain.params.integer("position", 7, 0, 1024) == 100);

	QueryFixture absent({});
	CHECK(absent.params.integer("position", 7, 0, 1024) == 7);

	// Nanosecond log cursors exceed int range; integer() exists for them.
	QueryFixture cursor({{"position", "1764100000000000000"}});
	CHECK(cursor.params.integer("position", 0, 0, 0) == 1764100000000000000LL);
}

TEST_CASE("RestParams::integer falls back to the default on unparseable or out-of-range values", "[rest][params]")
{
	QueryFixture garbage({{"position", "abc"}});
	CHECK(garbage.params.integer("position", 7, 0, 1024) == 7);

	QueryFixture blank({{"position", ""}});
	CHECK(blank.params.integer("position", 7, 0, 1024) == 7);

	QueryFixture negative({{"position", "-1"}});
	CHECK(negative.params.integer("position", 7, 0, 1024) == 7);

	QueryFixture high({{"position", "1025"}});
	CHECK(high.params.integer("position", 7, 0, 1024) == 7);

	QueryFixture low({{"position", "3"}});
	CHECK(low.params.integer("position", 7, 5, 1024) == 7);

	// std::stoll consumes a numeric prefix: unlike duration(), a trailing
	// suffix is silently accepted — pinned as the documented asymmetry.
	QueryFixture suffixed({{"position", "30s"}, {"cursor", "12abc"}});
	CHECK(suffixed.params.integer("position", 7, 0, 1024) == 30);
	CHECK(suffixed.params.integer("cursor", 7, 0, 0) == 12);

	// Overflow beyond long long is caught and defaulted.
	QueryFixture overflow({{"position", "99999999999999999999999"}});
	CHECK(overflow.params.integer("position", 7, 0, 0) == 7);
}

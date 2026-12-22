// test/rest/rest_router.cpp
// RestRouter dispatch: literal/template precedence, template ranking, parameter
// decoding and rejection, the {param:!literal} exclusion, 404/405/OPTIONS and
// the exception-to-status mapping. A reply-capturing HttpRequest subclass keeps
// the whole suite hermetic (no sockets, no daemon).
#include "../../src/daemon/rest/event/Data.h"
#include "../../src/daemon/rest/http/HttpRequest.h"
#include "../../src/daemon/rest/RestRouter.h"
#include "../../src/daemon/security/Security.h"
#include <catch.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace
{
	// Captures the reply the router produces instead of touching a transport.
	class CapturingRequest : public HttpRequest
	{
	public:
		using HttpRequest::HttpRequest;

		bool reply(const std::string &, const std::string &, const std::vector<std::uint8_t> &body,
				   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
				   const std::string &) const override
		{
			m_status = status;
			m_body.assign(body.begin(), body.end());
			m_headers = headers;
			return true;
		}

		mutable int m_status{-1};
		mutable std::string m_body;
		mutable std::map<std::string, std::string> m_headers;
	};

	std::shared_ptr<CapturingRequest> makeRequest(const web::http::method &method, const std::string &path)
	{
		Request req;
		req.uuid = "router-test";
		req.http_method = method;
		req.request_uri = path;
		return std::make_shared<CapturingRequest>(std::move(req));
	}

	std::shared_ptr<CapturingRequest> dispatchTo(const RestRouter &router, const web::http::method &method,
												 const std::string &path)
	{
		auto req = makeRequest(method, path);
		router.dispatch(req);
		return req;
	}

	// A router wired with a recording permission checker and handlers that log
	// the order they run relative to that check.
	struct RouterFixture
	{
		RouterFixture()
		{
			router.setPermissionChecker(
				[this](const std::shared_ptr<HttpRequest> &, const std::string &permission)
				{
					events.push_back("check:" + permission);
					return std::string("test-principal");
				});
		}

		RestHandlerFunction handler(const std::string &name, RestPathParams *captured = nullptr)
		{
			return [this, name, captured](const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
			{
				events.push_back("handler:" + name);
				if (captured)
					*captured = params;
				message->reply(web::http::status_codes::OK);
			};
		}

		RestRouter router;
		std::vector<std::string> events;
	};

	// Dispatches one request against a route whose handler throws `error`.
	template <typename Exception>
	std::shared_ptr<CapturingRequest> dispatchThrowing(const Exception &error)
	{
		RestRouter router;
		router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "",
						[error](const std::shared_ptr<HttpRequest> &, const RestPathParams &) { throw error; });
		return dispatchTo(router, web::http::methods::GET, "/appmesh/apps/web");
	}

	struct CustomError : std::exception
	{
	};
} // namespace

TEST_CASE("a literal route wins over a parameter template on the same prefix", "[rest][router]")
{
	RouterFixture f;
	RestPathParams params;
	// Registration order must not matter; register the template first.
	f.router.addRoute(web::http::methods::DEL, "/appmesh/apps/{app}", "", f.handler("delete-app", &params));
	f.router.addRoute(web::http::methods::DEL, "/appmesh/apps/subscribe", "", f.handler("unsubscribe-all"));

	// DELETE /appmesh/apps/subscribe is unsubscribe-all, never "delete the app
	// named subscribe".
	auto resp = dispatchTo(f.router, web::http::methods::DEL, "/appmesh/apps/subscribe");
	REQUIRE(resp->m_status == web::http::status_codes::OK);
	REQUIRE(f.events == std::vector<std::string>{"handler:unsubscribe-all"});
	REQUIRE(params.empty());

	f.events.clear();
	resp = dispatchTo(f.router, web::http::methods::DEL, "/appmesh/apps/myapp");
	REQUIRE(resp->m_status == web::http::status_codes::OK);
	REQUIRE(f.events == std::vector<std::string>{"handler:delete-app"});
	REQUIRE(params == RestPathParams{{"app", "myapp"}});
}

TEST_CASE("parameter templates rank by their literal-segment score", "[rest][router]")
{
	RouterFixture f;
	RestPathParams params;
	// The longer literal prefix wins even though it registers second.
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}/{action}", "", f.handler("action", &params));
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}/output", "", f.handler("output", &params));

	auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/web/output");
	REQUIRE(resp->m_status == web::http::status_codes::OK);
	REQUIRE(f.events == std::vector<std::string>{"handler:output"});
	REQUIRE(params == RestPathParams{{"app", "web"}});

	f.events.clear();
	params.clear();
	resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/web/enable");
	REQUIRE(resp->m_status == web::http::status_codes::OK);
	REQUIRE(f.events == std::vector<std::string>{"handler:action"});
	REQUIRE(params == RestPathParams{{"app", "web"}, {"action", "enable"}});
}

TEST_CASE("an equal literal score keeps the first registered template", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/t/{x}/c", "", f.handler("first"));
	f.router.addRoute(web::http::methods::GET, "/t/b/{y}", "", f.handler("second"));

	// Both templates match /t/b/c with literal score 2; registration order
	// breaks the tie.
	const auto resp = dispatchTo(f.router, web::http::methods::GET, "/t/b/c");
	REQUIRE(resp->m_status == web::http::status_codes::OK);
	REQUIRE(f.events == std::vector<std::string>{"handler:first"});
}

TEST_CASE("path parameters are percent-decoded and trimmed", "[rest][router]")
{
	RouterFixture f;
	RestPathParams params;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "", f.handler("view", &params));
	f.router.addRoute(web::http::methods::GET, "/appmesh/namespaces/{namespace}/apps/{app}", "",
					  f.handler("ns-view", &params));

	dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/my%20app");
	REQUIRE(params.at("app") == "my app");

	params.clear();
	dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/%20app%20");
	REQUIRE(params.at("app") == "app"); // decoded padding whitespace is trimmed

	params.clear();
	dispatchTo(f.router, web::http::methods::GET, "/appmesh/namespaces/team-a/apps/web%2Dui");
	REQUIRE(params == RestPathParams{{"namespace", "team-a"}, {"app", "web-ui"}});
}

TEST_CASE("empty or unsafe decoded parameters are rejected before the handler", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "", f.handler("view"),
					  "Invalid application name");

	SECTION("a decoded-empty parameter is 400 with the stable message")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/%20");
		REQUIRE(resp->m_status == web::http::status_codes::BadRequest);
		REQUIRE(resp->m_body.find("Empty path parameter") != std::string::npos);
	}
	SECTION("a decoded path separator is 400 with the route's client error")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/a%2Fb");
		REQUIRE(resp->m_status == web::http::status_codes::BadRequest);
		REQUIRE(resp->m_body.find("Invalid application name") != std::string::npos);
	}
	SECTION("a decoded dot-dot segment is unsafe")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/%2E%2E");
		REQUIRE(resp->m_status == web::http::status_codes::BadRequest);
		REQUIRE(resp->m_body.find("Invalid application name") != std::string::npos);
	}
	SECTION("a decoded control character is unsafe")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/a%00b");
		REQUIRE(resp->m_status == web::http::status_codes::BadRequest);
		REQUIRE(resp->m_body.find("Invalid application name") != std::string::npos);
	}
	SECTION("malformed percent encoding is a client fault")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/%zz");
		REQUIRE(resp->m_status == web::http::status_codes::BadRequest);
		REQUIRE(resp->m_body.find("URI malformed") != std::string::npos);
	}
	SECTION("a raw wildcard segment matches no parameter route")
	{
		// The former route regex ([^/\*]+) never matched '*'; the router keeps
		// that shape, so this is a 404, not a 400.
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/*");
		REQUIRE(resp->m_status == web::http::status_codes::NotFound);
	}
	SECTION("a decoded wildcard is unsafe")
	{
		// The former regex ran over the decoded path, so a percent-encoded '*'
		// was rejected like a literal one; keep that parity.
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/a%2Ab");
		REQUIRE(resp->m_status == web::http::status_codes::BadRequest);
		REQUIRE(resp->m_body.find("Invalid application name") != std::string::npos);
	}
	// No rejection reaches the handler.
	REQUIRE(f.events.empty());
}

TEST_CASE("an excluded parameter value belongs to the more specific sibling route", "[rest][router]")
{
	RouterFixture f;
	RestPathParams params;
	f.router.addRoute(web::http::methods::GET, "/appmesh/namespaces/{namespace}/bindings/effective", "",
					  f.handler("effective"));
	f.router.addRoute(web::http::methods::GET, "/appmesh/namespaces/{namespace}/bindings/{binding:!effective}", "",
					  f.handler("binding", &params));
	f.router.addRoute(web::http::methods::PUT, "/appmesh/namespaces/{namespace}/bindings/{binding:!effective}", "",
					  f.handler("put-binding", &params));

	SECTION("the literal effective route serves its own method")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/namespaces/team/bindings/effective");
		REQUIRE(resp->m_status == web::http::status_codes::OK);
		REQUIRE(f.events == std::vector<std::string>{"handler:effective"});
	}
	SECTION("other values match the parameter route")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/namespaces/team/bindings/allow-x");
		REQUIRE(resp->m_status == web::http::status_codes::OK);
		REQUIRE(f.events == std::vector<std::string>{"handler:binding"});
		REQUIRE(params == RestPathParams{{"namespace", "team"}, {"binding", "allow-x"}});
	}
	SECTION("PUT on the effective name has no route and reports 405")
	{
		// The PUT table only holds the excluding template; the GET literal owns
		// the path, so the resource exists but not for this method.
		const auto resp = dispatchTo(f.router, web::http::methods::PUT, "/appmesh/namespaces/team/bindings/effective");
		REQUIRE(resp->m_status == web::http::status_codes::MethodNotAllowed);
		REQUIRE(resp->m_body.find("Method not allowed") != std::string::npos);
		// RFC 9110 §15.5.6: the GET literal owns the path, so Allow names GET and
		// the HEAD that the GET table serves.
		REQUIRE(resp->m_headers.at("Allow") == "GET, HEAD");
	}
	SECTION("PUT reaches the parameter route for other names")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::PUT, "/appmesh/namespaces/team/bindings/deny-y");
		REQUIRE(resp->m_status == web::http::status_codes::OK);
		REQUIRE(f.events == std::vector<std::string>{"handler:put-binding"});
		REQUIRE(params == RestPathParams{{"namespace", "team"}, {"binding", "deny-y"}});
	}
}

TEST_CASE("wrong methods on known paths are 405 while unknown paths are 404", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/subscribe", "", f.handler("literal"));
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "", f.handler("template"));

	SECTION("unknown literal path")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/nope");
		REQUIRE(resp->m_status == web::http::status_codes::NotFound);
		REQUIRE(resp->m_body.find("Path not found GET:/appmesh/nope") != std::string::npos);
	}
	SECTION("known literal path, wrong method")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::POST, "/appmesh/apps/subscribe");
		REQUIRE(resp->m_status == web::http::status_codes::MethodNotAllowed);
		REQUIRE(resp->m_body.find("Method not allowed POST:/appmesh/apps/subscribe") != std::string::npos);
		REQUIRE(resp->m_headers.at("Allow") == "GET, HEAD");
	}
	SECTION("known template shape, wrong method")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::DEL, "/appmesh/apps/web");
		REQUIRE(resp->m_status == web::http::status_codes::MethodNotAllowed);
		REQUIRE(resp->m_body.find("Method not allowed DELETE:/appmesh/apps/web") != std::string::npos);
	}
	SECTION("methods are case-sensitive")
	{
		// Lowercase "get" owns no table; the GET table still makes the path known.
		const auto resp = dispatchTo(f.router, "get", "/appmesh/apps/subscribe");
		REQUIRE(resp->m_status == web::http::status_codes::MethodNotAllowed);
	}
	SECTION("an unknown method on an unknown path is 404")
	{
		const auto resp = dispatchTo(f.router, "BREW", "/appmesh/nope");
		REQUIRE(resp->m_status == web::http::status_codes::NotFound);
	}
	REQUIRE(f.events.empty());
}

TEST_CASE("OPTIONS answers 204 without dispatching to any handler", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/subscribe", "", f.handler("literal"));

	SECTION("known path")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::OPTIONS, "/appmesh/apps/subscribe");
		REQUIRE(resp->m_status == web::http::status_codes::NoContent);
		REQUIRE(resp->m_body.empty());
	}
	SECTION("unknown path")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::OPTIONS, "/appmesh/nope");
		REQUIRE(resp->m_status == web::http::status_codes::NoContent);
	}
	REQUIRE(f.events.empty());
}

TEST_CASE("double slashes are normalized while a trailing slash matches nothing", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/subscribe", "", f.handler("literal"));
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "", f.handler("template"));

	SECTION("double slashes collapse before matching")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh//apps//subscribe");
		REQUIRE(resp->m_status == web::http::status_codes::OK);
		REQUIRE(f.events == std::vector<std::string>{"handler:literal"});
	}
	SECTION("a trailing slash leaves an empty segment that no route matches")
	{
		const auto literal = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/subscribe/");
		REQUIRE(literal->m_status == web::http::status_codes::NotFound);
		const auto templated = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/web/");
		REQUIRE(templated->m_status == web::http::status_codes::NotFound);
		REQUIRE(f.events.empty());
	}
}

TEST_CASE("HEAD is served by the GET table", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/subscribe", "", f.handler("literal"));

	const auto resp = dispatchTo(f.router, web::http::methods::HEAD, "/appmesh/apps/subscribe");
	REQUIRE(resp->m_status == web::http::status_codes::OK);
	REQUIRE(f.events == std::vector<std::string>{"handler:literal"});
}

TEST_CASE("the root path matches a registered root route", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/", "", f.handler("index"));

	const auto resp = dispatchTo(f.router, web::http::methods::GET, "/");
	REQUIRE(resp->m_status == web::http::status_codes::OK);
	REQUIRE(f.events == std::vector<std::string>{"handler:index"});
}

TEST_CASE("the permission check runs before parameter decoding", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "app-view", f.handler("view"));

	SECTION("an allowed request records the check then the handler")
	{
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/web");
		REQUIRE(resp->m_status == web::http::status_codes::OK);
		REQUIRE(f.events == std::vector<std::string>{"check:app-view", "handler:view"});
	}
	SECTION("a rejected parameter is still authenticated first")
	{
		// Deliberate order: authorization precedes path-parameter validation, so
		// a caller who passes the check gets the 400; one who fails it gets 401.
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/%20");
		REQUIRE(resp->m_status == web::http::status_codes::BadRequest);
		REQUIRE(f.events == std::vector<std::string>{"check:app-view"});
	}
}

TEST_CASE("permission failures map to 401 and 403 before any route logic", "[rest][router]")
{
	RouterFixture f;
	f.router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "app-view", f.handler("view"));

	SECTION("a denied permission is 403")
	{
		f.router.setPermissionChecker(
			[](const std::shared_ptr<HttpRequest> &, const std::string &) -> std::string
			{ throw AuthorizationException("missing app-view"); });
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/web");
		REQUIRE(resp->m_status == web::http::status_codes::Forbidden);
		REQUIRE(resp->m_body.find("missing app-view") != std::string::npos);
		REQUIRE(f.events.empty());
	}
	SECTION("an unauthenticated caller is 401 with a bearer challenge")
	{
		f.router.setPermissionChecker(
			[](const std::shared_ptr<HttpRequest> &, const std::string &) -> std::string
			{ throw std::domain_error("token expired"); });
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/web");
		REQUIRE(resp->m_status == web::http::status_codes::Unauthorized);
		REQUIRE(resp->m_body.find("token expired") != std::string::npos);
		REQUIRE(resp->m_headers.count("WWW-Authenticate") == 1);
		REQUIRE(resp->m_headers.at("WWW-Authenticate").find("Bearer") != std::string::npos);
	}
	SECTION("authentication precedes even malformed percent encoding")
	{
		// Documented behavior difference: the old regex layer answered 400 for
		// "%zz" up front; the router authenticates first, so an unauthenticated
		// caller sees 401.
		f.router.setPermissionChecker(
			[](const std::shared_ptr<HttpRequest> &, const std::string &) -> std::string
			{ throw std::domain_error("token expired"); });
		const auto resp = dispatchTo(f.router, web::http::methods::GET, "/appmesh/apps/%zz");
		REQUIRE(resp->m_status == web::http::status_codes::Unauthorized);
	}
}

TEST_CASE("handler exceptions map to stable HTTP statuses", "[rest][router]")
{
	SECTION("domain exceptions keep their dedicated statuses")
	{
		const auto notFound = dispatchThrowing(NotFoundException("no such app"));
		REQUIRE(notFound->m_status == web::http::status_codes::NotFound);
		REQUIRE(notFound->m_body.find("no such app") != std::string::npos);

		const auto forbidden = dispatchThrowing(AuthorizationException("denied"));
		REQUIRE(forbidden->m_status == web::http::status_codes::Forbidden);

		const auto unavailable = dispatchThrowing(AuthenticationUnavailableException("IdP down"));
		REQUIRE(unavailable->m_status == web::http::status_codes::ServiceUnavailable);

		const auto conflict = dispatchThrowing(ConflictException("already exists"));
		REQUIRE(conflict->m_status == web::http::status_codes::Conflict);
	}
	SECTION("client input faults are 400")
	{
		const auto jsonFault = dispatchThrowing(Json::Exception("malformed"));
		REQUIRE(jsonFault->m_status == web::http::status_codes::BadRequest);

		const auto badInput = dispatchThrowing(std::invalid_argument("bad input"));
		REQUIRE(badInput->m_status == web::http::status_codes::BadRequest);
	}
	SECTION("logic faults are 412 and anything else is 500")
	{
		const auto logic = dispatchThrowing(std::runtime_error("precondition broken"));
		REQUIRE(logic->m_status == web::http::status_codes::PreconditionFailed);
		REQUIRE(logic->m_body.find("precondition broken") != std::string::npos);

		const auto generic = dispatchThrowing(CustomError{});
		REQUIRE(generic->m_status == web::http::status_codes::InternalError);
		REQUIRE(generic->m_body.find("Internal server error") != std::string::npos);

		const auto unknown = dispatchThrowing(42);
		REQUIRE(unknown->m_status == web::http::status_codes::InternalError);
		REQUIRE(unknown->m_body.find("Unknown exception") != std::string::npos);
	}
}

TEST_CASE("normalizedRoute labels the matched route for metrics", "[rest][router]")
{
	RestRouter router;
	const auto noop = [](const std::shared_ptr<HttpRequest> &, const RestPathParams &) {};
	router.addRoute(web::http::methods::GET, "/appmesh/apps/subscribe", "", noop);
	router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}", "", noop);
	router.addRoute(web::http::methods::GET, "/appmesh/apps/{app}/output", "", noop);
	router.addRoute(web::http::methods::PUT, "/appmesh/namespaces/{namespace}/bindings/{binding:!effective}", "", noop);

	// Literal routes keep their exact template; parameters become ":param".
	CHECK(router.normalizedRoute(web::http::methods::GET, "/appmesh/apps/subscribe") == "/appmesh/apps/subscribe");
	CHECK(router.normalizedRoute(web::http::methods::GET, "/appmesh/apps/web") == "/appmesh/apps/:param");
	CHECK(router.normalizedRoute(web::http::methods::GET, "/appmesh/apps/web/output") == "/appmesh/apps/:param/output");

	// HEAD reads the GET table.
	CHECK(router.normalizedRoute(web::http::methods::HEAD, "/appmesh/apps/web") == "/appmesh/apps/:param");

	// The excluding template labels like any parameter route.
	CHECK(router.normalizedRoute(web::http::methods::PUT, "/appmesh/namespaces/team/bindings/allow-x") ==
		  "/appmesh/namespaces/:param/bindings/:param");
	// The excluded literal matches no PUT route.
	CHECK(router.normalizedRoute(web::http::methods::PUT, "/appmesh/namespaces/team/bindings/effective") == "unmatched");

	// OPTIONS scans every table in dispatch order.
	CHECK(router.normalizedRoute(web::http::methods::OPTIONS, "/appmesh/namespaces/team/bindings/allow-x") ==
		  "/appmesh/namespaces/:param/bindings/:param");
	CHECK(router.normalizedRoute(web::http::methods::OPTIONS, "/appmesh/apps/web") == "/appmesh/apps/:param");

	// Unknown methods and unknown paths never match.
	CHECK(router.normalizedRoute("BREW", "/appmesh/apps/web") == "unmatched");
	CHECK(router.normalizedRoute(web::http::methods::GET, "/appmesh/nope") == "unmatched");
}

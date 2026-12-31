#pragma once

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "../../common/Utility.h"

class HttpRequest;

// Decoded, validated path parameters captured by a matched route template.
using RestPathParams = std::map<std::string, std::string>;
using RestHandlerFunction = std::function<void(const std::shared_ptr<HttpRequest> &, const RestPathParams &)>;

/// Exact method+path router; {param} templates are parsed once at registration and matched segment by segment.
/// Each route declares the permission enforced before the handler runs; empty = the handler authenticates itself.
class RestRouter
{
public:
	/// Authenticates the request and enforces one permission; returns the principal id.
	using PermissionChecker = std::function<std::string(const std::shared_ptr<HttpRequest> &, const std::string &)>;

	RestRouter();
	~RestRouter();

	void setPermissionChecker(PermissionChecker checker);

	/// Bind a handler to method + path template; clientError is the 400 message for a rejected path parameter.
	void addRoute(const web::http::method &method, const std::string &pathTemplate, const std::string &permission,
				  RestHandlerFunction handler, const char *clientError = "Invalid request path");

	/// Dispatch to the matched route; replies 404/405 when nothing matches.
	void dispatch(const std::shared_ptr<HttpRequest> &message) const;

	/// Metric label of the route matching method+path (":param" placeholders), "unmatched" when none matches.
	/// HEAD reads the GET table; OPTIONS scans every table; unknown methods never match.
	std::string normalizedRoute(const web::http::method &method, const std::string &path) const;

private:
	struct Segment
	{
		std::string literal;
		std::string paramName;
		// Parameter must not equal this literal (the "{id:!effective}" exclusion owned by a more specific route).
		std::string excludedValue;
		bool isParam = false;
	};
	struct Route
	{
		web::http::method method;
		std::string pathTemplate;
		std::string permission;
		std::string clientError;
		RestHandlerFunction handler;
		std::vector<Segment> segments;
		bool allLiteral = true;
	};

	static std::vector<Segment> parseTemplate(const std::string &pathTemplate);
	static std::vector<std::string> splitPath(const std::string &path);
	static std::string decodeParam(const std::string &raw, const std::string &clientError);

	/// Match raw path segments against the template; returns the literal-segment score, or -1 on no match.
	static int matchSegments(const std::vector<Segment> &segments, const std::vector<std::string> &pathSegments);
	static void collectParams(const Route &route, const std::vector<std::string> &pathSegments, RestPathParams &params);

	const std::vector<Route> *tableFor(const web::http::method &method) const;
	const Route *findRoute(const web::http::method &method, const std::string &path,
						   const std::vector<std::string> &pathSegments) const;

	PermissionChecker m_permissionChecker;
	std::vector<Route> m_getRoutes;
	std::vector<Route> m_putRoutes;
	std::vector<Route> m_postRoutes;
	std::vector<Route> m_patchRoutes;
	std::vector<Route> m_deleteRoutes;
};

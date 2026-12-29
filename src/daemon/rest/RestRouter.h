#pragma once

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "../../common/Utility.h"

class HttpRequest;

using RestPathParams = std::map<std::string, std::string>;
using RestHandlerFunction = std::function<void(const std::shared_ptr<HttpRequest> &, const RestPathParams &)>;

class RestRouter
{
public:
	/// Authenticates the request and enforces one permission; returns the principal id.
	using PermissionChecker = std::function<std::string(const std::shared_ptr<HttpRequest> &, const std::string &)>;

	RestRouter();
	~RestRouter();

	void setPermissionChecker(PermissionChecker checker);

	/// Bind a handler to method + path template. clientError is the neutral
	/// message a rejected path parameter produces (400).
	void addRoute(const web::http::method &method, const std::string &pathTemplate, const std::string &permission,
				  RestHandlerFunction handler, const char *clientError = "Invalid request path");

	/// Dispatch to the matched route; replies 404/405 when nothing matches.
	void dispatch(const std::shared_ptr<HttpRequest> &message) const;

	std::string normalizedRoute(const web::http::method &method, const std::string &path) const;

private:
	struct Segment
	{
		std::string literal;
		std::string paramName;
		// The parameter must not equal this literal (the "{id:!effective}"
		// exclusion a more specific sibling route owns).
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
	static std::string decodeParam(const Segment &segment, const std::string &raw, const std::string &clientError);

	/// Match raw path segments against the template; returns the literal-segment
	/// score, or -1 when the path does not match.
	static int matchSegments(const std::vector<Segment> &segments, const std::vector<std::string> &pathSegments);
	static bool paramsMatch(const Route &route, const std::vector<std::string> &pathSegments, RestPathParams &params);

	const Route *findRoute(const web::http::method &method, const std::string &path,
						   const std::vector<std::string> &pathSegments) const;
	const std::vector<Route> *tableFor(const web::http::method &method) const;

	PermissionChecker m_permissionChecker;
	std::vector<Route> m_getRoutes;
	std::vector<Route> m_putRoutes;
	std::vector<Route> m_postRoutes;
	std::vector<Route> m_patchRoutes;
	std::vector<Route> m_deleteRoutes;
};

// src/daemon/rest/RestRouter.cpp
#include "RestRouter.h"

#include <stdexcept>

#include "../security/Security.h"
#include "HandlerUtils.h"
#include "http/HttpRequest.h"
#include "RestBase.h"

RestRouter::RestRouter() {}

RestRouter::~RestRouter() {}

void RestRouter::setPermissionChecker(PermissionChecker checker) { m_permissionChecker = std::move(checker); }

std::vector<RestRouter::Segment> RestRouter::parseTemplate(const std::string &pathTemplate)
{
	std::vector<Segment> segments;
	for (const auto &part : splitPath(pathTemplate))
	{
		Segment segment;
		if (part.size() > 2 && part.front() == '{' && part.back() == '}')
		{
			auto inner = part.substr(1, part.size() - 2);
			segment.isParam = true;
			const auto exclusion = inner.find(":!");
			if (exclusion == std::string::npos)
			{
				segment.paramName = std::move(inner);
			}
			else
			{
				segment.paramName = inner.substr(0, exclusion);
				segment.excludedValue = inner.substr(exclusion + 2);
			}
		}
		else
		{
			segment.literal = part;
		}
		segments.push_back(std::move(segment));
	}
	return segments;
}

std::vector<std::string> RestRouter::splitPath(const std::string &path)
{
	std::vector<std::string> segments;
	size_t start = (path.empty() || path[0] != '/') ? 0 : 1;
	for (size_t pos = start; pos <= path.size();)
	{
		const auto slash = path.find('/', pos);
		segments.push_back(path.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos));
		if (slash == std::string::npos)
			break;
		pos = slash + 1;
	}
	// A trailing '/' leaves no empty segment; it must not make "/a/" match "/a/{p}"
	if (!path.empty() && path.back() == '/' && path.size() > 1)
		segments.emplace_back();
	return segments;
}

int RestRouter::matchSegments(const std::vector<Segment> &segments, const std::vector<std::string> &pathSegments)
{
	if (segments.size() != pathSegments.size())
		return -1;
	int score = 0;
	for (size_t i = 0; i < segments.size(); ++i)
	{
		const auto &segment = segments[i];
		const auto &raw = pathSegments[i];
		if (!segment.isParam)
		{
			if (raw != segment.literal)
				return -1;
			++score;
			continue;
		}
		// Same shape as the former route regex ([^/\*]+) on the raw path: a
		// parameter is one non-empty segment without '*'.
		if (raw.empty() || raw.find('*') != std::string::npos)
			return -1;
		if (!segment.excludedValue.empty() && raw == segment.excludedValue)
			return -1;
	}
	return score;
}

std::string RestRouter::decodeParam(const Segment &segment, const std::string &raw, const std::string &clientError)
{
	auto decoded = Utility::stdStringTrim(Utility::decodeURIComponent(raw));
	if (decoded.empty())
		throw std::invalid_argument("Empty path parameter");
	if (hasUnsafeRouteChars(decoded))
		throw std::invalid_argument(clientError);
	return decoded;
}

bool RestRouter::paramsMatch(const Route &route, const std::vector<std::string> &pathSegments, RestPathParams &params)
{
	for (size_t i = 0; i < route.segments.size(); ++i)
	{
		const auto &segment = route.segments[i];
		if (segment.isParam)
			params[segment.paramName] = decodeParam(segment, pathSegments[i], route.clientError);
	}
	return true;
}

const std::vector<RestRouter::Route> *RestRouter::tableFor(const web::http::method &method) const
{
	if (method == web::http::methods::GET || method == web::http::methods::HEAD)
		return &m_getRoutes;
	if (method == web::http::methods::PUT)
		return &m_putRoutes;
	if (method == web::http::methods::POST)
		return &m_postRoutes;
	if (method == web::http::methods::PATCH)
		return &m_patchRoutes;
	if (method == web::http::methods::DEL)
		return &m_deleteRoutes;
	return nullptr;
}

const RestRouter::Route *RestRouter::findRoute(const web::http::method &method, const std::string &path,
											   const std::vector<std::string> &pathSegments) const
{
	const auto *routes = tableFor(method);
	if (!routes)
		return nullptr;

	const Route *best = nullptr;
	int bestScore = -1;
	for (const auto &route : *routes)
	{
		// Same precedence as the former dispatch: the exact literal key outranks
		// parameter templates sharing its prefix.
		if (route.allLiteral)
		{
			if (path == route.pathTemplate)
				return &route;
			continue;
		}
		const int score = matchSegments(route.segments, pathSegments);
		if (score > bestScore)
		{
			best = &route;
			bestScore = score;
		}
	}
	return best;
}

void RestRouter::addRoute(const web::http::method &method, const std::string &pathTemplate, const std::string &permission,
						  RestHandlerFunction handler, const char *clientError)
{
	const static char fname[] = "RestRouter::addRoute() ";
	LOG_DBG << fname << "bind " << method << " for " << pathTemplate;

	Route route;
	route.method = method;
	route.pathTemplate = pathTemplate;
	route.permission = permission;
	route.clientError = clientError;
	route.handler = std::move(handler);
	route.segments = parseTemplate(pathTemplate);
	route.allLiteral =
		std::none_of(route.segments.begin(), route.segments.end(), [](const Segment &segment) { return segment.isParam; });

	if (method == web::http::methods::GET)
		m_getRoutes.push_back(std::move(route));
	else if (method == web::http::methods::PUT)
		m_putRoutes.push_back(std::move(route));
	else if (method == web::http::methods::POST)
		m_postRoutes.push_back(std::move(route));
	else if (method == web::http::methods::PATCH)
		m_patchRoutes.push_back(std::move(route));
	else if (method == web::http::methods::DEL)
		m_deleteRoutes.push_back(std::move(route));
	else
		LOG_ERR << fname << "Method <" << method << "> not supported for path <" << pathTemplate << ">";
}

void RestRouter::dispatch(const std::shared_ptr<HttpRequest> &message) const
{
	const static char fname[] = "RestRouter::dispatch() ";
	REST_INFO_PRINT;

	const auto path = Utility::stringReplace(message->m_relative_uri, "//", "/");
	const auto pathSegments = splitPath(path);
	const auto *route = findRoute(message->m_method, path, pathSegments);

	if (!route)
	{
		if (message->m_method == web::http::methods::OPTIONS)
		{
			LOG_DBG << fname << "204 NoContent " << message->m_method << ":" << path;
			message->reply(web::http::status_codes::NoContent);
			return;
		}
		// A path served by another method is "405 Method Not Allowed", not "404":
		// the resource exists, only the method is unsupported.
		std::vector<std::string> allow;
		for (const auto &table :
			 {std::pair{&m_getRoutes, "GET"}, {&m_putRoutes, "PUT"}, {&m_postRoutes, "POST"}, {&m_patchRoutes, "PATCH"}, {&m_deleteRoutes, "DELETE"}})
		{
			const bool matches = std::any_of(table.first->begin(), table.first->end(), [&](const Route &candidate)
											 { return candidate.allLiteral ? path == candidate.pathTemplate
																		   : matchSegments(candidate.segments, pathSegments) >= 0; });
			if (matches)
			{
				allow.push_back(table.second);
				// HEAD is served from the GET table.
				if (table.first == &m_getRoutes)
					allow.push_back("HEAD");
			}
		}
		if (!allow.empty())
		{
			// RFC 9110 §15.5.6: 405 MUST carry an Allow header.
			LOG_WAR << fname << "405 MethodNotAllowed " << message->m_method << ":" << path;
			std::string allowHeader;
			for (const auto &method : allow)
			{
				if (!allowHeader.empty())
					allowHeader.append(", ");
				allowHeader.append(method);
			}
			message->reply(web::http::status_codes::MethodNotAllowed,
						   Utility::text2json("Method not allowed " + message->m_method + ":" + path),
						   {{"Allow", allowHeader}});
			return;
		}
		LOG_WAR << fname << "404 NotFound " << message->m_method << ":" << path;
		message->reply(web::http::status_codes::NotFound,
					   Utility::text2json("Path not found " + message->m_method + ":" + path));
		return;
	}

	// TODO: those exception are well designed for different usage that reflect Client result
	try
	{
		// The route's declared permission runs before parameter decoding and the
		// handler; empty means the handler authenticates itself.
		if (!route->permission.empty())
			m_permissionChecker(message, route->permission);
		RestPathParams params;
		paramsMatch(*route, pathSegments, params);
		route->handler(message, params);
	}
	catch (const NotFoundException &e)
	{
		LOG_WAR << fname << "404 NotFound " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::NotFound, Utility::text2json(e.what()));
	}
	catch (const AuthenticationUnavailableException &e)
	{
		LOG_WAR << fname << "503 ServiceUnavailable " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::ServiceUnavailable, Utility::text2json(e.what()));
	}
	catch (const AuthorizationException &e)
	{
		LOG_WAR << fname << "403 Forbidden " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::Forbidden, Utility::text2json(e.what()));
	}
	catch (const ConflictException &e)
	{
		LOG_WAR << fname << "409 Conflict " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::Conflict, Utility::text2json(e.what()));
	}
	catch (const std::domain_error &e)
	{
		LOG_WAR << fname << "401 Unauthorized " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::Unauthorized, Utility::text2json(e.what()),
					   {{"WWW-Authenticate", HTTP_HEADER_VALUE_BEARER_CHALLENGE ", error=\"invalid_token\""}});
	}
	catch (const Json::Exception &e)
	{
		// Client JSON fault: unparseable body or wrong-typed/missing fields
		LOG_WAR << fname << "400 JsonError " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::BadRequest, Utility::text2json(e.what()));
	}
	catch (const std::invalid_argument &e)
	{
		// Input issue: invalid_argument -> 400
		LOG_WAR << fname << "400 BadRequest " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::BadRequest, Utility::text2json(e.what()));
	}
	catch (const std::runtime_error &e)
	{
		// Logic issue: runtime_error -> 412
		LOG_WAR << fname << "412 RuntimeError " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::PreconditionFailed, Utility::text2json(e.what()));
	}
	catch (const std::exception &e)
	{
		// Others: Server issue
		LOG_ERR << fname << "500 InternalServerError " << message->m_method << ":" << path << " - " << e.what();
		message->reply(web::http::status_codes::InternalError, Utility::text2json("Internal server error"));
	}
	catch (...)
	{
		// Others: Server issue
		LOG_ERR << fname << "500 InternalServerError " << message->m_method << ":" << path << " - Unknown exception";
		message->reply(web::http::status_codes::InternalError, Utility::text2json("Unknown exception"));
	}
}

std::string RestRouter::normalizedRoute(const web::http::method &method, const std::string &path) const
{
	const auto pathSegments = splitPath(path);

	if (method == web::http::methods::OPTIONS)
	{
		// OPTIONS owns no table; scan every table in dispatch order like the
		// former metric normalization did.
		for (const auto *routes :
			 {&m_getRoutes, &m_putRoutes, &m_postRoutes, &m_patchRoutes, &m_deleteRoutes})
		{
			for (const auto &route : *routes)
			{
				if (route.allLiteral ? path == route.pathTemplate
									 : matchSegments(route.segments, pathSegments) >= 0)
				{
					std::string label;
					for (const auto &segment : route.segments)
						label += "/" + (segment.isParam ? std::string(":param") : segment.literal);
					return label;
				}
			}
		}
		return "unmatched";
	}

	const auto *routes = tableFor(method);
	if (!routes)
		return "unmatched";
	const Route *best = nullptr;
	int bestScore = -1;
	for (const auto &route : *routes)
	{
		if (route.allLiteral)
		{
			if (path == route.pathTemplate)
				return route.pathTemplate;
			continue;
		}
		const int score = matchSegments(route.segments, pathSegments);
		if (score > bestScore)
		{
			best = &route;
			bestScore = score;
		}
	}
	if (!best)
		return "unmatched";

	std::string label;
	for (const auto &segment : best->segments)
		label += "/" + (segment.isParam ? std::string(":param") : segment.literal);
	return label;
}

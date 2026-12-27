// src/common/RestClient.cpp
// Backend-agnostic parts of the HTTP client facade. The request() transport
// lives in RestClientDrogon.cpp.
#include "RestClient.h"
#include "UriParser.hpp"
#include "Utility.h"

void HttpResponse::raiseForStatus()
{
	if (statusCode < web::http::status_codes::OK || statusCode >= web::http::status_codes::MultipleChoices)
		throw std::runtime_error("HTTP request failed with status code: " + std::to_string(statusCode) +
								 " response: " + text);
}

ClientSSLConfig::ClientSSLConfig() : m_verify_server(false) {}

bool RestClient::parseRequestTarget(const std::string &host, const std::string &path,
									const std::map<std::string, std::string> &query, RequestTarget &out, std::string &error)
{
	const Uri uri = Uri::parse(host);
	out.useSSL = uri.scheme == "https";
	if (uri.host.empty() || (!uri.scheme.empty() && uri.scheme != "http" && !out.useSSL))
	{
		error = "unsupported or invalid host URL: " + host;
		return false;
	}
	out.host = uri.host;
	// IPv6 literal brackets belong to the URI/Host header, not resolution or TLS hostname checks.
	if (out.host.size() >= 2 && out.host.front() == '[' && out.host.back() == ']')
		out.host = out.host.substr(1, out.host.size() - 2);
	out.port = uri.port >= 0 ? uri.port : (out.useSSL ? 443 : 80);

	// Request target: path plus percent-encoded query string.
	out.target = path.empty() ? std::string("/") : path;
	if (out.target.front() != '/')
		out.target.insert(out.target.begin(), '/');
	if (!query.empty())
	{
		out.target += '?';
		bool first = true;
		for (const auto &[key, value] : query)
		{
			if (!first)
				out.target += '&';
			out.target += Utility::encodeURIComponent(key) + "=" + Utility::encodeURIComponent(value);
			first = false;
		}
	}

	out.hostHeader = uri.host;
	if (out.host.find(':') != std::string::npos && (out.hostHeader.empty() || out.hostHeader.front() != '['))
		out.hostHeader = "[" + out.hostHeader + "]";
	if ((out.useSSL && out.port != 443) || (!out.useSSL && out.port != 80))
		out.hostHeader += ":" + std::to_string(out.port);
	return true;
}

#pragma once

#include <map>
#include <memory>
#include <string>

#include "HttpHeaderMap.h"
#include "Utility.h"

struct HttpResponse
{
	long statusCode = 0;
	std::string text;
	HttpHeaderMap header;

	void raiseForStatus();
};

struct ClientSSLConfig
{
	ClientSSLConfig();
	bool m_verify_server;               // verify the server certificate and host name
	std::string m_ca_location;          // trusted CA file or directory
	std::string m_client_cert_location; // client certificate PEM file
	std::string m_client_key_location;  // client private key PEM file
};

/// Synchronous HTTP client facade; the transport backend is trantor (RestClientDrogon.cpp).
class RestClient
{
public:
	/// Send an HTTP request; response headers are lower-cased and matched case-insensitively.
	/// Body is sent for POST/PUT only; Content-Type defaults to application/json when unset.
	/// timeoutSeconds <= 0 uses the client default; sslConfig nullptr applies no TLS options.
	static std::shared_ptr<HttpResponse> request(const std::string &host, const web::http::method &mtd,
												 const std::string &path, const std::string &body,
												 std::map<std::string, std::string> header,
												 std::map<std::string, std::string> query, long timeoutSeconds = 0,
												 const ClientSSLConfig *sslConfig = nullptr);

private:
	struct RequestTarget
	{
		std::string host;
		int port = 0;
		bool useSSL = false;
		// target: path plus percent-encoded query; hostHeader: host[:port] value for the Host header.
		std::string target;
		std::string hostHeader;
	};
	// Shared URL handling of both backends: validation, default port, request target and Host header value.
	static bool parseRequestTarget(const std::string &host, const std::string &path,
								   const std::map<std::string, std::string> &query, RequestTarget &out, std::string &error);
};

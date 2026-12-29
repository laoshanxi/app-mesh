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

class RestClient
{
public:
	/**
	 * @details Response header names are stored lower-cased and matched case-insensitively (see HttpHeaderMap).
	 *          The request body is sent for POST/PUT requests only (Content-Type defaults to
	 *          application/json when the caller did not set one).
	 *
	 * @param host The server host address (scheme://host[:port])
	 * @param timeoutSeconds Request timeout override; zero uses the client default
	 * @param sslConfig Per-request TLS configuration; nullptr applies no TLS options
	 */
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
		std::string target;
		std::string hostHeader;
	};
	static bool parseRequestTarget(const std::string &host, const std::string &path,
								   const std::map<std::string, std::string> &query, RequestTarget &out, std::string &error);
};

// src/daemon/rest/Data.h
#pragma once
#include <cstdint>
#include <string>
#include <tuple>
#include <vector>

#include <msgpack.hpp>

#ifdef __has_include
#if __has_include(<ace/SSL/SSL_SOCK_Stream.h>)
#include <ace/SSL/SSL_SOCK_Stream.h>
#else
#include <ace/SSL_SOCK_Stream.h>
#endif
#else
#include <ace/SSL/SSL_SOCK_Stream.h>
#endif

#include "../../common/HttpHeaderMap.h"

using ByteBuffer = std::vector<std::uint8_t>;

// Bundles all lws-related fields into a single per-protocol reference.
// Used by HttpRequest and HttpRequestContext to maintain "one reference per protocol".
struct LwsSessionRef
{
	LwsSessionRef() = default;
	LwsSessionRef(const void *w, uint64_t r, uint64_t s) : wsi(w), reqId(r), sessionId(s) {}

	const void *wsi = nullptr;
	uint64_t reqId = 0;		// ABA protection for HTTP responses
	uint64_t sessionId = 0; // ABA protection for WS sessions
	// True when the frame arrived on the lws HTTP protocol rather than a WebSocket.
	bool httpFrame = false;
	// Server-side transport identity, captured from the accepted socket. Empty
	// when the transport cannot vouch for it; never client-supplied.
	std::string peerAddress;
	std::string principalId;
	bool managedWorker = false;
	explicit operator bool() const { return wsi != nullptr; }
};

class Response
{
public:
	Response();
	virtual ~Response();
	std::string serialize() const;
	bool deserialize(const std::uint8_t *data, std::size_t dataSize);

	void applyCorsHeaders(const std::string &origin);
	void applySecurityHeaders();

public:
	std::string uuid;
	std::string request_uri;
	int http_status;
	std::string body_msg_type;
	std::vector<std::uint8_t> body;
	std::map<std::string, std::string> headers;
	HttpHeaderMap file_upload_request_headers;

	MSGPACK_DEFINE_MAP(uuid, request_uri, http_status, body_msg_type, body, headers);
};

class Request
{
public:
	Request() = default;
	~Request() = default;

	std::string serialize() const;
	bool deserialize(const ByteBuffer &data);

	bool contain_body() const;
public:
	std::string uuid;
	std::string request_uri;
	std::string http_method;
	std::string client_addr;
	// Front-end-assigned identity of the carrying HTTP connection (empty when the
	// transport is multiplexed); lets a close answer the requests pinned to it.
	std::string connection_id;
	std::vector<std::uint8_t> body; // raw binary
	HttpHeaderMap headers;
	std::map<std::string, std::string> query;

	MSGPACK_DEFINE_MAP(uuid, request_uri, http_method, client_addr, connection_id, body, headers, query);
};

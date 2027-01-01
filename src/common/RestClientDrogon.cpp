#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <future>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

#include <trantor/net/EventLoop.h>
#include <trantor/net/EventLoopThread.h>
#include <trantor/net/InetAddress.h>
#include <trantor/net/TLSPolicy.h>
#include <trantor/net/TcpClient.h>
#include <trantor/net/TcpConnection.h>
#include <trantor/utils/MsgBuffer.h>

#include "RestClient.h"
#include "TlsConfig.h"
#include "UriParser.hpp"
#include "Utility.h"

// Synchronous HTTP client on trantor with a dedicated event loop thread (callers stay blocking).
// drogon::HttpClient is intentionally not used: trantor::TLSPolicy covers ClientSSLConfig via TlsConfig.

namespace
{
	constexpr const char *HTTP_USER_AGENT_HEADER = "User-Agent";
	constexpr const char *HTTP_USER_AGENT = "appmesh-daemon";
	constexpr long REQUEST_TIMEOUT_SECONDS = 200L;

	// Process-wide event loop thread driving all outbound HTTP client connections.
	trantor::EventLoop *httpClientLoop()
	{
		static struct LoopHolder
		{
			trantor::EventLoopThread thread;
			trantor::EventLoop *loop;
			LoopHolder() : thread("appmesh-rest"), loop(nullptr)
			{
				thread.run();
				while ((loop = thread.getLoop()) == nullptr)
					std::this_thread::yield();
			}
		} holder;
		return holder.loop;
	}

	struct RequestState
	{
		std::promise<void> donePromise;
		std::shared_ptr<HttpResponse> response = std::make_shared<HttpResponse>();
		ClientSSLConfig ssl;
		std::string requestWire;
		std::string raw;
		size_t bodyStart = 0;
		long contentLength = -1;
		bool headersParsed = false;
		bool chunked = false;
		// Incremental chunked decoding: unconsumed offset and decoded payload so far.
		size_t chunkPos = 0;
		std::string decoded;
		bool finished = false;
		trantor::TcpConnectionPtr conn;
		std::shared_ptr<trantor::TcpClient> client;

		// Must run on the event loop thread; the first call wins.
		void finish(const std::string &error)
		{
			if (finished)
				return;
			finished = true;
			if (!error.empty())
				response->text = error;
			donePromise.set_value();
		}
	};

	// Decode a chunked body. With atEof, a missing terminator (the final "0\r\n\r\n") is accepted:
	// the peer may close without it, and the chunks that arrived carry the whole payload.
	bool decodeChunkedBody(const std::string &data, std::string &out, bool atEof = false)
	{
		size_t pos = 0;
		while (true)
		{
			const auto eol = data.find("\r\n", pos);
			if (eol == std::string::npos)
				return atEof;
			// Chunk extensions (";...") are ignored.
			const auto sizeText = data.substr(pos, eol - pos);
			unsigned long chunkSize = 0;
			const auto result = std::from_chars(sizeText.data(), sizeText.data() + sizeText.size(), chunkSize);
			if (result.ec != std::errc{} || result.ptr == sizeText.data())
				return false;
			pos = eol + 2;
			if (chunkSize == 0)
			{
				// Optional trailer part, terminated by an empty line.
				while (true)
				{
					const auto trailerEnd = data.find("\r\n", pos);
					if (trailerEnd == std::string::npos)
						return atEof;
					if (trailerEnd == pos)
						return true;
					pos = trailerEnd + 2;
				}
			}
			if (data.size() < pos + chunkSize + 2)
			{
				// A truncated final chunk is dropped; complete chunks are kept.
				if (atEof && data.size() > pos)
					out.append(data, pos, data.size() - pos);
				return atEof;
			}
			out.append(data, pos, chunkSize);
			pos += chunkSize + 2;
		}
	}

	// Incremental chunked decoding: parse forward from state.chunkPos and append complete
	// chunks to state.decoded, so each network read costs only the new data.
	bool consumeChunkedBody(RequestState &state)
	{
		const std::string &raw = state.raw;
		size_t pos = state.chunkPos;
		while (true)
		{
			const auto eol = raw.find("\r\n", pos);
			if (eol == std::string::npos)
				return false;
			// Chunk extensions (";...") are ignored.
			const auto sizeText = raw.substr(pos, eol - pos);
			unsigned long chunkSize = 0;
			const auto result = std::from_chars(sizeText.data(), sizeText.data() + sizeText.size(), chunkSize);
			if (result.ec != std::errc{} || result.ptr == sizeText.data())
				return false;
			pos = eol + 2;
			if (chunkSize == 0)
			{
				// Optional trailer part, terminated by an empty line.
				while (true)
				{
					const auto trailerEnd = raw.find("\r\n", pos);
					if (trailerEnd == std::string::npos)
						return false;
					if (trailerEnd == pos)
					{
						state.chunkPos = trailerEnd + 2;
						return true;
					}
					pos = trailerEnd + 2;
				}
			}
			if (raw.size() < pos + chunkSize + 2)
				return false;
			state.decoded.append(raw, pos, chunkSize);
			pos += chunkSize + 2;
			state.chunkPos = pos;
		}
	}

	// Returns true once the complete response (headers + body) has been received.
	bool tryCompleteResponse(RequestState &state)
	{
		if (!state.headersParsed)
		{
			// Interim 1xx responses carry no body and are skipped; 101 (protocol switch) is final.
			size_t headerBase = 0;
			size_t headerEnd = std::string::npos;
			size_t lineEnd = std::string::npos;
			long statusCode = 0;
			while (true)
			{
				headerEnd = state.raw.find("\r\n\r\n", headerBase);
				if (headerEnd == std::string::npos)
					return false;
				lineEnd = state.raw.find("\r\n", headerBase);
				const auto space = state.raw.find(' ', headerBase);
				if (lineEnd == std::string::npos || space == std::string::npos || space > lineEnd)
				{
					state.finish("malformed HTTP response status line");
					return true;
				}
				statusCode = 0;
				std::from_chars(state.raw.data() + space + 1, state.raw.data() + lineEnd, statusCode);
				if (statusCode >= 100 && statusCode < 200 && statusCode != 101)
				{
					headerBase = headerEnd + 4;
					continue;
				}
				break;
			}
			state.response->statusCode = statusCode;

			size_t pos = lineEnd + 2;
			while (pos < headerEnd)
			{
				const auto eol = state.raw.find("\r\n", pos);
				if (eol == std::string::npos || eol > headerEnd)
					break;
				const auto colon = state.raw.find(':', pos);
				if (colon != std::string::npos && colon < eol)
				{
					auto key = Utility::stdStringTrim(state.raw.substr(pos, colon - pos));
					auto value = Utility::stdStringTrim(state.raw.substr(colon + 1, eol - colon - 1));
					if (!key.empty())
						state.response->header[key] = std::move(value);
				}
				pos = eol + 2;
			}

			state.bodyStart = headerEnd + 4;
			state.headersParsed = true;

			const auto transferEncoding = state.response->header.get("transfer-encoding");
			const auto teLower = Utility::strTolower(transferEncoding);
			if (teLower.find("chunked") != std::string::npos)
			{
				state.chunked = true;
				state.chunkPos = state.bodyStart;
			}
			else if (state.response->header.count("content-length") > 0)
			{
				// A malformed value parses as 0 (empty body); -1 stays reserved for connection-close framing.
				const auto value = state.response->header.get("content-length");
				long len = 0;
				std::from_chars(value.data(), value.data() + value.size(), len);
				state.contentLength = len;
			}
		}

		const size_t bodyBytes = state.raw.size() - state.bodyStart;
		if (state.chunked)
		{
			if (!consumeChunkedBody(state))
				return false;
			state.response->text.swap(state.decoded);
			return true;
		}
		if (state.contentLength >= 0)
		{
			if (bodyBytes < static_cast<size_t>(state.contentLength))
				return false;
			state.response->text = state.raw.substr(state.bodyStart, static_cast<size_t>(state.contentLength));
			return true;
		}
		return false;
	}

	std::string buildRequestWire(const web::http::method &mtd, const std::string &pathWithQuery,
								 const std::string &hostHeader, const std::map<std::string, std::string> &header,
								 const std::string &body)
	{
		// Transport semantics: a body is sent for POST/PUT only.
		const bool sendBody = !body.empty() && (mtd == web::http::methods::POST || mtd == web::http::methods::PUT);

		std::ostringstream os;
		os << mtd << ' ' << pathWithQuery << " HTTP/1.1\r\n";
		os << "Host: " << hostHeader << "\r\n";
		os << HTTP_USER_AGENT_HEADER << ": " << HTTP_USER_AGENT << "\r\n";
		bool hasContentType = false;
		for (const auto &[key, value] : header)
		{
			os << key << ": " << value << "\r\n";
			if (key.size() == std::strlen("Content-Type") && Utility::strTolower(key) == "content-type")
				hasContentType = true;
		}
		if (sendBody)
		{
			if (!hasContentType)
				os << "Content-Type: " << web::http::mime_types::application_json << "\r\n";
			os << "Content-Length: " << body.size() << "\r\n";
		}
		// Connection: close also delimits bodies without Content-Length, so no keep-alive bookkeeping is needed.
		os << "Connection: close\r\n\r\n";
		if (sendBody)
			os << body;
		return os.str();
	}
}

std::shared_ptr<HttpResponse> RestClient::request(const std::string &host, const web::http::method &mtd,
												  const std::string &path, const std::string &body,
												  std::map<std::string, std::string> header,
												  std::map<std::string, std::string> query, long timeoutSeconds,
												  const ClientSSLConfig *sslConfig)
{
	const static char fname[] = "RestClient::request() ";

	auto state = std::make_shared<RequestState>();

	RequestTarget target;
	std::string targetError;
	if (!parseRequestTarget(host, path, query, target, targetError))
	{
		state->response->text = std::move(targetError);
		LOG_ERR << fname << state->response->text;
		return state->response;
	}
	if (sslConfig != nullptr)
		state->ssl = *sslConfig;
	state->requestWire = buildRequestWire(mtd, target.target, target.hostHeader, header, body);

	std::string resolveError;
	// Resolution shares the request's total budget.
	const long totalTimeout = timeoutSeconds > 0 ? timeoutSeconds : REQUEST_TIMEOUT_SECONDS;
	const std::string ip = Utility::resolveHostAddress(target.host, resolveError, totalTimeout);
	if (ip.empty())
	{
		state->response->text = "DNS resolution failed for " + target.host + ": " + resolveError;
		LOG_ERR << fname << state->response->text;
		return state->response;
	}

	auto future = state->donePromise.get_future();
	auto *loop = httpClientLoop();

	loop->runInLoop(
		[state, loop, ip, port = target.port, useSSL = target.useSSL, hostName = target.host]() mutable
		{
			try
			{
				auto client = std::make_shared<trantor::TcpClient>(
					loop, trantor::InetAddress(ip, static_cast<uint16_t>(port), ip.find(':') != std::string::npos),
					"appmesh-rest");

				client->setConnectionCallback(
					[state](const trantor::TcpConnectionPtr &conn)
					{
						if (state->finished)
							return;
						if (conn->connected())
						{
							state->conn = conn;
							conn->send(state->requestWire);
						}
						else
						{
							// Connection closed: complete from whatever was received. A TLS close notification can
							// race the final data records; drain the input buffer before declaring incompleteness.
							auto *input = conn->getRecvBuffer();
							if (input && input->readableBytes() > 0)
							{
								state->raw.append(input->peek(), input->readableBytes());
								input->retrieveAll();
							}
							if (tryCompleteResponse(*state))
								state->finish(std::string());
							else if (!state->headersParsed)
								state->finish("connection closed before response headers received");
							else if (state->chunked)
							{
								std::string body = std::move(state->decoded);
								if (decodeChunkedBody(state->raw.substr(state->chunkPos), body, true))
								{
									state->response->text.swap(body);
									state->finish(std::string());
								}
								else
									state->finish("connection closed before response body completed");
							}
							else if (state->contentLength < 0)
							{
								state->response->text = state->raw.substr(state->bodyStart);
								state->finish(std::string());
							}
							else
							{
								LOG_WAR << "RestClient response body incomplete on close: raw <" << state->raw.size()
										<< "> bytes, chunked <" << state->chunked << ">, content-length <"
										<< state->contentLength << ">";
								state->finish("connection closed before response body completed");
							}
						}
					});
				client->setConnectionErrorCallback([state]() { state->finish("connection to peer failed"); });
				client->setMessageCallback(
					[state, loop](const trantor::TcpConnectionPtr &conn, trantor::MsgBuffer *buf)
					{
						if (!state->finished)
						{
							// Defer the close off the data callback: closing an SSL connection inside its
							// own message callback races trantor's TLS teardown (spurious ENOTCONN FATAL).
							const auto closeConn = [loop, conn]() { loop->queueInLoop([conn]() { conn->forceClose(); }); };
							try
							{
								state->raw.append(buf->peek(), buf->readableBytes());
								if (state->raw.size() > MAX_HTTP_BODY_SIZE)
								{
									state->finish("response exceeds the client body limit");
									closeConn();
								}
								else if (tryCompleteResponse(*state))
								{
									state->finish(std::string());
									closeConn();
								}
							}
							catch (...)
							{
								state->finish("response processing failed");
								closeConn();
							}
						}
						buf->retrieveAll();
					});

				if (useSSL)
				{
					const auto ssl = state->ssl;
					client->enableSSL(TlsConfig::clientPolicy(
						ssl.m_verify_server, hostName, ssl.m_ca_location, ssl.m_client_cert_location,
						ssl.m_client_key_location));
				}

				state->client = client;
				client->connect();
			}
			catch (const std::exception &ex)
			{
				state->finish(std::string("failed to set up the connection: ") + ex.what());
			}
		});

	auto waitStatus = future.wait_for(std::chrono::seconds(totalTimeout));
	if (waitStatus == std::future_status::timeout)
	{
		loop->runInLoop(
			[state]()
			{
				state->finish("request timeout");
				if (state->conn)
					state->conn->forceClose();
			});
		// Let the event loop finalize the response object; only the loop thread touches it.
		waitStatus = future.wait_for(std::chrono::seconds(2));
	}

	if (waitStatus == std::future_status::ready)
	{
		future.get();
		if (state->response->statusCode == 0)
			LOG_ERR << fname << "request to <" << host << "> failed: " << state->response->text;
		// trantor objects must be released on their event loop thread. The connection's
		// callbacks capture state, so conn must go too or the cycle keeps the socket open.
		loop->runInLoop(
			[state]() mutable
			{
				state->conn.reset();
				state->client.reset();
			});
		return state->response;
	}

	// The loop is wedged and still owns the response object; hand the caller a detached timeout
	// answer instead of racing the loop thread for it.
	LOG_ERR << fname << "request to <" << host << "> timed out without a loop response";
	auto timeoutResponse = std::make_shared<HttpResponse>();
	timeoutResponse->statusCode = 0;
	timeoutResponse->text = "request timeout";
	loop->runInLoop(
		[state = std::move(state)]() mutable
		{
			state->conn.reset();
			state->client.reset();
		});
	return timeoutResponse;
}

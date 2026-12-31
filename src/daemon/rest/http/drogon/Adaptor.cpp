#include "Adaptor.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <sys/stat.h>
#include <thread>

#ifdef _WIN32
#include <mstcpip.h>
#else
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

#include <json/json.h>

#include "../../../../common/DurationParse.h"
#include "../../../../common/StreamLogger.h"
#include "../../../../common/TlsConfig.h"
#include "../../../../common/Utility.h"
#include "../../../../common/json.h"
#include "../../../Configuration.h"
#include "../../../DaemonContext.h"
#include "../../../application/Application.h"
#include "../../../security/AuthorizationEngine.h"
#include "../../../security/RequestHardening.h"
#include "../../../security/Security.h"
#include "../../../security/TenancyStore.h"
#include "../../UploadTicket.h"
#include "../../event/Data.h"
#include "../../event/EventDispatcher.h"
#include "../../event/Worker.h"
#include "../FileUpload.h"
#include "../HttpRequest.h"
#include "../SseSink.h"
#include "../tcp/FrameCodec.h"
#include "../tcp/TcpAdaptor.h"
#include "SseStream.h"
#include "WsController.h"

namespace
{
	constexpr std::size_t MAX_WS_MESSAGE_SIZE = 64 * 1024 * 1024;
	constexpr std::size_t MAX_WS_CONNECTIONS = 10000;
	constexpr size_t WS_IDLE_TIMEOUT_SECONDS = 120;
	constexpr int APP_LOOP_WAIT_MS = 5000;
	constexpr int APP_LOOP_POLL_MS = 10;

	std::string decodeQueryComponent(const std::string &value)
	{
		const static char fname[] = "decodeQueryComponent() ";
		if (value.find('%') == std::string::npos)
			return value;
		try
		{
			return Utility::decodeURIComponent(value);
		}
		catch (const std::exception &)
		{
			LOG_WAR << fname << "malformed query escape, using the raw value";
			return value;
		}
	}

	bool isRegularFile(const struct stat &st)
	{
#if defined(_WIN32)
		return (st.st_mode & _S_IFMT) == _S_IFREG;
#else
		return S_ISREG(st.st_mode);
#endif
	}

	std::map<std::string, std::string> parseRawQuery(const std::string &rawQuery)
	{
		std::map<std::string, std::string> query;
		for (size_t pos = 0; pos < rawQuery.size();)
		{
			const auto amp = rawQuery.find('&', pos);
			const auto pair = rawQuery.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
			const auto eq = pair.find('=');
			const auto &key = pair.substr(0, eq);
			const auto &value = eq == std::string::npos ? std::string() : pair.substr(eq + 1);
			query.emplace(decodeQueryComponent(key), decodeQueryComponent(value));
			if (amp == std::string::npos)
				break;
			pos = amp + 1;
		}
		return query;
	}

	std::string authorize(const std::string &authorization, const std::string &permission = "")
	{
		if (authorization.empty() || authorization.size() > dgn::MAX_JWT_TOKEN_LENGTH)
			throw std::domain_error("Authentication required");
		const auto principal = Security::authenticateBearerAuthorization(authorization);
		Security::requirePermission(principal.id(), permission);
		return principal.id();
	}

	bool enforceRouteHardening(const drogon::HttpRequestPtr &req, const drogon::AdviceCallback &callback, bool fileRoute);

	drogon::HttpResponsePtr plainResponse(drogon::HttpStatusCode code, const std::string &body)
	{
		auto resp = drogon::HttpResponse::newHttpResponse();
		resp->setStatusCode(code);
		resp->setContentTypeString("application/json");
		resp->setBody(JSON::dump(Utility::text2json(body)));
		return resp;
	}

	void replyUnauthorized(const drogon::AdviceCallback &callback)
	{
		auto resp = plainResponse(drogon::k401Unauthorized, "Authentication failed");
		resp->addHeader(web::http::header_names::www_authenticate, HTTP_HEADER_VALUE_BEARER_CHALLENGE);
		callback(resp);
	}

	bool authorizeFileRoute(const drogon::HttpRequestPtr &req, const drogon::AdviceCallback &callback,
							const std::string &permission)
	{
		try
		{
			authorize(req->getHeader(web::http::header_names::authorization), permission);
		}
		catch (const AuthorizationException &)
		{
			callback(plainResponse(drogon::k403Forbidden, "Permission denied"));
			return false;
		}
		catch (...)
		{
			replyUnauthorized(callback);
			return false;
		}
		return true;
	}

	std::optional<std::string> requiredFilePath(const drogon::HttpRequestPtr &req, const drogon::AdviceCallback &callback)
	{
		const auto &filePathHeader = req->getHeader(HTTP_HEADER_KEY_file_path);
		if (filePathHeader.empty())
		{
			callback(plainResponse(drogon::k400BadRequest, "Missing X-File-Path header"));
			return std::nullopt;
		}
		auto filePath = Utility::decodeHeaderFilePath(filePathHeader);
		if (!FileUploadInfo::isPathLengthValid(filePath))
		{
			callback(plainResponse(drogon::k400BadRequest, "File path or filename is too long"));
			return std::nullopt;
		}
		if (!Utility::validateFilePath(filePath, Configuration::instance()->getFileAllowedBaseDir()))
		{
			callback(plainResponse(drogon::k403Forbidden,
								   Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())));
			return std::nullopt;
		}
		return filePath;
	}

	void addCors(const drogon::HttpResponsePtr &resp, const std::string &origin)
	{
		if (!Configuration::instance()->corsAllowsOrigin(origin))
			return;
		resp->addHeader(web::http::header_names::access_control_allow_origin, origin);
		resp->addHeader(web::http::header_names::access_control_allow_methods, "GET, POST, PUT, PATCH, DELETE, OPTIONS");
		resp->addHeader(web::http::header_names::access_control_allow_headers,
						"Authorization, Content-Type, X-Nonce, X-File-Path, X-AppMesh-Namespace");
		resp->addHeader(web::http::header_names::vary, "Origin");
	}

	std::string sanitizeFilename(const std::string &filename)
	{
		std::string out;
		out.reserve(filename.size());
		for (unsigned char c : filename)
		{
			if ((std::isalnum(c) || c == '.' || c == '-' || c == '_' || c == ' '))
				out.push_back(static_cast<char>(c));
			else
				out.push_back('_');
		}
		return out;
	}

	std::string upperMethod(const drogon::HttpRequestPtr &req) { return Utility::strToupper(req->methodString()); }

	bool enforceRouteHardening(const drogon::HttpRequestPtr &req, const drogon::AdviceCallback &callback, bool fileRoute)
	{
		const static char fname[] = "enforceRouteHardening() ";
		RequestHardening::Input input;
		input.method = upperMethod(req);
		input.path = req->getOriginalPath();
		input.query = parseRawQuery(req->query());
		input.bearer = req->getHeader(web::http::header_names::authorization);
		input.keyId = req->getHeader(HTTP_HEADER_KEY_X_Request_Key);
		input.timestamp = req->getHeader(HTTP_HEADER_KEY_X_Timestamp);
		input.nonce = req->getHeader(HTTP_HEADER_KEY_X_Nonce);
		input.signature = req->getHeader(HTTP_HEADER_KEY_X_Signature);
		if (fileRoute)
		{
			input.path = RequestHardening::canonicalFileRoute(input.path, input.body, input.bodySize);
		}

		const auto decision = RequestHardening::instance().evaluate(input);
		if (decision.audit)
			LOG_WAR << fname << "tolerated request hardening violation: " << decision.reason;
		if (decision.action != RequestHardening::Decision::Action::Reject)
			return true;
		LOG_WAR << fname << "rejected " << (fileRoute ? "file" : "stream") << " request path <" << input.path
				<< ">: " << decision.reason;
		callback(plainResponse(decision.status == 409 ? drogon::k409Conflict : drogon::k401Unauthorized, decision.reason));
		return false;
	}

	struct HttpBodyState
	{
		std::shared_ptr<Request> request;
		std::shared_ptr<WSS::ReplyContext> replyCtx;
		std::vector<std::uint8_t> body;
		std::string declaredLength;
		bool answered = false;
	};

	std::string appNameFromStreamPath(const std::string &path, const std::string &suffix)
	{
		const auto decoded = Utility::decodeURIComponent(path);
		constexpr auto prefix = "/appmesh/apps/";
		if (decoded.size() <= strlen(prefix) + suffix.size() || decoded.compare(0, strlen(prefix), prefix) != 0)
			return {};
		const auto name = decoded.substr(strlen(prefix), decoded.size() - strlen(prefix) - suffix.size());
		if (name.empty() || name.find('/') != std::string::npos || name.find('*') != std::string::npos)
			return {};
		return name;
	}

	std::string streamQueryParam(const drogon::HttpRequestPtr &req, const std::string &key)
	{
		const auto query = parseRawQuery(req->query());
		const auto it = query.find(key);
		return it == query.end() ? std::string() : it->second;
	}

	std::string streamRequestNamespace(const drogon::HttpRequestPtr &req)
	{
		const auto header = Utility::stdStringTrim(req->getHeader(HTTP_HEADER_KEY_X_AppMesh_Namespace));
		const auto query = Utility::stdStringTrim(streamQueryParam(req, HTTP_QUERY_KEY_namespace));
		if (!header.empty() && !query.empty() && header != query)
			throw std::invalid_argument("X-AppMesh-Namespace header and namespace query parameter must match");
		const auto resolved = !header.empty() ? header : (!query.empty() ? query : std::string("default"));
		if (!isValidNamespaceName(resolved))
			throw std::invalid_argument("invalid namespace name: " + resolved);
		if (resolved != "default" && resolved != "system" && !TenancyStore::instance().namespaceExists(resolved))
			throw NotFoundException("namespace not found");
		return resolved;
	}

	std::shared_ptr<Application> findStreamApp(const std::string &appName, const std::string &namespaceName)
	{
		auto app = Configuration::instance()->getAppInNamespace(appName, namespaceName, false);
		if (!app && namespaceName == "default" && appName == WORKFLOW_APP_NAME)
			app = Configuration::instance()->getApp(WORKFLOW_APP_NAME, false);
		return app;
	}

	bool streamNamespaceAllowed(const std::string &principalId, const std::string &requestedNamespace)
	{
		if (requestedNamespace != "system")
			return true;
		try
		{
			return Security::instance()->permissions(principalId).count(PERMISSION_KEY_app_manage_all) != 0;
		}
		catch (const std::exception &)
		{
			return false;
		}
	}

	bool streamAccessAllowed(const std::string &principalId, const std::shared_ptr<Application> &app,
							 const std::string &action, const std::string &requestedNamespace)
	{
		if (!app || !streamNamespaceAllowed(principalId, requestedNamespace))
			return false;
		AuthorizationEngine::Request request;
		request.principalId = principalId;
		request.action = action;
		request.resourceType = "apps";
		request.namespaceName = app->getNamespace();
		request.resourceName = app->getName();
		request.ownerPrincipalId = app->getOwnerPrincipalId();
		request.legacyPermission = app->getOwnerPermission();
		if (!AuthorizationEngine::instance().decide(request).allow)
			return false;
		if (action == "output" && app->isSystemProtected())
		{
			request.action = "edit";
			if (!AuthorizationEngine::instance().decide(request).allow)
				return false;
		}
		return true;
	}

	std::shared_ptr<Application> authorizeStreamApp(const drogon::HttpRequestPtr &req,
													const drogon::AdviceCallback &callback, const std::string &appName,
													const std::string &action, std::string *principalIdOut = nullptr,
													std::string *namespaceOut = nullptr)
	{
		const static char fname[] = "authorizeStreamApp() ";
		try
		{
			const auto principalId = authorize(req->getHeader(web::http::header_names::authorization));
			const auto namespaceName = streamRequestNamespace(req);
			if (!streamNamespaceAllowed(principalId, namespaceName))
			{
				callback(plainResponse(drogon::k403Forbidden, "Permission denied"));
				return {};
			}
			auto app = findStreamApp(appName, namespaceName);
			if (!app)
				throw NotFoundException("No such application");
			if (!streamAccessAllowed(principalId, app, action, namespaceName))
			{
				LOG_WAR << fname << "Principal <" << principalId << "> is not allowed to <" << action << "> app <" << appName
						<< ">";
				callback(plainResponse(drogon::k403Forbidden, "Permission denied"));
				return {};
			}
			if (principalIdOut)
				*principalIdOut = principalId;
			if (namespaceOut)
				*namespaceOut = namespaceName;
			return app;
		}
		catch (const AuthorizationException &)
		{
			callback(plainResponse(drogon::k403Forbidden, "Permission denied"));
		}
		catch (const NotFoundException &)
		{
			callback(plainResponse(drogon::k404NotFound, "Application not found"));
		}
		catch (const std::invalid_argument &e)
		{
			callback(plainResponse(drogon::k400BadRequest, e.what()));
		}
		catch (...)
		{
			replyUnauthorized(callback);
		}
		return {};
	}

	struct SseAuthQueue
	{
		std::mutex mutex;
		std::condition_variable ready;
		std::deque<std::function<void()>> jobs;
	};

	SseAuthQueue &sseAuthQueue()
	{
		static auto *queue = new SseAuthQueue();
		return *queue;
	}

	void scheduleSseAuthCheck(std::function<void()> job)
	{
		auto &queue = sseAuthQueue();
		static const bool started = []()
		{
			auto &workerQueue = sseAuthQueue();
			std::thread(
				[&workerQueue]()
				{
					for (;;)
					{
						std::function<void()> next;
						{
							std::unique_lock lock(workerQueue.mutex);
							workerQueue.ready.wait(lock, [&workerQueue]() { return !workerQueue.jobs.empty(); });
							next = std::move(workerQueue.jobs.front());
							workerQueue.jobs.pop_front();
						}
						try
						{
							next();
						}
						catch (...)
						{
						}
					}
				})
				.detach();
			return true;
		}();
		(void)started;
		{
			std::lock_guard lock(queue.mutex);
			queue.jobs.push_back(std::move(job));
		}
		queue.ready.notify_one();
	}

	void setSseHeartbeatCheck(const std::shared_ptr<SseStream> &sink, const std::string &authorization,
							  const std::string &expectedPrincipal = {}, std::function<bool()> authorizeCheck = {})
	{
		if (!sink || authorization.empty())
			return;
		const auto inFlight = std::make_shared<std::atomic_bool>(false);
		const std::weak_ptr<SseStream> weakSink = sink;
		sink->setOnHeartbeat(
			[weakSink, authorization, expectedPrincipal, authorizeCheck = std::move(authorizeCheck), inFlight]() -> bool
			{
				if (inFlight->exchange(true))
					return true;
				try
				{
					scheduleSseAuthCheck(
						[weakSink, authorization, expectedPrincipal, authorizeCheck, inFlight]()
						{
							bool valid = false;
							try
							{
								const auto principal = Security::authenticateBearerAuthorization(authorization);
								valid = (expectedPrincipal.empty() || principal.id() == expectedPrincipal) &&
										(!authorizeCheck || authorizeCheck());
							}
							catch (...)
							{
								valid = false;
							}
							try
							{
								if (auto stream = weakSink.lock(); stream && !valid)
									stream->close();
							}
							catch (...)
							{
							}
							inFlight->store(false);
						});
					return true;
				}
				catch (...)
				{
					inFlight->store(false);
					return false;
				}
			});
	}

	std::shared_ptr<SseStream> startSseResponse(const drogon::HttpRequestPtr &req, drogon::AdviceCallback &callback)
	{
		auto sink = std::make_shared<SseStream>(Utility::shortID(), SSE_HEARTBEAT_MILLISECONDS);
		SseStreamRegistry::instance()->emplace(sink, sink->id());
		auto resp = drogon::HttpResponse::newAsyncStreamResponse([sink](drogon::ResponseStreamPtr stream)
																 { sink->attachStream(std::move(stream)); }, true);
		if (!resp)
		{
			SseStreamRegistry::instance()->erase(sink->id());
			callback(plainResponse(drogon::k500InternalServerError, "Cannot open stream"));
			return nullptr;
		}
		resp->setStatusCode(drogon::k200OK);
		resp->setContentTypeString("text/event-stream");
		resp->addHeader(web::http::header_names::cache_control, "no-cache");
		resp->addHeader("X-Accel-Buffering", "no");
		addCors(resp, req->getHeader(web::http::header_names::origin));
		callback(resp);
		sink->startTimers();
		return sink;
	}

	// SSE (bit 62), TCP session (bit 63, TcpAdaptor) and WSS (small) connection ids must stay disjoint.
	constexpr uint64_t SSE_CONNECTION_ID_FLAG = 1ULL << 62;

	uint64_t nextSseConnectionKey()
	{
		static std::atomic<uint64_t> next{SSE_CONNECTION_ID_FLAG | 1};
		return next.fetch_add(1, std::memory_order_relaxed);
	}

	void enqueueHttpRequest(const std::shared_ptr<HttpBodyState> &state)
	{
		const static char fname[] = "DrogonAdaptor::enqueueHttpRequest() ";

		if (!state->declaredLength.empty())
		{
			std::uint64_t declaredBytes = 0;
			std::from_chars(state->declaredLength.data(), state->declaredLength.data() + state->declaredLength.size(),
							declaredBytes);
			if (declaredBytes != state->body.size())
			{
				LOG_ERR << fname << "body truncated: declared " << declaredBytes << " got " << state->body.size();
				state->replyCtx->replyHTTP("400", "Request body truncated", {}, "text/plain");
				return;
			}
		}

		state->request->body = std::move(state->body);
		try
		{
			DaemonContext::instance()->worker().queueWsRequest(state->request->serialize(), std::move(state->replyCtx));
		}
		catch (const std::exception &e)
		{
			LOG_ERR << fname << "serialize/queue exception: " << e.what();
			state->replyCtx->replyHTTP("500 Internal Server Error", "Internal Server Error", {}, "text/plain");
		}
	}

	std::string connectionId(const trantor::InetAddress &local, const trantor::InetAddress &peer)
	{
		return local.toIpPort() + "->" + peer.toIpPort();
	}
}

void DrogonAdaptor::initialize(const std::string &host, uint16_t port, const std::string &cert, const std::string &key,
							   const std::string &ca, bool useTLS, int ioThreads)
{
	const static char fname[] = "DrogonAdaptor::initialize() ";

	m_host = host;
	m_port = static_cast<int>(port);
	m_certFile = cert;
	m_keyFile = key;
	m_caFile = ca;
	m_ioThreads = std::max(1, ioThreads);
	m_useTLS = useTLS;

	trantor::Logger::setLogLevel(trantor::Logger::kWarn);
	trantor::Logger::setOutputFunction(
		[](const char *msg, const uint64_t len)
		{
			std::string line(msg, static_cast<std::size_t>(len));
			while (!line.empty() && (line.back() == '\n' || line.back() == '\r'))
				line.pop_back();
			if (line.find("sockets::shutdownWrite") != std::string::npos)
				LOG_DBG << "[trantor] " << line;
			else if (line.find("ERROR") != std::string::npos || line.find("FATAL") != std::string::npos)
				LOG_ERR << "[trantor] " << line;
			else if (line.find("WARN") != std::string::npos)
				LOG_WAR << "[trantor] " << line;
			else
				LOG_INF << "[trantor] " << line;
		},
		[] {});

	LOG_INF << fname << "initialized with " << m_ioThreads << " I/O threads on port " << m_port;
}

void DrogonAdaptor::start()
{
	const static char fname[] = "DrogonAdaptor::start() ";

	if (m_running.exchange(true))
		return;

	setupRoutes();

	m_appThread = std::thread(
		[]()
		{
			Utility::setThreadName("appmesh-wss");
			drogon::app().run();
		});

	if (!waitForLoopState(true, APP_LOOP_WAIT_MS))
	{
		LOG_ERR << fname << "drogon event loop did not start, service unavailable";
		m_running.store(false);
		return;
	}

	LOG_INF << fname << "Drogon service started";
}

void DrogonAdaptor::stop()
{
	const static char fname[] = "DrogonAdaptor::stop() ";

	if (!m_running.exchange(false))
		return;

	LOG_INF << fname << "Initiating server shutdown...";

	{
		std::lock_guard lock(m_connMutex);
		for (const auto &[id, conn] : m_connections)
		{
			if (conn && conn->connected())
				conn->shutdown(drogon::CloseCode::kEndpointGone, "Server shutting down");
		}
		m_connections.clear();
	}

	if (!waitForLoopState(true, APP_LOOP_WAIT_MS))
	{
		LOG_ERR << fname << "drogon event loop never started, skipping quit/join";
		if (m_appThread.joinable())
			m_appThread.detach();
	}
	else
	{
		drogon::app().quit();
		if (m_appThread.joinable())
			m_appThread.join();
	}

	LOG_INF << fname << "Drogon service stopped.";
}

void DrogonAdaptor::onWsOpen(const drogon::HttpRequestPtr &req, const drogon::WebSocketConnectionPtr &conn)
{
	const static char fname[] = "DrogonAdaptor::onWsOpen() ";

	auto session = std::make_shared<dgn::WsSession>();
	session->numericId = m_nextConnId.fetch_add(1);
	session->connId = "appmesh-ws-" + std::to_string(session->numericId);
	session->peerAddress = conn->peerAddr().toIp();

	const auto &attrs = req->attributes();
	if (attrs->find("principalId"))
		session->principalId = attrs->get<std::string>("principalId");

	{
		std::lock_guard lock(m_connMutex);
		if (m_connections.size() >= MAX_WS_CONNECTIONS)
		{
			LOG_WAR << fname << "connection limit reached (" << MAX_WS_CONNECTIONS << "), rejecting connection";
			conn->shutdown(static_cast<drogon::CloseCode>(1013), "connection limit reached");
			return;
		}
		conn->setContext(session);
		m_connections[session->connId] = conn;
	}

	LOG_DBG << fname << "New WebSocket connection: " << session->connId;
}

void DrogonAdaptor::onWsMessage(const drogon::WebSocketConnectionPtr &conn, std::string &&message,
								drogon::WebSocketMessageType type)
{
	if (type != drogon::WebSocketMessageType::Text && type != drogon::WebSocketMessageType::Binary)
		return;
	if (message.empty())
		return;

	if (!conn->hasContext())
		return;
	auto session = conn->getContext<dgn::WsSession>();
	if (!session)
		return;

	auto replyCtx = createWebSocketReplyContext(conn, session);
	DaemonContext::instance()->worker().queueWsRequest(std::move(message), std::move(replyCtx));
}

void DrogonAdaptor::onWsClose(const drogon::WebSocketConnectionPtr &conn)
{
	const static char fname[] = "DrogonAdaptor::onWsClose() ";

	std::string connId;
	uint64_t numericId = 0;
	if (conn->hasContext())
	{
		auto session = conn->getContext<dgn::WsSession>();
		if (session)
		{
			connId = session->connId;
			numericId = session->numericId;
		}
	}
	if (connId.empty())
		return;

	{
		std::lock_guard lock(m_connMutex);
		m_connections.erase(connId);
	}
	if (numericId > 0)
	{
		DaemonContext::instance()->eventDispatcher().removeByConnection(ConnectionKey::wss(numericId));
	}

	LOG_DBG << fname << "Connection " << connId << " closed";
}

void DrogonAdaptor::setupRoutes()
{
	auto &app = drogon::app();

	app.disableSigtermHandling();
	// drogon pre-creates 256 upload cache dirs under its upload path; pin it under work/runtime.
	const auto uploadDir = (fs::path(Configuration::instance()->getRuntimeDir()) / APPMESH_WORK_UPLOAD_DIR).string();
	app.setUploadPath(uploadDir);
	app.enableServerHeader(false);
	app.setCustomErrorHandler(
		[](drogon::HttpStatusCode code, const drogon::HttpRequestPtr &)
		{
			auto resp = drogon::HttpResponse::newHttpResponse();
			resp->setStatusCode(code);
			resp->setContentTypeString("application/json");
			resp->setBody(JSON::dump(Utility::text2json(std::string(drogon::statusCodeToString(static_cast<int>(code))))));
			return resp;
		});
	app.setThreadNum(static_cast<size_t>(m_ioThreads));
	app.setIdleConnectionTimeout(WS_IDLE_TIMEOUT_SECONDS);
	// keepAlive() frees closed connections early, answers long-polls, stops sync runs; Linux only in drogon 1.9.13.
	app.setConnectionCallback(
		[](const trantor::TcpConnectionPtr &conn)
		{
			if (!conn->connected())
			{
				const auto id = connectionId(conn->localAddr(), conn->peerAddr());
				HttpRequestOutputView::onConnectionClosed(id);
				HttpRequestAutoCleanup::onConnectionClosed(id);
				conn->keepAlive();
			}
		});
	app.setMaxConnectionNum(MAX_WS_CONNECTIONS + 4096);
	// drogon's 128KB default would drop WSS sessions carrying larger requests.
	app.setClientMaxWebSocketMessageSize(MAX_WS_MESSAGE_SIZE);
	app.enableRequestStream();
	app.setClientMaxBodySize(MAX_UPLOAD_SIZE);
	app.setAfterAcceptSockOptCallback(
		[](int fd)
		{
			const int on = 1;
			if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&on),
							 static_cast<socklen_t>(sizeof(on))) != 0)
				LOG_WAR << "DrogonAdaptor: failed to set TCP_NODELAY on accepted socket: " << last_error_msg();
			tcpframe::enableKeepAlive(fd);
		});

	app.addListener(m_host, static_cast<uint16_t>(m_port), m_useTLS, m_certFile, m_keyFile, false,
					m_useTLS ? TlsConfig::serverConf(m_caFile) : std::vector<std::pair<std::string, std::string>>{});

	app.registerHandler("/appmesh/files", [this](const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
						{ handleDownload(req, std::move(callback)); }, {drogon::Get});
	app.registerHandler(
		"/appmesh/files",
		[this](const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream, drogon::AdviceCallback &&callback)
		{ handleUpload(req, std::move(stream), std::move(callback)); }, {drogon::Post});
	app.registerHandler("/appmesh/files", [this](const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
						{ handleFileDelete(req, std::move(callback)); }, {drogon::Delete});
	app.registerHandler("/appmesh/files/ws", [this](const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
						{ handleDownload(req, std::move(callback)); }, {drogon::Get});
	app.registerHandler(
		"/appmesh/files/ws",
		[this](const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream, drogon::AdviceCallback &&callback)
		{ handleUpload(req, std::move(stream), std::move(callback)); }, {drogon::Post});
	app.registerHandler(
		"/appmesh/files/redeem",
		[this](const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream, drogon::AdviceCallback &&callback)
		{ handleUpload(req, std::move(stream), std::move(callback), true); }, {drogon::Post});
	const auto corsPreflight = [](const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
	{
		auto resp = drogon::HttpResponse::newHttpResponse();
		resp->setStatusCode(drogon::k204NoContent);
		addCors(resp, req->getHeader(web::http::header_names::origin));
		callback(resp);
	};
	for (const char *path : {"/appmesh/files", "/appmesh/files/ws", "/appmesh/files/redeem"})
	{
		app.registerHandler(path, corsPreflight, {drogon::Options});
	}
	// drogon answers a method mismatch on these routes with an empty 405; answer 404 JSON instead.
	const auto routeNotFound = [](const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
	{
		auto resp = drogon::HttpResponse::newHttpResponse();
		resp->setStatusCode(drogon::k404NotFound);
		resp->setContentTypeString("application/json");
		resp->setBody(JSON::dump(Utility::text2json("Route not found")));
		addCors(resp, req->getHeader(web::http::header_names::origin));
		callback(resp);
	};
	app.registerHandler("/appmesh/files", routeNotFound, {drogon::Put, drogon::Patch});
	app.registerHandler("/appmesh/files/ws", routeNotFound, {drogon::Put, drogon::Delete, drogon::Patch});
	app.registerHandler("/appmesh/files/redeem", routeNotFound, {drogon::Get, drogon::Put, drogon::Delete, drogon::Patch});

	app.registerHandlerViaRegex(R"(/appmesh/apps/[^/]+/output/stream)",
								[this](const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
								{ handleOutputStream(req, std::move(callback)); }, {drogon::Get});
	app.registerHandlerViaRegex(
		R"(/appmesh/apps/[^/]+/task/stream)",
		[this](const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream, drogon::AdviceCallback &&callback)
		{ handleTaskStream(req, std::move(stream), std::move(callback)); }, {drogon::Post});

	app.registerPreRoutingAdvice(
		[](const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback, drogon::AdviceChainCallback &&chainCallback)
		{
			const auto &declaredLength = req->getHeader(web::http::header_names::content_length);
			std::uint64_t declaredBytes = 0;
			std::from_chars(declaredLength.data(), declaredLength.data() + declaredLength.size(), declaredBytes);
			const bool isUpload =
				req->method() == drogon::Post && (req->path() == "/appmesh/files" || req->path() == "/appmesh/files/ws" ||
												  req->path() == "/appmesh/files/redeem");
			if (isUpload || declaredBytes <= MAX_HTTP_BODY_SIZE)
			{
				std::move(chainCallback)();
				return;
			}
			req->attributes()->insert("appmesh.oversizeBody", true);
			auto resp = plainResponse(drogon::k413RequestEntityTooLarge, "Body too large");
			resp->setContentTypeString("text/plain");
			callback(resp);
		});
	app.registerPreSendingAdvice(
		[](const drogon::HttpRequestPtr &req, const drogon::HttpResponsePtr &resp)
		{
			if (resp && req->attributes()->find("appmesh.oversizeBody"))
				resp->setCloseConnection(true);
		});

	// Take every OPTIONS request out of drogon's CORS path so REST.CorsAllowOrigins is the only source.
	app.registerPreRoutingAdvice(
		[](const drogon::HttpRequestPtr &req)
		{
			if (req->method() == drogon::Options)
				req->attributes()->insert("drogon.customCORShandling", true);
		});

	app.registerHandlerViaRegex(
		".*", [this](const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream, drogon::AdviceCallback &&callback)
		{ handleHttpRequest(req, std::move(stream), std::move(callback)); });

	app.registerWebSocketControllerRegex(".*", dgn::WsController::registrationName(), {"dgn::WsAuthFilter"});

	// Echo the negotiated WS sub-protocol on 101 and stamp the default CSP on REST responses if no handler set one.
	app.registerPostHandlingAdvice(
		[](const drogon::HttpRequestPtr &req, const drogon::HttpResponsePtr &resp)
		{
			if (!resp)
				return;
			if (resp->statusCode() != drogon::k101SwitchingProtocols)
			{
				if (resp->getHeader(web::http::header_names::content_security_policy).empty())
					resp->addHeader(web::http::header_names::content_security_policy,
									"default-src 'none'; frame-ancestors 'none'");
				return;
			}
			const auto accepted =
				dgn::negotiateWsSubprotocol(req->getHeader(web::http::header_names::sec_websocket_protocol));
			if (!accepted.empty())
				resp->addHeader(web::http::header_names::sec_websocket_protocol, accepted);
		});
}

bool DrogonAdaptor::waitForLoopState(bool running, int timeoutMs)
{
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
	while (drogon::app().getLoop()->isRunning() != running)
	{
		if (std::chrono::steady_clock::now() >= deadline)
			return false;
		std::this_thread::sleep_for(std::chrono::milliseconds(APP_LOOP_POLL_MS));
	}
	return true;
}

void DrogonAdaptor::handleHttpRequest(const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream,
									  drogon::AdviceCallback &&callback)
{
	handleWorkerRequest(req, std::move(stream), std::move(callback), req->getOriginalPath());
}

void DrogonAdaptor::handleWorkerRequest(const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream,
										drogon::AdviceCallback &&callback, std::string requestPath,
										std::shared_ptr<WSS::ReplyContext> replyCtx,
										std::map<std::string, std::string> extraHeaders)
{
	const auto method = upperMethod(req);
	if (method != "GET" && method != "POST" && method != "PUT" && method != "PATCH" && method != "DELETE" &&
		method != "OPTIONS")
	{
		auto resp = drogon::HttpResponse::newHttpResponse();
		resp->setStatusCode(drogon::k404NotFound);
		resp->setContentTypeString("application/json");
		resp->setBody(JSON::dump(Utility::text2json("Route not found")));
		callback(resp);
		return;
	}

	auto state = std::make_shared<HttpBodyState>();
	state->replyCtx = replyCtx ? std::move(replyCtx) : createHttpReplyContext(std::move(callback));
	state->declaredLength = req->getHeader(web::http::header_names::content_length);

	const auto &requestState = state->request = std::make_shared<Request>();
	requestState->uuid = Utility::uuid();
	requestState->http_method = method;
	requestState->request_uri = std::move(requestPath);
	for (auto &[k, v] : extraHeaders)
		requestState->headers.emplace(std::move(k), std::move(v));

	for (const auto &[k, v] : req->getHeaders())
		requestState->headers.emplace(k, v);
	requestState->query = parseRawQuery(req->query());

	requestState->client_addr = req->peerAddr().toIp();
	requestState->connection_id = connectionId(req->localAddr(), req->peerAddr());

	if (stream)
	{
		stream->setStreamReader(drogon::RequestStreamReader::newReader(
			[state](const char *data, size_t length)
			{
				if (state->answered)
					return;
				if (state->body.size() + length > MAX_HTTP_BODY_SIZE)
				{
					state->answered = true;
					state->replyCtx->replyHTTP("413", "Body too large", {}, "text/plain");
					return;
				}
				state->body.insert(state->body.end(), data, data + length);
			},
			[state](std::exception_ptr ex)
			{
				if (state->answered)
					return;
				if (ex)
				{
					state->answered = true;
					state->replyCtx->replyHTTP("400", "Request body error", {}, "text/plain");
					return;
				}
				enqueueHttpRequest(state);
			}));
		return;
	}

	enqueueHttpRequest(state);
}

void DrogonAdaptor::handleDownload(const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
{
	const static char fname[] = "DrogonAdaptor::handleDownload() ";

	if (!req->getHeader(HTTP_HEADER_KEY_Forwarding_Host).empty())
	{
		handleWorkerRequest(req, nullptr, std::move(callback), "/appmesh/files");
		return;
	}

	if (!authorizeFileRoute(req, callback, PERMISSION_KEY_file_download))
		return;
	if (!enforceRouteHardening(req, callback, true))
		return;

	const auto requiredPath = requiredFilePath(req, callback);
	if (!requiredPath)
		return;
	const auto &filePathStr = *requiredPath;

	std::filesystem::path filePath(filePathStr);
	std::error_code ec;
	if (!std::filesystem::exists(filePath, ec))
	{
		callback(plainResponse(drogon::k404NotFound, "File not found"));
		return;
	}
	if (!std::filesystem::is_regular_file(filePath, ec))
	{
		callback(plainResponse(drogon::k400BadRequest, "Path is not a regular file"));
		return;
	}

	const std::string rawFileName = filePath.filename().string();
	const std::string fileName = sanitizeFilename(rawFileName);
	std::string disposition = "attachment; filename=\"" + fileName + "\"";
	if (fileName != rawFileName)
	{
		std::string extValue;
		for (char c : Utility::encodeURIComponent(rawFileName))
		{
			if (c == '\'' || c == '(' || c == ')' || c == '*')
				extValue += Utility::stringFormat("%%%02X", static_cast<unsigned char>(c));
			else
				extValue += c;
		}
		disposition += "; filename*=UTF-8''" + extValue;
	}

	std::string resolvedPath;
	bool jailRejected = false;
	const int fd = Utility::openFileWithinJail(filePathStr, false, Configuration::instance()->getFileAllowedBaseDir(),
											   resolvedPath, &jailRejected);
	if (fd < 0)
	{
		LOG_ERR << fname << (jailRejected ? "resolved path escaped the jail: " : "cannot open file: ") << filePathStr;
		callback(plainResponse(jailRejected ? drogon::k403Forbidden : drogon::k500InternalServerError,
							   jailRejected
								   ? Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())
								   : "Cannot open file for reading"));
		return;
	}
	auto stream = std::make_shared<FdFileStream>(fd);
	struct stat downloadSt{};
	std::string contentLength;
	if (::fstat(fd, &downloadSt) == 0 && isRegularFile(downloadSt))
		contentLength = std::to_string(downloadSt.st_size);
	auto resp = drogon::HttpResponse::newStreamResponse(
		[stream = std::move(stream), filePathStr](char *buf, std::size_t size) -> std::size_t
		{
			if (buf == nullptr)
				return 0;
			const auto read = stream->read(buf, size);
			if (read == 0 && !stream->good())
				LOG_ERR << "DrogonAdaptor::handleDownload() read error mid-stream on <" << filePathStr << ">";
			return static_cast<std::size_t>(read);
		},
		"", drogon::CT_APPLICATION_OCTET_STREAM, "", req);
	if (!resp)
	{
		LOG_ERR << fname << "newStreamResponse failed for: " << filePathStr;
		callback(plainResponse(drogon::k500InternalServerError, "Cannot open file for reading"));
		return;
	}
	resp->addHeader(web::http::header_names::content_disposition, disposition);
	if (!contentLength.empty())
		resp->addHeader(web::http::header_names::content_length, contentLength);
	for (const auto &[name, value] : Utility::fileAttributeHeaders(resolvedPath.empty() ? filePathStr : resolvedPath))
		resp->addHeader(name, value);
	addCors(resp, req->getHeader(web::http::header_names::origin));
	callback(resp);
}

void DrogonAdaptor::handleUpload(const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream,
								 drogon::AdviceCallback &&callback, bool ticketRedeem)
{
	const static char fname[] = "DrogonAdaptor::handleUpload() ";

	if (!req->getHeader(HTTP_HEADER_KEY_Forwarding_Host).empty())
	{
		handleWorkerRequest(req, std::move(stream), std::move(callback),
							ticketRedeem ? "/appmesh/files/redeem" : "/appmesh/files");
		return;
	}

	if (!ticketRedeem && !authorizeFileRoute(req, callback, PERMISSION_KEY_file_upload))
		return;
	if (!enforceRouteHardening(req, callback, true))
		return;

	const auto requiredPath = requiredFilePath(req, callback);
	if (!requiredPath)
		return;
	const auto &fullPath = *requiredPath;
	const bool overwrite = req->getHeader(HTTP_HEADER_KEY_file_overwrite) == "true";

	if (ticketRedeem)
	{
		try
		{
			UploadTicket::instance().redeem(req->getHeader(UPLOAD_TICKET_HTTP_HEADER), fullPath, overwrite);
		}
		catch (const std::domain_error &e)
		{
			callback(plainResponse(drogon::k401Unauthorized, e.what()));
			return;
		}
	}

	std::filesystem::path filePath(fullPath);
	{
		std::error_code ec;
		if (std::filesystem::is_symlink(filePath, ec))
		{
			callback(plainResponse(drogon::k400BadRequest, "Symlinks not allowed"));
			return;
		}
		if (std::filesystem::is_directory(filePath, ec))
		{
			callback(plainResponse(drogon::k400BadRequest, "Destination is a directory"));
			return;
		}
	}
	if (!overwrite)
	{
		std::error_code ec;
		if (std::filesystem::exists(filePath, ec))
		{
			callback(plainResponse(drogon::k409Conflict, "File already exists"));
			return;
		}
	}

	{
		const auto contentType = Utility::strToupper(req->getHeader(web::http::header_names::content_type));
		if (contentType.rfind("MULTIPART/FORM-DATA", 0) == 0)
		{
			callback(plainResponse(drogon::k400BadRequest,
								   "multipart/form-data is not supported on this endpoint; send the raw file body"));
			return;
		}
	}

	HttpHeaderMap attrHeaders;
	auto captureAttr = [&req, &attrHeaders](const char *headerName, const std::string &canonicalName)
	{
		auto value = req->getHeader(headerName);
		if (!value.empty())
			attrHeaders.emplace(canonicalName, std::move(value));
	};
	captureAttr("x-file-mode", HTTP_HEADER_KEY_file_mode);
	captureAttr("x-file-user", HTTP_HEADER_KEY_file_user);
	captureAttr("x-file-group", HTTP_HEADER_KEY_file_group);

	const auto fileMode = req->getHeader(HTTP_HEADER_KEY_file_mode);
	if (!fileMode.empty() && !Utility::parseFilePermission(fileMode))
	{
		callback(plainResponse(drogon::k400BadRequest,
							   "Invalid X-File-Mode: use decimal permission bits 0-511 (493 for 0755); octal text such "
							   "as 755 is rejected"));
		return;
	}

	const std::string tempPath = FileUploadInfo::makeTempPath(fullPath);
	if (!FileUploadInfo::isPathLengthValid(tempPath))
	{
		callback(plainResponse(drogon::k400BadRequest, "File path or filename is too long"));
		return;
	}
	auto upload = std::make_shared<FileUploadInfo>(fullPath, tempPath, attrHeaders, overwrite,
												   Configuration::instance()->getFileAllowedBaseDir());
	if (upload->m_rejected)
	{
		LOG_ERR << fname << "Resolved upload path escaped the jail: " << fullPath;
		callback(plainResponse(drogon::k403Forbidden,
							   Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())));
		return;
	}
	if (!upload->m_file.is_open())
	{
		LOG_ERR << fname << "Failed to open file for writing: " << tempPath;
		callback(plainResponse(drogon::k500InternalServerError, "Failed to open file for writing"));
		return;
	}

	const std::string fileName = filePath.filename().string();
	const std::string requestOrigin = req->getHeader(web::http::header_names::origin);
	auto writeFailed = std::make_shared<std::atomic<bool>>(false);
	stream->setStreamReader(drogon::RequestStreamReader::newReader(
		[upload, writeFailed](const char *data, size_t length)
		{
			if (writeFailed->load(std::memory_order_relaxed))
				return;
			upload->m_file.write(data, static_cast<std::streamsize>(length));
			if (!upload->m_file.good())
				writeFailed->store(true, std::memory_order_relaxed);
		},
		[upload, writeFailed, fileName, requestOrigin, callback = std::move(callback)](std::exception_ptr err) mutable
		{
			const static char fname[] = "DrogonAdaptor::handleUpload() ";

			if (err || writeFailed->load())
			{
				LOG_ERR << fname << "Upload of <" << upload->m_filePath << "> did not complete";
				callback(plainResponse(drogon::k400BadRequest, "Upload aborted"));
				return;
			}

			const auto commit = upload->commit();
			if (commit == FileUploadInfo::CommitResult::AlreadyExists)
			{
				LOG_WAR << fname << "Concurrent upload already created: " << upload->m_filePath;
				callback(plainResponse(drogon::k409Conflict, "File already exists"));
				return;
			}
			if (commit == FileUploadInfo::CommitResult::Failed)
			{
				LOG_ERR << fname << "Cannot move upload into place: " << upload->m_filePath;
				callback(plainResponse(drogon::k500InternalServerError, "File write error"));
				return;
			}

			std::error_code ec;
			const auto size = std::filesystem::file_size(upload->m_filePath, ec);
			LOG_INF << fname << "File uploaded successfully: " << upload->m_filePath << " (" << size << " bytes)";

			Utility::applyFilePermission(upload->m_filePath, upload->m_requestHeaders, upload->fd());

			Json::Value respJson;
			respJson["status"] = "success";
			respJson["file"] = fileName;
			respJson["size"] = (Json::UInt64)size;
			auto resp = drogon::HttpResponse::newHttpResponse();
			resp->setStatusCode(drogon::k201Created);
			resp->setContentTypeString("application/json");
			addCors(resp, requestOrigin);
			resp->setBody(JSON::dump(respJson));
			callback(resp);
		}));
}

void DrogonAdaptor::handleFileDelete(const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
{
	const static char fname[] = "DrogonAdaptor::handleFileDelete() ";

	if (!req->getHeader(HTTP_HEADER_KEY_Forwarding_Host).empty())
	{
		handleWorkerRequest(req, nullptr, std::move(callback), "/appmesh/files");
		return;
	}

	if (!authorizeFileRoute(req, callback, PERMISSION_KEY_file_delete))
		return;
	if (!enforceRouteHardening(req, callback, true))
		return;

	const auto requiredPath = requiredFilePath(req, callback);
	if (!requiredPath)
		return;
	const auto &fullPath = *requiredPath;
	std::string resolvedPath;
	switch (Utility::unlinkFileWithinJail(fullPath, Configuration::instance()->getFileAllowedBaseDir(), resolvedPath))
	{
	case Utility::JailUnlinkStatus::Removed:
		break;
	case Utility::JailUnlinkStatus::Rejected:
		callback(plainResponse(drogon::k403Forbidden,
							   Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())));
		return;
	case Utility::JailUnlinkStatus::NotFound:
		callback(plainResponse(drogon::k404NotFound, "File not found"));
		return;
	case Utility::JailUnlinkStatus::Failed:
	default:
		callback(plainResponse(drogon::k500InternalServerError, "File remove failed"));
		return;
	}
	LOG_INF << fname << "File deleted: " << (resolvedPath.empty() ? fullPath : resolvedPath);
	auto resp = plainResponse(drogon::k200OK, "success");
	addCors(resp, req->getHeader(web::http::header_names::origin));
	callback(resp);
}

void DrogonAdaptor::handleOutputStream(const drogon::HttpRequestPtr &req, drogon::AdviceCallback &&callback)
{
	const static char fname[] = "DrogonAdaptor::handleOutputStream() ";

	if (!req->getHeader(HTTP_HEADER_KEY_Forwarding_Host).empty())
	{
		callback(plainResponse(drogon::k400BadRequest, "Streaming is not supported through node forwarding"));
		return;
	}
	if (!enforceRouteHardening(req, callback, false))
		return;
	const auto appName = appNameFromStreamPath(req->getOriginalPath(), "/output/stream");
	if (appName.empty())
	{
		callback(plainResponse(drogon::k404NotFound, "Application not found"));
		return;
	}
	std::string streamPrincipalId;
	std::string streamNamespace;
	const auto app = authorizeStreamApp(req, callback, appName, "output", &streamPrincipalId, &streamNamespace);
	if (!app)
		return;

	const auto processUuid = streamQueryParam(req, HTTP_QUERY_KEY_process_uuid);
	const bool follow = streamQueryParam(req, "follow") != "false";
	long position = 0;
	if (const auto posStr = streamQueryParam(req, HTTP_QUERY_KEY_stdout_position); !posStr.empty())
	{
		try
		{
			position = DurationParse::parse(posStr);
		}
		catch (const std::exception &e)
		{
			LOG_WAR << fname << "invalid stdout_position <" << posStr << ">: " << e.what();
			callback(plainResponse(drogon::k400BadRequest, "stdout_position must be a valid duration or byte offset"));
			return;
		}
		if (position < 0)
		{
			callback(plainResponse(drogon::k400BadRequest, "stdout_position must not be negative"));
			return;
		}
	}
	long timeoutSeconds = DEFAULT_SSE_STREAM_TIMEOUT_SECONDS;
	if (const auto timeoutStr = streamQueryParam(req, HTTP_QUERY_KEY_timeout); !timeoutStr.empty())
	{
		try
		{
			timeoutSeconds = DurationParse::parse(timeoutStr);
		}
		catch (const std::exception &e)
		{
			LOG_WAR << fname << "invalid timeout <" << timeoutStr << ">: " << e.what();
			callback(plainResponse(drogon::k400BadRequest, "timeout must be a valid duration"));
			return;
		}
		if (timeoutSeconds < 0)
			timeoutSeconds = DEFAULT_SSE_STREAM_TIMEOUT_SECONDS;
		timeoutSeconds = std::min(timeoutSeconds, static_cast<long>(MAX_SSE_STREAM_TIMEOUT_SECONDS));
	}

	auto sink = startSseResponse(req, callback);
	if (!sink)
		return;

	struct FollowState
	{
		std::mutex mutex;
		std::shared_ptr<SseStream> sink;
		std::shared_ptr<Application> app;
		std::string subId;
		long cursor{0};
		bool ended{false};
		bool backfilled{false};
		int staleSizeTicks{0};
	};
	const auto state = std::make_shared<FollowState>();
	state->sink = sink;
	state->app = app;
	state->cursor = position;
	const std::weak_ptr<FollowState> weakState = state;

	const auto endFollow = [weakState](const std::string &reason, const Json::Value &extra)
	{
		const auto state = weakState.lock();
		if (!state)
			return;
		std::string subId;
		{
			std::lock_guard lock(state->mutex);
			subId = state->subId;
			if (!state->ended)
			{
				state->ended = true;
				Json::Value end = extra;
				end["reason"] = reason;
				end["position"] = (Json::Int64)state->cursor;
				state->sink->sendEvent("end", JSON::dump(end));
			}
		}
		state->sink->close();
		if (!subId.empty())
			DaemonContext::instance()->eventDispatcher().unsubscribe(subId);
	};

	const auto deliverStdout = [state](long start, const std::string &output, long rawAdvance) -> bool
	{
		std::lock_guard lock(state->mutex);
		if (state->ended)
			return true;
		if (rawAdvance <= 0)
			rawAdvance = static_cast<long>(output.size());
		if (start + rawAdvance <= state->cursor)
			return true; // fully covered by an earlier delivery
		auto text = output;
		if (start < state->cursor && rawAdvance == static_cast<long>(output.size()))
		{
			const long skipped = state->cursor - start;
			text.erase(0, static_cast<std::size_t>(skipped));
			start = state->cursor;
			rawAdvance -= skipped;
		}
		Json::Value data;
		data["position"] = (Json::Int64)start;
		data["output"] = std::move(text);
		if (!state->sink->sendEvent("stdout", JSON::dump(data)))
		{
			state->ended = true;
			return false;
		}
		state->cursor = std::max(state->cursor, start + rawAdvance);
		return true;
	};

	sink->setOnClosed([endFollow]() { endFollow("disconnected", {}); });

	setSseHeartbeatCheck(sink, req->getHeader(web::http::header_names::authorization), streamPrincipalId,
						 [weakState, endFollow, app, streamPrincipalId, streamNamespace]()
						 {
							 const auto current = findStreamApp(app->getName(), streamNamespace);
							 if (current != app)
							 {
								 // The registered app was replaced under this follow; emit the terminal
								 // frame before the heartbeat tears the sink down.
								 endFollow("app-changed", {});
								 return false;
							 }
							 return streamAccessAllowed(streamPrincipalId, current, "output", streamNamespace);
						 });
	const auto subId = DaemonContext::instance()->eventDispatcher().subscribe(
		appName,
		static_cast<uint32_t>(AppEventType::STDOUT_OUTPUT) | static_cast<uint32_t>(AppEventType::PROCESS_EXIT) |
			static_cast<uint32_t>(AppEventType::APP_REMOVED),
		streamPrincipalId,
		[state, deliverStdout, endFollow](const EventEnvelope &envelope) -> bool
		{
			// Until the replay reaches the file tail, STDOUT/EXIT frames would leapfrog the
			// backlog; the replay re-reads [cursor, EOF], so skipping them loses nothing.
			{
				std::lock_guard lock(state->mutex);
				if (!state->backfilled && (envelope.eventType == "STDOUT" || envelope.eventType == "EXIT"))
					return true;
			}
			if (envelope.eventType == "STDOUT")
			{
				try
				{
					const auto payload = JSON::parse(*envelope.basePayloadDump);
					const auto &data = payload["data"];
					long rawAdvance = static_cast<long>(data["output"].asString().size());
					if (data.isMember("raw_size"))
						rawAdvance = data["raw_size"].asInt64();
					return deliverStdout(data["position"].asInt64(), data["output"].asString(), rawAdvance);
				}
				catch (const std::exception &)
				{
					return true; // a malformed frame must not kill the stream
				}
			}
			if (envelope.eventType == "EXIT")
			{
				try
				{
					auto app = state->app;
					for (;;)
					{
						long pos = 0;
						{
							std::lock_guard lock(state->mutex);
							pos = state->cursor;
							if (state->ended)
								return false;
						}
						const auto chunkStart = pos;
						auto output = std::get<0>(app->getOutput(pos, 256 * 1024, "", 0, 0));
						if (output.empty())
							break;
						if (!deliverStdout(chunkStart, output, pos - chunkStart))
							return false;
						// Zero advance means EOF; a full page can advance less than the request when
						// a split UTF-8 tail was deferred to the next read.
						if (pos - chunkStart <= 0)
							break;
					}
				}
				catch (const std::exception &)
				{
				}
				int exitCode = 0;
				try
				{
					const auto payload = JSON::parse(*envelope.basePayloadDump);
					exitCode = payload["data"]["exit_code"].asInt();
				}
				catch (const std::exception &)
				{
				}
				Json::Value extra;
				extra["exit_code"] = exitCode;
				endFollow("exit", extra);
				return false;
			}
			if (envelope.eventType == "REMOVED")
			{
				endFollow("removed", {});
				return false;
			}
			return true;
		},
		ConnectionKey::wss(nextSseConnectionKey()), app->getNamespace(), "output");
	bool closedWhileSubscribing = false;
	{
		std::lock_guard lock(state->mutex);
		state->subId = subId;
		closedWhileSubscribing = state->ended;
	}
	if (closedWhileSubscribing)
	{
		// The sink closed while subId was still empty, so endFollow skipped the unsubscribe.
		DaemonContext::instance()->eventDispatcher().unsubscribe(subId);
	}

	if (timeoutSeconds > 0)
	{
		TIMER_MANAGER::instance()->registerTimer(static_cast<std::size_t>(timeoutSeconds) * 1000, 0, "sse-output-timeout",
												 [endFollow]()
												 {
													 endFollow("timeout", {});
													 return false;
												 });
	}

	// Replay is attach-paced: drogon attaches only after this handler returns, and a synchronous
	// replay here would overflow the sink's pre-attach pending buffer on large backlogs.
	sink->setOnAttached([weakState, endFollow, deliverStdout, app, follow, processUuid]()
	{
		TIMER_MANAGER::instance()->registerTimer(
			50, 50, "sse-output-backfill",
			[weakState, endFollow, deliverStdout, app, follow, processUuid]()
			{
				const auto state = weakState.lock();
				if (!state)
					return false;
				try
				{
					for (int page = 0; page < 32; ++page)
					{
						long pos = 0;
						{
							std::lock_guard lock(state->mutex);
							if (state->ended)
								return false;
							pos = state->cursor;
						}
						// finished is not per-page — keep draining until a zero-advance page.
						const auto chunkStart = pos;
						std::string output;
						bool finished = false;
						int exitCode = 0;
						std::tie(output, finished, exitCode) = app->getOutput(pos, 256 * 1024, processUuid, 0, 0);
						const auto rawAdvance = pos - chunkStart;
						// Unconditional so a page sanitized down to empty still advances the cursor
						// (deliverStdout drops zero-advance calls silently).
						if (!deliverStdout(chunkStart, output, rawAdvance))
						{
							endFollow("disconnected", {});
							return false;
						}
						{
							std::lock_guard lock(state->mutex);
							if (state->ended)
								return false;
							state->staleSizeTicks = 0;
							// Zero advance is EOF (a full page may advance less than requested when a
							// split UTF-8 tail is deferred to the next read): caught up.
							if (rawAdvance > 0)
								continue;
							state->backfilled = true;
						}
						if (finished)
						{
							Json::Value extra;
							extra["exit_code"] = exitCode;
							endFollow("exit", extra);
						}
						else if (!follow)
							endFollow("eof", {});
						return false;
					}
					return true;
				}
				catch (const std::invalid_argument &)
				{
					// A writer appending on another thread can expose a stale file size for a
					// moment, which reads as cursor > size; retry briefly before declaring an error.
					std::lock_guard lock(state->mutex);
					if (++state->staleSizeTicks < 5)
						return true;
					Json::Value extra;
					extra["message"] = "output file position became invalid";
					endFollow("error", extra);
					return false;
				}
				catch (const std::exception &e)
				{
					LOG_WAR << "SSE output replay failed for app <" << app->getName() << ">: " << e.what();
					Json::Value extra;
					extra["message"] = e.what();
					endFollow("error", extra);
					return false;
				}
			});
	});
}

void DrogonAdaptor::handleTaskStream(const drogon::HttpRequestPtr &req, drogon::RequestStreamPtr &&stream,
									 drogon::AdviceCallback &&callback)
{
	if (!req->getHeader(HTTP_HEADER_KEY_Forwarding_Host).empty())
	{
		callback(plainResponse(drogon::k400BadRequest, "Streaming is not supported through node forwarding"));
		return;
	}
	const auto appName = appNameFromStreamPath(req->getOriginalPath(), "/task/stream");
	if (appName.empty())
	{
		callback(plainResponse(drogon::k404NotFound, "Application not found"));
		return;
	}
	std::string taskPrincipalId;
	std::string streamNamespace;
	const auto app = authorizeStreamApp(req, callback, appName, "task", &taskPrincipalId, &streamNamespace);
	if (!app)
		return;
	auto sink = startSseResponse(req, callback);
	if (!sink)
		return;
	sink->setOnClosed([app, streamId = sink->id()]() { app->deleteTask(streamId); });
	setSseHeartbeatCheck(sink, req->getHeader(web::http::header_names::authorization), taskPrincipalId,
						 [app, taskPrincipalId, streamNamespace]()
						 {
							 const auto current = findStreamApp(app->getName(), streamNamespace);
							 return current == app && streamAccessAllowed(taskPrincipalId, current, "task", streamNamespace);
						 });

	auto replyCtx =
		std::make_shared<WSS::ReplyContext>(WSS::ReplyContext::ProtocolType::Http,
											[sink](std::string &&data, const std::string &status,
												   const WSS::ReplyContext::Headers &, const std::string &, bool, bool)
											{
												int code = 0;
												const auto parsed =
													std::from_chars(status.data(), status.data() + status.size(), code);
												if (parsed.ec != std::errc() || code < 100)
													code = drogon::k500InternalServerError;
												if (code == 200)
												{
													Json::Value result;
													result["result"] = std::move(data);
													sink->sendEvent("final", JSON::dump(result));
													Json::Value end;
													end["reason"] = "final";
													sink->sendEvent("end", JSON::dump(end));
												}
												else
												{
													Json::Value end;
													end["reason"] = code == 408 ? "timeout" : "error";
													end["status"] = code;
													end["message"] = std::move(data);
													sink->sendEvent("end", JSON::dump(end));
												}
												sink->close();
											});

	handleWorkerRequest(req, std::move(stream), drogon::AdviceCallback([](drogon::HttpResponsePtr) {}),
						req->getOriginalPath(), std::move(replyCtx), {{HTTP_HEADER_KEY_X_AppMesh_Sse_Stream, sink->id()}});
}

std::shared_ptr<WSS::ReplyContext> DrogonAdaptor::createHttpReplyContext(drogon::AdviceCallback &&callback)
{
	auto cb = std::make_shared<drogon::AdviceCallback>(std::move(callback));
	return std::make_shared<WSS::ReplyContext>(
		WSS::ReplyContext::ProtocolType::Http,
		[cb = std::move(cb)](std::string &&data, const std::string &status, const WSS::ReplyContext::Headers &headers,
							 const std::string &contentType, bool, bool)
		{
			// drogon queues the write to the owning IO loop; a disconnected client's response is discarded.
			auto resp = drogon::HttpResponse::newHttpResponse();
			int code = 0;
			const auto parsed = std::from_chars(status.data(), status.data() + status.size(), code);
			if (parsed.ec != std::errc() || code < 100)
				code = drogon::k500InternalServerError;
			resp->setStatusCode(static_cast<drogon::HttpStatusCode>(code));
			for (const auto &[k, v] : headers)
				resp->addHeader(k, v);
			if (!contentType.empty())
				resp->setContentTypeString(contentType);
			resp->setBody(std::move(data));
			(*cb)(resp);
		});
}

std::shared_ptr<WSS::ReplyContext> DrogonAdaptor::createWebSocketReplyContext(const drogon::WebSocketConnectionPtr &conn,
																			  const std::shared_ptr<dgn::WsSession> &session)
{
	const std::weak_ptr<drogon::WebSocketConnection> weakConn = conn;
	auto ctx = std::make_shared<WSS::ReplyContext>(
		[weakConn](const Response &response, bool, bool isBinary)
		{
			// send() is thread-safe; a dead connection is skipped.
			if (auto conn = weakConn.lock(); conn && conn->connected())
			{
				conn->send(response.serialize(),
						   isBinary ? drogon::WebSocketMessageType::Binary : drogon::WebSocketMessageType::Text);
			}
		},
		session ? session->connId : std::string(), session ? session->numericId : 0,
		session ? session->peerAddress : std::string(), session ? session->principalId : std::string());
	ctx->setAbortHook(
		[weakConn]()
		{
			if (auto conn = weakConn.lock(); conn && conn->connected())
				conn->shutdown(drogon::CloseCode::kProtocolError, "undecodable request");
		});
	return ctx;
}

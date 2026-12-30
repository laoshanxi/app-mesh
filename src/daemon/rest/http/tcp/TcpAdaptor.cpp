#include "TcpAdaptor.h"

#include <algorithm>

#include <trantor/net/EventLoopThread.h>
#include <trantor/utils/MsgBuffer.h>

#include "../../../../common/StreamLogger.h"
#include "../../../../common/TlsConfig.h"
#include "../../../../common/Utility.h"
#include "../../../DaemonContext.h"
#include "../../event/Data.h"
#include "../../event/EventDispatcher.h"
#include "../../event/Worker.h"
#include "../ReplyContext.h"
#include "FrameCodec.h"

namespace
{
	constexpr std::size_t MAX_TCP_CONNECTIONS = 10000;
	constexpr std::size_t SEND_BUFFER_HIGH_WATER = tcpframe::MAX_FRAME_BODY_SIZE + 1024 * 1024;
	constexpr uint64_t TCP_CONNECTION_ID_FLAG = 1ULL << 63;

	void sendFramed(const trantor::TcpConnectionPtr &conn, const std::string &payload)
	{
		if (!conn || !conn->connected())
			return;
		trantor::MsgBuffer frame;
		tcpframe::appendFrame(frame, payload.data(), payload.size());
		conn->send(std::move(frame));
	}

	void sendFramedResponse(const trantor::TcpConnectionPtr &conn, const Response &response)
	{
		trantor::MsgBuffer frame;
		tcpframe::beginFrame(frame);
		struct MsgBufferSink
		{
			trantor::MsgBuffer &buf;
			void write(const char *data, std::size_t len) { buf.append(data, len); }
		} sink{frame};
		response.serializeTo(sink);
		tcpframe::finishFrame(frame);
		conn->send(std::move(frame));
	}
}

void TcpAdaptor::initialize(const std::string &host, uint16_t port, const std::string &cert, const std::string &key,
							const std::string &ca, bool useTLS, int ioThreads)
{
	const static char fname[] = "TcpAdaptor::initialize() ";

	m_host = host;
	m_port = static_cast<int>(port);
	m_certFile = cert;
	m_keyFile = key;
	m_caFile = ca;
	m_ioThreads = std::max(1, ioThreads);
	m_useTLS = useTLS;

	LOG_INF << fname << "initialized with " << m_ioThreads << " I/O threads on port " << m_port;
}

void TcpAdaptor::start()
{
	const static char fname[] = "TcpAdaptor::start() ";

	if (m_running.exchange(true))
		return;

	m_acceptThread = std::make_unique<trantor::EventLoopThread>("appmesh-tcp");
	m_acceptThread->run();

	trantor::InetAddress listenAddr(m_host, static_cast<uint16_t>(m_port), m_host.find(':') != std::string::npos);
	m_server = std::make_unique<trantor::TcpServer>(m_acceptThread->getLoop(), listenAddr, "appmesh-tcp");
	m_server->setIoLoopNum(static_cast<size_t>(m_ioThreads));
	m_server->setConnectionCallback([this](const trantor::TcpConnectionPtr &conn) { onConnection(conn); });
	m_server->setRecvMessageCallback([this](const trantor::TcpConnectionPtr &conn, trantor::MsgBuffer *buf)
									 { onMessage(conn, buf); });
	m_server->setAfterAcceptSockOptCallback([](int fd) { tcpframe::enableKeepAlive(fd); });

	if (m_useTLS)
		m_server->enableSSL(TlsConfig::serverPolicy(m_certFile, m_keyFile, m_caFile));

	// A bind/listen failure aborts the process (trantor logs and exits), keeping startup fail-fast.
	m_server->start();

	LOG_INF << fname << "TCP service started on <" << m_host << ":" << m_port << ">";
}

void TcpAdaptor::stop()
{
	const static char fname[] = "TcpAdaptor::stop() ";

	if (!m_running.exchange(false))
		return;

	try
	{
		if (m_server)
		{
			m_server->stop();
			m_server.reset();
		}
		m_acceptThread.reset();

		{
			std::lock_guard lock(m_connMutex);
			m_connections.clear();
		}
		LOG_INF << fname << "TCP service stopped.";
	}
	catch (const std::exception &e)
	{
		LOG_ERR << fname << "exception while stopping: " << e.what();
	}
	catch (...)
	{
		LOG_ERR << fname << "unknown exception while stopping";
	}
}

TcpAdaptor::~TcpAdaptor() = default;

void TcpAdaptor::onConnection(const trantor::TcpConnectionPtr &conn)
{
	const static char fname[] = "TcpAdaptor::onConnection() ";

	// An exception escaping into the trantor loop terminates the process.
	try
	{
		if (conn->connected())
		{
			auto session = std::make_shared<Session>();
			session->numericId = TCP_CONNECTION_ID_FLAG | m_nextConnId.fetch_add(1, std::memory_order_relaxed);
			session->peerAddress = conn->peerAddr().toIp();

			{
				std::lock_guard lock(m_connMutex);
				if (m_connections.size() >= MAX_TCP_CONNECTIONS)
				{
					LOG_WAR << fname << "connection limit reached (" << MAX_TCP_CONNECTIONS << "), rejecting connection";
					conn->forceClose();
					return;
				}
				conn->setContext(session);
				m_connections[session->numericId] = conn;
			}
			conn->setTcpNoDelay(true);
			conn->setHighWaterMarkCallback(
				[](const trantor::TcpConnectionPtr &c, std::size_t)
				{
					const static char fname[] = "TcpAdaptor::onConnection() ";
					try
					{
						c->forceClose();
					}
					catch (...)
					{
						LOG_ERR << fname << "exception while closing a stuck connection";
					}
				},
				SEND_BUFFER_HIGH_WATER);
			LOG_DBG << fname << "new connection from <" << session->peerAddress << ">";
		}
		else
		{
			if (conn->hasContext())
			{
				auto session = conn->getContext<Session>();
				if (session)
				{
					{
						std::lock_guard lock(m_connMutex);
						m_connections.erase(session->numericId);
					}
					DaemonContext::instance()->eventDispatcher().removeByConnection(ConnectionKey::wss(session->numericId));
					LOG_DBG << fname << "connection from <" << session->peerAddress << "> closed";
				}
			}
		}
	}
	catch (const std::exception &e)
	{
		LOG_ERR << fname << "exception: " << e.what();
		conn->forceClose();
	}
	catch (...)
	{
		LOG_ERR << fname << "unknown exception, closing connection";
		conn->forceClose();
	}
}

void TcpAdaptor::onMessage(const trantor::TcpConnectionPtr &conn, trantor::MsgBuffer *buf)
{
	const static char fname[] = "TcpAdaptor::onMessage() ";

	// Runs in a trantor I/O loop; a throw leaves the frame unconsumed, so the connection must close.
	try
	{
		auto session = conn->getContext<Session>();
		if (!session)
		{
			conn->forceClose();
			return;
		}

		const bool ok =
			tcpframe::drainFrames(*buf,
								  [&](const char *payload, uint32_t bodyLen)
								  {
									  std::string data(payload, bodyLen);

									  {
										  std::lock_guard lock(session->fileTransfer.transfer_mutex());
										  if (session->fileTransfer.onFrameReceived(
												  data, static_cast<int>(session->numericId & ~TCP_CONNECTION_ID_FLAG)))
											  return;
									  }
									  if (bodyLen == 0)
										  return;
									  dispatch(conn, session, std::move(data));
								  });
		if (!ok)
		{
			LOG_WAR << fname << "invalid frame header from <" << session->peerAddress << ">, closing connection";
			conn->forceClose();
		}
	}
	catch (const std::exception &e)
	{
		LOG_ERR << fname << "exception: " << e.what();
		conn->forceClose();
	}
	catch (...)
	{
		LOG_ERR << fname << "unknown exception, closing connection";
		conn->forceClose();
	}
}

void TcpAdaptor::dispatch(const trantor::TcpConnectionPtr &conn, const std::shared_ptr<Session> &session, std::string &&data)
{
	const static char fname[] = "TcpAdaptor::dispatch() ";

	try
	{
		const std::weak_ptr<trantor::TcpConnection> weakConn = conn;
		auto replyCtx = std::make_shared<WSS::ReplyContext>(
			[weakConn, session](const Response &response, bool, bool)
			{
				const static char fname[] = "TcpAdaptor::dispatch() ";
				try
				{
					auto conn = weakConn.lock();
					if (!conn || !conn->connected())
						return;
					sendFramedResponse(conn, response);
					std::lock_guard lock(session->fileTransfer.transfer_mutex());
					session->fileTransfer.startDownload(conn,
														static_cast<int>(session->numericId & ~TCP_CONNECTION_ID_FLAG));
				}
				catch (const std::exception &e)
				{
					LOG_ERR << fname << "exception while sending reply: " << e.what();
				}
				catch (...)
				{
					LOG_ERR << fname << "unknown exception while sending reply";
				}
			},
			"appmesh-tcp-" + std::to_string(session->numericId & ~TCP_CONNECTION_ID_FLAG), session->numericId,
			session->peerAddress);

		replyCtx->setAbortHook(
			[weakConn]()
			{
				auto conn = weakConn.lock();
				if (!conn)
					return;
				if (auto *loop = conn->getLoop())
					loop->queueInLoop([conn]() { conn->forceClose(); });
			});

		const auto requestMethod = Request::peekStringField(data, "http_method");
		replyCtx->setResponseObserver(
			[weakConn = std::weak_ptr<trantor::TcpConnection>(conn), session, requestMethod](Response &resp)
			{
				std::lock_guard lock(session->fileTransfer.transfer_mutex());
				session->fileTransfer.prepareTransfer(resp, static_cast<int>(session->numericId & ~TCP_CONNECTION_ID_FLAG),
													  requestMethod,
													  [weakConn](const std::string &payload)
													  {
														  if (auto c = weakConn.lock())
															  sendFramed(c, payload);
													  });
			});

		DaemonContext::instance()->worker().queueWsRequest(std::move(data), std::move(replyCtx));
	}
	catch (const std::exception &e)
	{
		LOG_ERR << fname << "exception: " << e.what();
	}
	catch (...)
	{
		LOG_ERR << fname << "unknown exception";
	}
}

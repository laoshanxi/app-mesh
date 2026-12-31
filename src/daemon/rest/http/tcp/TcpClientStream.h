#pragma once

#include <atomic>
#include <mutex>

#include <trantor/net/TcpClient.h>

#include "../../event/ForwardingStream.h"

/// Outbound TLS client carrying the length-prefixed msgpack framing (see FrameCodec.h), used by
/// ForwardingManager to reach a peer daemon's TCP API. Connections share a process-wide event-loop pool.
class TcpClientStream : public ForwardingStream, public std::enable_shared_from_this<TcpClientStream>
{
public:
	TcpClientStream() = default;
	~TcpClientStream() override = default;

	TcpClientStream(const TcpClientStream &) = delete;
	TcpClientStream &operator=(const TcpClientStream &) = delete;

	/// Set data/close callbacks before connect(); they fire on the shared event loop thread.
	void onData(DataCallback cb) override { m_dataCb = std::move(cb); }
	void onClose(CloseCallback cb) override { m_closeCb = std::move(cb); }

	bool connected() const override { return m_connected.load(std::memory_order_acquire); }

	/// Blocking connect with TLS handshake; the peer does not authenticate the connection, so options.bearer is unused.
	bool connect(const ForwardingConnectOptions &options) override;

	bool send(const char *data, std::size_t len) override;

	/// Graceful close; the close callback fires when the teardown completes.
	void shutdown() override;

private:
	void onClosed(const std::shared_ptr<TcpClientStream> &self);
	void onMessage(const trantor::TcpConnectionPtr &conn, trantor::MsgBuffer *buf);

	DataCallback m_dataCb;
	CloseCallback m_closeCb;

	// shared_ptr: trantor::TcpClient uses enable_shared_from_this internally.
	std::shared_ptr<trantor::TcpClient> m_client;
	std::mutex m_connMutex;
	trantor::TcpConnectionPtr m_conn; // set/cleared on the event loop, read by worker threads
	std::atomic<bool> m_connected{false};
};

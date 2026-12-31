#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include <drogon/HttpResponse.h>

#include "../../../../common/TimerHandler.h"
#include "../SseSink.h"

/// Server-sent-events sink over a drogon async chunked response: frames sent before the stream
/// attaches buffer (bounded) and flush in order; one mutex keeps events, close and heartbeats ordered.
class SseStream : public SseSink, public TimerHandler
{
public:
	/// id: registry key chosen by the creator; heartbeatMs: keep-alive cadence (0 disables); lifetime is endpoint-owned.
	SseStream(std::string id, long heartbeatMs);
	~SseStream() override;

	SseStream(const SseStream &) = delete;
	SseStream &operator=(const SseStream &) = delete;

	const std::string &id() const { return m_id; }

	/// One-shot hook fired by the first close(), outside the mutex; call before startTimers().
	void setOnClosed(std::function<void()> onClosed);

	/// Optional authorization check on each heartbeat; returning false closes the stream.
	void setOnHeartbeat(std::function<bool()> onHeartbeat);

	/// One-shot hook fired when the response stream attaches; call before that can happen.
	void setOnAttached(std::function<void()> onAttached);

	/// Start the heartbeat timer; call once after construction.
	void startTimers();
	/// Take ownership of the drogon response stream and flush buffered frames.
	void attachStream(drogon::ResponseStreamPtr stream);
	/// True once the response stream attached and frames go to the socket.
	bool attached() const;

	bool sendEvent(const std::string &eventName, const std::string &dataJson) override;
	bool sendComment(const std::string &text) override;
	void close() override;
	bool isOpen() const override;

private:
	bool sendFrameLocked(const std::string &frame);
	bool flushOutLocked();
	bool scheduleFlushLocked();
	bool heartbeatAllowed();
	void closeLocked();

	const std::string m_id;
	const long m_heartbeatMs;
	mutable std::mutex m_mutex;
	/// Arrives asynchronously from the IO loop.
	drogon::ResponseStreamPtr m_stream;
	/// Frames buffered until the stream attaches.
	std::deque<std::string> m_pending;
	std::size_t m_pendingBytes{0};
	/// Attached frames waiting for the next flush window.
	std::string m_outBuf;
	bool m_closed{false};
	bool m_overflow{false};
	std::function<void()> m_onClosed;
	std::function<bool()> m_onHeartbeat;
	std::function<void()> m_onAttached;
	std::atomic_long m_heartbeatTimerId{INVALID_TIMER_ID};
	std::atomic_long m_flushTimerId{INVALID_TIMER_ID};
};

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

class SseStream : public SseSink, public TimerHandler
{
public:
	// id: registry key chosen by the creator; heartbeatMs: keep-alive cadence
	// (0 disables). Lifetime is bounded by the endpoint owner, not this sink.
	SseStream(std::string id, long heartbeatMs);
	~SseStream() override;

	SseStream(const SseStream &) = delete;
	SseStream &operator=(const SseStream &) = delete;

	const std::string &id() const { return m_id; }

	// One-shot hook fired by the first close(), outside the sink mutex so the
	// owner can tear down without re-entering under a lock. Call before startTimers().
	void setOnClosed(std::function<void()> onClosed);

	// Optional authorization check on each heartbeat; returning false closes the stream.
	void setOnHeartbeat(std::function<bool()> onHeartbeat);

	// Starts the heartbeat timer; call once after construction.
	void startTimers();
	// Takes ownership of the drogon response stream and flushes buffered frames.
	void attachStream(drogon::ResponseStreamPtr stream);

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
	drogon::ResponseStreamPtr m_stream;
	std::deque<std::string> m_pending;
	std::size_t m_pendingBytes{0};
	std::string m_outBuf;
	bool m_closed{false};
	std::function<void()> m_onClosed;
	std::function<bool()> m_onHeartbeat;
	std::atomic_long m_heartbeatTimerId{INVALID_TIMER_ID};
	std::atomic_long m_flushTimerId{INVALID_TIMER_ID};
};

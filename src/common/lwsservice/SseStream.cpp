// src/common/lwsservice/SseStream.cpp
#include "SseStream.h"

#include <utility>

#include "../Utility.h"
#include "WebSocketService.h"

namespace
{
	// Output batching: coalesce frames into one write per window so a fast
	// producer (worker partials, stdout bursts) does not turn into one chunk
	// per frame.
	constexpr std::size_t FLUSH_INTERVAL_MS = 50;
	constexpr std::size_t FLUSH_BYTES = 64 * 1024;
}

SseStream::SseStream(void *wsi, uint64_t reqId, uint64_t sessionId, std::string id, long heartbeatMs)
	: m_wsi(wsi), m_reqId(reqId), m_sessionId(sessionId), m_id(std::move(id)), m_heartbeatMs(heartbeatMs)
{
}

SseStream::~SseStream()
{
	// Teardown must never let an exception escape the implicitly noexcept
	// destructor: the transport close and registry erase may allocate.
	try
	{
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			closeLocked();
		}
		cancelTimer(m_heartbeatTimerId);
		cancelTimer(m_flushTimerId);
		// Drop the registry entry first: a reused marker id must never resolve stale.
		SseStreamRegistry::instance()->erase(m_id);
	}
	catch (...)
	{
	}
}

void SseStream::setOnClosed(std::function<void()> onClosed)
{
	std::lock_guard<std::mutex> lock(m_mutex);
	m_onClosed = std::move(onClosed);
}

void SseStream::startTimers()
{
	if (m_heartbeatMs > 0)
	{
		// Weak capture: the timer registration already pins this object, so a
		// strong capture would make teardown self-referential.
		const std::weak_ptr<SseStream> weak = std::static_pointer_cast<SseStream>(TimerHandler::shared_from_this());
		registerTimer(m_heartbeatTimerId, static_cast<std::size_t>(m_heartbeatMs), static_cast<std::size_t>(m_heartbeatMs),
					  "sse-heartbeat",
					  [weak]()
					  {
						  auto sink = weak.lock();
						  if (!sink)
							  return false;
						  if (sink->sendComment("ping"))
							  return true;
						  // Failed keep-alive means the peer is gone: close so the
						  // owner unsubscribes instead of idling to the timeout.
						  sink->close();
						  return false;
					  });
	}
}

bool SseStream::sendEvent(const std::string &eventName, const std::string &dataJson)
{
	// dataJson arrives pre-serialized; the JSON dump escapes newlines, so a frame never splits.
	std::lock_guard<std::mutex> lock(m_mutex);
	if (m_closed)
		return false;
	m_outBuf += "event: " + eventName + "\ndata: " + dataJson + "\n\n";
	// The terminal frame flushes at once; data frames share the next flush window.
	if (eventName == "end" || m_outBuf.size() >= FLUSH_BYTES || !scheduleFlushLocked())
		return flushOutLocked();
	return true;
}

bool SseStream::sendComment(const std::string &text)
{
	std::lock_guard<std::mutex> lock(m_mutex);
	if (m_closed)
		return false;
	m_outBuf += ": " + text + "\n\n";
	// Keep-alives double as liveness probes: flush immediately so a failed
	// write still surfaces on the heartbeat cadence.
	return flushOutLocked();
}

void SseStream::close()
{
	std::function<void()> onClosed;
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		closeLocked(); // idempotent; a prior internal close keeps this a no-op
		if (m_onClosed)
			// Explicit: a moved-from std::function can stay callable under the SBO.
			onClosed = std::exchange(m_onClosed, nullptr);
	}
	// Fired without m_mutex held: the hook re-enters this sink and must not
	// deadlock against a concurrent sendEvent.
	if (onClosed)
		onClosed();
}

bool SseStream::isOpen() const
{
	std::lock_guard<std::mutex> lock(m_mutex);
	return !m_closed;
}

bool SseStream::sendFrameLocked(const std::string &frame)
{
	if (m_closed)
		return false;
	m_outBuf += frame;
	if (m_outBuf.size() >= FLUSH_BYTES || !scheduleFlushLocked())
		return flushOutLocked();
	return true;
}

bool SseStream::flushOutLocked()
{
	if (m_outBuf.empty())
		return true;
	std::string out;
	out.swap(m_outBuf);
	// A closed/recycled connection drops the frame in the service; a failed
	// keep-alive is how the heartbeat detects a gone peer.
	WebSocketService::instance()->enqueueSseFrame(m_wsi, m_reqId, m_sessionId, out, false);
	return true;
}

bool SseStream::scheduleFlushLocked()
{
	if (isValidTimerId(m_flushTimerId))
		return true;
	// Same weak-capture rule as the heartbeat timer.
	const std::weak_ptr<SseStream> weak = std::static_pointer_cast<SseStream>(TimerHandler::shared_from_this());
	registerTimer(m_flushTimerId, FLUSH_INTERVAL_MS, 0, "sse-flush",
				  [weak]()
				  {
					  auto sink = weak.lock();
					  if (!sink)
						  return false;
					  {
						  std::lock_guard<std::mutex> lock(sink->m_mutex);
						  sink->flushOutLocked();
					  }
					  return false;
				  });
	return isValidTimerId(m_flushTimerId);
}

void SseStream::closeLocked()
{
	if (m_closed)
		return;
	m_closed = true;
	// Stop the timers here so teardown does not wait out the next tick.
	cancelTimer(m_heartbeatTimerId);
	cancelTimer(m_flushTimerId);
	flushOutLocked(); // deliver frames queued before the terminal close
	// Empty frame body marks the terminal chunk; the service flushes the
	// already-queued frames first, so ordering is preserved.
	WebSocketService::instance()->enqueueSseFrame(m_wsi, m_reqId, m_sessionId, "", true);
}

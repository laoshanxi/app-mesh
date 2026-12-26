// src/daemon/rest/http/drogon/SseStream.cpp
#include "SseStream.h"

#include "../../../../common/StreamLogger.h"

#include <utility>

namespace
{
	// Cap on frames buffered before the response stream attaches.
	constexpr std::size_t MAX_PENDING_FRAMES_BYTES = 1024 * 1024;
	// Output batching: coalesce frames into one network write per window so a fast
	// producer (worker partials, stdout bursts) does not turn into one TLS record per frame.
	constexpr std::size_t FLUSH_INTERVAL_MS = 50;
	constexpr std::size_t FLUSH_BYTES = 64 * 1024;
}

SseStream::SseStream(std::string id, long heartbeatMs) : m_id(std::move(id)), m_heartbeatMs(heartbeatMs) {}

SseStream::~SseStream()
{
	// Teardown must never let an exception escape the implicitly noexcept
	// destructor: the transport close and registry erase may allocate.
	try
	{
		{
			std::lock_guard lock(m_mutex);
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
	std::lock_guard lock(m_mutex);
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

void SseStream::attachStream(drogon::ResponseStreamPtr stream)
{
	std::lock_guard lock(m_mutex);
	if (!stream)
		return;
	if (m_closed)
	{
		// The endpoint finished before the IO loop delivered the stream: still
		// flush the buffered frames, then close the chunked transfer.
		m_stream = std::move(stream);
		for (const auto &frame : m_pending)
			m_outBuf += frame;
		m_pending.clear();
		m_pendingBytes = 0;
		flushOutLocked();
		m_outBuf.clear();
		m_stream->close();
		m_stream.reset();
		return;
	}
	m_stream = std::move(stream);
	for (const auto &frame : m_pending)
		m_outBuf += frame;
	m_pending.clear();
	m_pendingBytes = 0;
	if (!flushOutLocked())
		closeLocked();
}

namespace
{
	void appendEventFrame(std::string &out, const std::string &eventName, const std::string &dataJson)
	{
		out += "event: ";
		out += eventName;
		out += "\ndata: ";
		out += dataJson;
		out += "\n\n";
	}
} // namespace

bool SseStream::sendEvent(const std::string &eventName, const std::string &dataJson)
{
	// dataJson arrives pre-serialized; jsoncpp escapes newlines, so a frame never splits.
	std::lock_guard lock(m_mutex);
	if (m_closed)
		return false;
	if (!m_stream)
	{
		std::string frame;
		frame.reserve(eventName.size() + dataJson.size() + 16);
		appendEventFrame(frame, eventName, dataJson);
		return sendFrameLocked(frame);
	}
	appendEventFrame(m_outBuf, eventName, dataJson);
	// The terminal frame flushes at once; data frames share the next flush window.
	if (eventName == "end" || m_outBuf.size() >= FLUSH_BYTES || !scheduleFlushLocked())
		return flushOutLocked();
	return true;
}

bool SseStream::sendComment(const std::string &text)
{
	std::lock_guard lock(m_mutex);
	if (m_closed)
		return false;
	if (!m_stream)
		return sendFrameLocked(": " + text + "\n\n");
	m_outBuf += ": ";
	m_outBuf += text;
	m_outBuf += "\n\n";
	return flushOutLocked();
}

void SseStream::close()
{
	std::function<void()> onClosed;
	{
		std::lock_guard lock(m_mutex);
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
	std::lock_guard lock(m_mutex);
	return !m_closed;
}

bool SseStream::sendFrameLocked(const std::string &frame)
{
	if (m_closed)
		return false;
	if (!m_stream)
	{
		// A client that never lets the response start must not pin worker
		// memory: refuse the stream instead of buffering past the cap.
		if (m_pendingBytes + frame.size() > MAX_PENDING_FRAMES_BYTES)
		{
			const static char fname[] = "SseStream::sendFrameLocked() ";
			LOG_WAR << fname << "pending frame buffer overflow, closing stream <" << m_id << ">";
			closeLocked();
			return false;
		}
		m_pendingBytes += frame.size();
		m_pending.push_back(frame);
		return true;
	}
	m_outBuf += frame;
	if (m_outBuf.size() >= FLUSH_BYTES || !scheduleFlushLocked())
		return flushOutLocked();
	return true;
}

bool SseStream::flushOutLocked()
{
	if (m_outBuf.empty())
		return true;
	if (!m_stream)
		return true;
	std::string out;
	out.swap(m_outBuf);
	return m_stream->send(out);
}

bool SseStream::scheduleFlushLocked()
{
	if (isValidTimerId(m_flushTimerId))
		return true;
	const std::weak_ptr<SseStream> weak = std::static_pointer_cast<SseStream>(TimerHandler::shared_from_this());
	registerTimer(m_flushTimerId, FLUSH_INTERVAL_MS, 0, "sse-flush",
				  [weak]()
				  {
					  auto sink = weak.lock();
					  if (!sink)
						  return false;
					  bool ok = true;
					  {
						  std::lock_guard lock(sink->m_mutex);
						  ok = sink->flushOutLocked();
					  }
					  if (!ok)
						  sink->close();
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
	if (m_stream)
	{
		flushOutLocked(); // deliver frames queued before the terminal close
		m_outBuf.clear();
		m_pending.clear();
		m_pendingBytes = 0;
		m_stream->close(); // terminal chunk, then the transport drops the connection
		m_stream.reset();
	}
	// No response stream yet: attachStream() flushes the buffered frames later.
}

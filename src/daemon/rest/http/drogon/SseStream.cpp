#include "SseStream.h"

#include "../../../../common/StreamLogger.h"

#include <utility>

namespace
{
	// Cap on frames buffered before the response stream attaches.
	constexpr std::size_t MAX_PENDING_FRAMES_BYTES = 1024 * 1024;
	// Batching window: coalesce frames into one network write per tick so a fast
	// producer does not turn into one TLS record per frame.
	constexpr std::size_t FLUSH_INTERVAL_MS = 50;
	constexpr std::size_t FLUSH_BYTES = 64 * 1024;

	void appendEventFrame(std::string &out, const std::string &eventName, const std::string &dataJson)
	{
		out += "event: ";
		out += eventName;
		out += "\ndata: ";
		out += dataJson;
		out += "\n\n";
	}
}

SseStream::SseStream(std::string id, long heartbeatMs) : m_id(std::move(id)), m_heartbeatMs(heartbeatMs) {}

SseStream::~SseStream()
{
	// Destructor is implicitly noexcept: teardown may allocate but must never throw.
	try
	{
		{
			std::lock_guard lock(m_mutex);
			closeLocked();
		}
		cancelTimer(m_heartbeatTimerId);
		cancelTimer(m_flushTimerId);
		// Drop the registry entry first: a reused id must never resolve stale.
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

void SseStream::setOnHeartbeat(std::function<bool()> onHeartbeat)
{
	std::lock_guard lock(m_mutex);
	m_onHeartbeat = std::move(onHeartbeat);
}

void SseStream::setOnAttached(std::function<void()> onAttached)
{
	std::lock_guard lock(m_mutex);
	m_onAttached = std::move(onAttached);
}

void SseStream::startTimers()
{
	if (m_heartbeatMs > 0)
	{
		// Weak capture: the timer registration already pins this object, so a strong capture would make teardown self-referential.
		const std::weak_ptr<SseStream> weak = std::static_pointer_cast<SseStream>(TimerHandler::shared_from_this());
		registerTimer(m_heartbeatTimerId, static_cast<std::size_t>(m_heartbeatMs), static_cast<std::size_t>(m_heartbeatMs),
					  "sse-heartbeat",
					  [weak]()
					  {
						  auto sink = weak.lock();
						  if (!sink)
							  return false;
						  if (sink->heartbeatAllowed() && sink->sendComment("ping"))
							  return true;
						  // A failed keep-alive means the peer is gone (or unauthorized): close
						  // so the owner unsubscribes instead of idling to the timeout.
						  sink->close();
						  return false;
					  });
	}
}

void SseStream::attachStream(drogon::ResponseStreamPtr stream)
{
	std::function<void()> hook;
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
		if (!flushOutLocked() || m_overflow)
		{
			closeLocked();
			hook = std::exchange(m_onClosed, nullptr);
		}
		else
			hook = std::exchange(m_onAttached, nullptr);
	}
	if (hook)
		hook();
}

bool SseStream::attached() const
{
	std::lock_guard lock(m_mutex);
	return m_stream && !m_closed;
}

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
		closeLocked();
		if (m_onClosed)
			// Explicit: a moved-from std::function can stay callable under the SBO.
			onClosed = std::exchange(m_onClosed, nullptr);
	}
	// Fired without m_mutex held: the hook re-enters this sink and must not deadlock against a concurrent sendEvent.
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
	if (m_closed || m_overflow)
		return false;
	if (!m_stream)
	{
		// A client that never lets the response start must not pin worker memory: end the stream instead of buffering past the cap.
		if (m_pendingBytes + frame.size() > MAX_PENDING_FRAMES_BYTES)
		{
			// Still unattached: end with an explicit marker instead of dropping the backlog silently.
			std::string terminal;
			appendEventFrame(terminal, "end", R"({"reason":"overflow"})");
			m_pendingBytes += terminal.size();
			m_pending.push_back(std::move(terminal));
			m_overflow = true;
			LOG_WAR << "SseStream::sendFrameLocked() pending frame buffer overflow before attach, ending stream <"
					<< m_id << ">";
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

bool SseStream::heartbeatAllowed()
{
	std::function<bool()> checker;
	{
		std::lock_guard lock(m_mutex);
		checker = m_onHeartbeat;
	}
	if (!checker)
		return true;
	try
	{
		return checker();
	}
	catch (...)
	{
		return false;
	}
}

void SseStream::closeLocked()
{
	if (m_closed)
		return;
	m_closed = true;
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
}

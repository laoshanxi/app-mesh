#include "SseStream.h"

#include "../../../../common/StreamLogger.h"

#include <utility>

namespace
{
	constexpr std::size_t MAX_PENDING_FRAMES_BYTES = 1024 * 1024;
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
	try
	{
		{
			std::lock_guard lock(m_mutex);
			closeLocked();
		}
		cancelTimer(m_heartbeatTimerId);
		cancelTimer(m_flushTimerId);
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
			onClosed = std::exchange(m_onClosed, nullptr);
	}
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
		flushOutLocked();
		m_outBuf.clear();
		m_pending.clear();
		m_pendingBytes = 0;
		m_stream->close();
		m_stream.reset();
	}
}

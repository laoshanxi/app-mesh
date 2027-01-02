#include "StdoutPump.h"

#if !defined(_WIN32)

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <map>
#include <thread>
#include <utility>

#include <json/json.h>

#include "../../common/AtomicHandleGuard.hpp"
#include "../../common/StreamLogger.h"
#include "../../common/Utility.h"
#include "../DaemonContext.h"
#include "../rest/event/EventDispatcher.h"

namespace
{
	constexpr size_t PUMP_READ_BUF = 64 * 1024;
	// Poll cadence, and also the coalesce flush window used by flushIdle().
	constexpr int PUMP_POLL_MS = 200;
	constexpr size_t COALESCE_BYTE_THRESHOLD = 256 * 1024;
}

// One poller thread for every live pump's pipe plus a self-pipe for registry wakeups.
// Pumps register shared_ptr copies, so a dispatched pump stays alive for the callback duration.
class PumpPoller
{
public:
	static PumpPoller &instance()
	{
		// Leaky on purpose: exit-time destruction order versus other singletons is unspecified
		// and the thread must never be joined from a static destructor; runtime shutdown() joins it.
		static PumpPoller *const poller = new PumpPoller();
		return *poller;
	}

	void add(const std::shared_ptr<StdoutPump> &pump)
	{
		{
			std::lock_guard lock(m_mutex);
			if (m_stopped)
				return;
			m_pumps[pump.get()] = pump;
		}
		wake();
	}

	void remove(StdoutPump *key)
	{
		{
			std::lock_guard lock(m_mutex);
			m_pumps.erase(key);
		}
		// Do not hold the registry lock while waiting: the poller takes it after
		// finishing a callback.
		// Dekker pairing, all seq-cst (or a stale-snapshot callback can touch the buffers during stop()'s drain):
		// this spin's load, stop()'s m_stopped exchange, both m_pollActive store(true)s, and handleReadable/flushIdle's m_stopped checks.
		while (key->m_pollActive.load(std::memory_order_seq_cst))
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}

	void shutdown()
	{
		std::thread worker;
		{
			std::lock_guard lock(m_mutex);
			if (m_stopped.exchange(true))
				return;
			worker = std::move(m_thread);
			m_pumps.clear();
		}
		wake();
		if (worker.joinable())
			worker.join();
	}

private:
	PumpPoller()
	{
		if (::pipe(m_wakeFd) != 0)
		{
			m_wakeFd[0] = m_wakeFd[1] = -1;
			// Without a wake pipe, registry changes only take effect on the next poll timeout.
		}
		else
		{
			// Both ends nonblocking: the drain loop in run() must never block, and a
			// stalled poller must not block wake() callers.
			for (const int fd : m_wakeFd)
			{
				const int flags = ::fcntl(fd, F_GETFL, 0);
				if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
					LOG_WAR << "PumpPoller failed to set wake fd <" << fd << "> nonblocking errno=" << errno;
			}
		}
		m_thread = std::thread([this] { run(); });
	}

	void wake()
	{
		if (m_wakeFd[1] != -1)
		{
			const char byte = 1;
			if (::write(m_wakeFd[1], &byte, 1) < 0)
			{
				// Best effort: a byte is already pending or the loop is about to hit its poll timeout.
			}
		}
	}

	void run()
	{
		const static char fname[] = "PumpPoller::run() ";
		while (true)
		{
			std::vector<std::shared_ptr<StdoutPump>> pumps;
			{
				std::lock_guard lock(m_mutex);
				if (m_stopped.load(std::memory_order_acquire))
					return;
				pumps.reserve(m_pumps.size());
				for (const auto &[key, value] : m_pumps)
					pumps.push_back(value);
			}
			std::vector<struct pollfd> fds;
			fds.reserve(pumps.size() + 1);
			for (const auto &pump : pumps)
				fds.push_back({static_cast<int>(pump->m_pipeReadFd), POLLIN, 0});
			if (m_wakeFd[0] != -1)
				fds.push_back({m_wakeFd[0], POLLIN, 0});
			const std::size_t wakeSlot = m_wakeFd[0] != -1 ? fds.size() - 1 : static_cast<std::size_t>(-1);

			const int rc = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), PUMP_POLL_MS);
			if (rc < 0 && errno == EINTR)
				continue;
			if (rc < 0)
			{
				LOG_WAR << fname << "poll failed errno=" << errno;
				continue;
			}
			if (wakeSlot != static_cast<std::size_t>(-1) && (fds[wakeSlot].revents & POLLIN))
			{
				char drained[64];
				while (::read(m_wakeFd[0], drained, sizeof(drained)) > 0)
				{
				}
			}
			std::vector<StdoutPump *> retire;
			for (std::size_t i = 0; i < pumps.size(); ++i)
			{
				const auto &pump = pumps[i];
				if (fds[i].revents & POLLNVAL)
				{
					// A closed fd still registered (only possible through a lost stop race):
					// drop it before it spins the poll.
					LOG_ERR << fname << "fd <" << fds[i].fd << "> for app=" << pump->m_appName
							<< " is closed while registered, dropping from the poll set";
					retire.push_back(pump.get());
					continue;
				}
				if (fds[i].revents & (POLLIN | POLLHUP | POLLERR))
				{
					// A throw out of the callback would terminate the daemon; the pump
					// stays registered and retries on the next event.
					pump->m_pollActive.store(true, std::memory_order_seq_cst);
					try
					{
						pump->handleReadable();
					}
					catch (const std::exception &e)
					{
						LOG_CRT << fname << "read callback failed for app=" << pump->m_appName << ": " << e.what();
					}
					pump->m_pollActive.store(false, std::memory_order_release);
					if (pump->m_eof.load(std::memory_order_acquire))
						retire.push_back(pump.get());
				}
			}
			if (!retire.empty())
			{
				std::lock_guard lock(m_mutex);
				for (auto *pump : retire)
					m_pumps.erase(pump);
			}
			for (const auto &pump : pumps)
			{
				// Coalesce pass: emits batches whose window has aged out even when
				// sibling pipes kept poll() returning data every cycle.
				pump->m_pollActive.store(true, std::memory_order_seq_cst);
				try
				{
					pump->flushIdle();
				}
				catch (const std::exception &e)
				{
					LOG_CRT << fname << "flush callback failed for app=" << pump->m_appName << ": " << e.what();
				}
				pump->m_pollActive.store(false, std::memory_order_release);
			}
		}
	}

	std::mutex m_mutex;
	std::map<StdoutPump *, std::shared_ptr<StdoutPump>> m_pumps;
	std::thread m_thread;
	int m_wakeFd[2] = {-1, -1};
	std::atomic<bool> m_stopped{false};
};

StdoutPump::StdoutPump(std::string appName, int pipeReadFd, int diskWriteFd, std::shared_ptr<std::mutex> diskMutex,
					   std::string stdoutFile, size_t maxBytes)
	: m_appName(std::move(appName)), m_pipeReadFd(pipeReadFd), m_diskWrite(diskWriteFd), m_diskMutex(std::move(diskMutex)),
	  m_stdoutFileName(std::move(stdoutFile)), m_diskMaxBytes(maxBytes)
{
	m_readBuf.resize(PUMP_READ_BUF);
	// Identity for the closed/reused-fd diagnostic in stop().
	if (m_pipeReadFd != INVALID_FD)
	{
		struct stat st;
		if (::fstat(m_pipeReadFd, &st) == 0)
		{
			m_pipeStatDev = st.st_dev;
			m_pipeStatIno = st.st_ino;
			m_pipeStatMode = st.st_mode;
			m_statValid = true;
		}
	}
	// A pump is built only for a fresh run whose disk fd was opened O_TRUNC (attach never pumps), so
	// a surviving backup here is the previous run's prefix and would be spliced into paged reads.
	if (!m_stdoutFileName.empty())
		Utility::removeFile(m_stdoutFileName + STDOUT_BAK_POSTFIX);
}

StdoutPump::~StdoutPump()
{
	// Covers a pump that was never stopped (shutdown skips teardown): make the
	// pipe safe to touch, drain, then close.
	if (!m_stopped.load(std::memory_order_acquire))
		stop();
	if (m_pipeReadFd != INVALID_FD)
		::close(m_pipeReadFd);
}

void StdoutPump::activate()
{
	if (m_stopped.load(std::memory_order_acquire) || m_eof.load(std::memory_order_acquire))
		return;
	PumpPoller::instance().add(shared_from_this());
	// stop() may have raced the registration: undo it, or the poller would hold
	// a pump whose dtor is about to close the fd.
	if (m_stopped.load(std::memory_order_acquire))
		PumpPoller::instance().remove(this);
}

void StdoutPump::stop()
{
	const static char fname[] = "StdoutPump::stop() ";
	if (m_stopped.exchange(true, std::memory_order_seq_cst))
		return;
	// Unconditional and idempotent: also detaches a pump whose activate() is
	// still queued or raced, and waits out any in-flight poller callback.
	PumpPoller::instance().remove(this);

	// The fd must still be the pipe created for this run: a mismatch means the number was
	// recycled after a close behind the pump, and the drain would read a foreign object.
	if (m_pipeReadFd != INVALID_FD && m_statValid)
	{
		struct stat now;
		if (::fstat(m_pipeReadFd, &now) != 0)
		{
			LOG_ERR << fname << "pipe fd <" << m_pipeReadFd << "> for app=" << m_appName
					<< " no longer matches the created pipe (fstat errno=" << errno << "): output loss expected";
		}
		else if (now.st_dev != m_pipeStatDev || now.st_ino != m_pipeStatIno || now.st_mode != m_pipeStatMode)
		{
			LOG_ERR << fname << "pipe fd <" << m_pipeReadFd << "> for app=" << m_appName
					<< " no longer matches the created pipe (mode=" << std::oct << now.st_mode << std::dec
					<< " want=" << std::oct << m_pipeStatMode << std::dec << " ino=" << now.st_ino
					<< " want=" << m_pipeStatIno << "): output loss expected";
		}
	}

	// Belt and suspenders: drain synchronously, then final-flush the batch; a bad_alloc
	// mid-drain keeps whatever was accumulated.
	if (m_pipeReadFd != INVALID_FD && !m_eof.load(std::memory_order_acquire))
	{
		try
		{
			while (true)
			{
				const ssize_t n = ::read(m_pipeReadFd, m_readBuf.data(), m_readBuf.size());
				if (n < 0 && errno == EINTR)
					continue;
				if (n <= 0)
					break;
				accumulate(static_cast<size_t>(n));
			}
		}
		catch (const std::exception &e)
		{
			LOG_CRT << fname << "drain failed for app=" << m_appName << ": " << e.what();
		}
	}
	try
	{
		flushBatch(true);
	}
	catch (const std::exception &e)
	{
		LOG_CRT << fname << "final flush failed for app=" << m_appName << ": " << e.what();
	}
}

void StdoutPump::handleReadable()
{
	const static char fname[] = "StdoutPump::handleReadable() ";
	if (m_stopped.load(std::memory_order_seq_cst))
		return;
	while (true)
	{
		const ssize_t n = ::read(m_pipeReadFd, m_readBuf.data(), m_readBuf.size());
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
		{
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				LOG_WAR << fname << "read failed for app=" << m_appName << " errno=" << errno;
			return;
		}
		if (n == 0)
		{
			// EOF: every writer (including grandchildren holding inherited fd copies) is gone.
			LOG_DBG << fname << "EOF on pipe for app=" << m_appName;
			m_eof.store(true, std::memory_order_release);
			flushBatch(false);
			return;
		}
		accumulate(static_cast<size_t>(n));
		if (m_batch.size() >= COALESCE_BYTE_THRESHOLD)
			flushBatch(false);
	}
}

void StdoutPump::flushIdle()
{
	if (m_stopped.load(std::memory_order_seq_cst) || m_batch.empty())
		return;
	if (std::chrono::steady_clock::now() - m_batchSince < std::chrono::milliseconds(PUMP_POLL_MS))
		return;
	flushBatch(false);
}

void StdoutPump::teeToDisk(const char *data, size_t length)
{
	const static char fname[] = "StdoutPump::teeToDisk() ";
	// REST reader threads share this mutex, so hold it only across the write.
	std::lock_guard guard(*m_diskMutex);
	if (m_diskTeeBroken)
		return;
	if (m_diskMaxBytes > 0 && !m_stdoutFileName.empty() && m_diskWritten > 0 &&
		(m_diskWritten >= m_diskMaxBytes || length > m_diskMaxBytes - m_diskWritten))
	{
		std::error_code ec;
		fs::rename(fs::path(m_stdoutFileName), fs::path(m_stdoutFileName + STDOUT_BAK_POSTFIX), ec);
		if (ec)
		{
			// The cap can no longer be enforced: stop the tee instead of retry-spamming and growing unbounded.
			LOG_WAR << fname << "rotation rename failed for app=" << m_appName << " file=<" << m_stdoutFileName
					<< ">: " << ec.message() << ", disk tee stopped";
			m_diskTeeBroken = true;
		}
		else
		{
			// Same flags/mode as AppProcess's run-open: readers splice the backup in as the prefix page.
			AtomicHandleGuard next(::open(m_stdoutFileName.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_APPEND, 0666));
			if (!next.valid())
			{
				// The fd now points at the backup: the next rotation round would rename a fresh file over that
				// prefix (or append past the cap unbounded), so the tee stops.
				LOG_WAR << fname << "reopen failed for app=" << m_appName << " file=<" << m_stdoutFileName
						<< " errno=" << errno << ">: disk tee stopped";
				m_diskTeeBroken = true;
			}
			else
			{
				// dup2 keeps the fd number stable: AppProcess's guard closes that number at teardown.
				int rc;
				do
				{
					rc = ::dup2(next.get(), m_diskWrite);
				} while (rc < 0 && errno == EINTR);
				if (rc < 0)
				{
					LOG_WAR << fname << "fd reopen failed for app=" << m_appName << " errno=" << errno
							<< ">: disk tee stopped";
					m_diskTeeBroken = true;
				}
				else
					m_diskWritten = 0;
			}
		}
	}
	if (m_diskTeeBroken)
		return;
	size_t written = 0;
	while (written < length)
	{
		const ssize_t w = ::write(m_diskWrite, data + written, length - written);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
		{
			LOG_WAR << fname << "disk write failed for app=" << m_appName << " errno=" << errno;
			break;
		}
		written += static_cast<size_t>(w);
	}
	m_diskWritten += written;
}

// Tees one read into the disk file and batches it for the next event flush.
void StdoutPump::accumulate(size_t length)
{
	teeToDisk(m_readBuf.data(), length);
	if (m_batch.empty())
	{
		m_batchStart = m_acceptedBytes.load(std::memory_order_relaxed);
		m_batchSince = std::chrono::steady_clock::now();
	}
	m_batch.append(m_readBuf.data(), length);
	m_acceptedBytes.fetch_add(static_cast<long>(length), std::memory_order_acq_rel);
}

void StdoutPump::flushBatch(bool flushAll)
{
	if (m_batch.empty())
		return;

	std::string out;
	out.swap(m_batch);
	const long start = m_batchStart;
	m_batchStart = 0;
	if (!flushAll)
	{
		// A multi-byte character split at the batch boundary would render as one
		// U+FFFD per flush; keep the incomplete UTF-8 tail for the next flush.
		const size_t tail = Utility::utf8IncompleteTailBytes(out);
		if (tail > 0)
		{
			m_batch.assign(out, out.size() - tail, tail);
			m_batchStart = start + static_cast<long>(out.size() - tail);
			out.resize(out.size() - tail);
		}
	}
	dispatchPayload(start, std::move(out));
}

void StdoutPump::dispatchPayload(long start, std::string &&payload)
{
	if (payload.empty())
		return;
	const static char fname[] = "StdoutPump::dispatchPayload() ";
	auto *context = DaemonContext::instance();
	auto *dispatcher = context ? &context->eventDispatcher() : nullptr;
	if (!dispatcher || !dispatcher->hasStdoutSubscriber(m_appName))
		return;
	try
	{
		// raw_size keeps the pre-conversion byte count so cursor-based consumers (output/stream)
		// advance over raw file offsets; same UTF-8 conversion as the disk-backed output views.
		const auto rawSize = payload.size();
		payload = Utility::fileBytesToUtf8(payload);
		Json::Value data;
		data["output"] = std::move(payload);
		data["raw_size"] = (Json::Int64)rawSize;
		data["position"] = (Json::Int64)start;
		data["finished"] = false;
		dispatcher->dispatch(m_appName, AppEventType::STDOUT_OUTPUT, data);
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "dispatch failed for app=" << m_appName << ": " << e.what();
	}
}

void StopStdoutPumpPoller() { PumpPoller::instance().shutdown(); }

#endif

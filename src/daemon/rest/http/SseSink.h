#pragma once

#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <string>

class SseSink
{
public:
	virtual ~SseSink() = default;
	/// Send one "event: <name>\ndata: <dataJson>\n\n" frame; false means closed.
	virtual bool sendEvent(const std::string &eventName, const std::string &dataJson) = 0;
	/// Send a keep-alive comment; false when closed.
	virtual bool sendComment(const std::string &text) = 0;
	/// Close the chunked transfer; idempotent.
	virtual void close() = 0;
	virtual bool isOpen() const = 0;
};

class SseStreamRegistry
{
public:
	static SseStreamRegistry *instance()
	{
		static SseStreamRegistry inst;
		return &inst;
	}

	std::string emplace(const std::shared_ptr<SseSink> &sink, std::string id = "")
	{
		std::lock_guard lock(m_mutex);
		if (id.empty())
			id = std::to_string(++m_nextId);
		// insert_or_assign: a duplicate id must never shadow a fresh sink.
		m_streams.insert_or_assign(id, sink);
		return id;
	}

	std::shared_ptr<SseSink> take(const std::string &id)
	{
		std::lock_guard lock(m_mutex);
		if (auto it = m_streams.find(id); it != m_streams.end())
		{
			auto sink = it->second.lock();
			// Erase unconditionally: expired entries prune here too.
			m_streams.erase(it);
			return sink;
		}
		return nullptr;
	}

	void erase(const std::string &id)
	{
		std::lock_guard lock(m_mutex);
		m_streams.erase(id);
	}

	std::size_t size() const
	{
		std::lock_guard lock(m_mutex);
		return m_streams.size();
	}

private:
	mutable std::mutex m_mutex;
	std::map<std::string, std::weak_ptr<SseSink>> m_streams;
	uint64_t m_nextId{0};
};

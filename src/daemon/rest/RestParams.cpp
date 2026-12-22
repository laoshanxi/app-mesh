// src/daemon/rest/RestParams.cpp
#include "RestParams.h"

#include "../../common/DurationParse.h"
#include "../../common/Utility.h"
#include "http/HttpRequest.h"

RestParams::RestParams(const HttpRequest &message) : m_message(message) {}

std::string RestParams::string(const std::string &key) const
{
	const static char fname[] = "RestParams::string() ";

	std::string rt;
	if (auto it = m_message.m_query.find(key); it != m_message.m_query.end())
	{
		rt = it->second;
	}
	LOG_DBG << fname << "Query parameter <" << key << "> = <" << rt << ">";
	return rt;
}

bool RestParams::isSyncRun() const
{
	// Key presence is not enough: ?sync=0 explicitly means async. Every face
	// parses the query into the same map (parseRawQuery / frame serialization),
	// so a plain value comparison keeps REST, TCP and WebSocket identical.
	const auto it = m_message.m_query.find("sync");
	return it != m_message.m_query.end() && it->second == "1";
}

long RestParams::duration(const std::string &key, long defaultValue, long min, long max) const
{
	long rt = defaultValue;
	if (auto it = m_message.m_query.find(key); it != m_message.m_query.end())
	{
		rt = DurationParse::parse(it->second);
		// Negative is never valid for these params; fall back to default so it can't wrap
		// into size_t or drive negative offsets/overflowing timers downstream.
		if (rt < 0)
			rt = defaultValue;
		else if (min < max && (rt < min || rt > max))
			rt = defaultValue;
	}
	return rt;
}

long RestParams::integer(const std::string &key, long defaultValue, long min, long max) const
{
	// Positions and indices are plain integers (byte offsets, nanosecond log
	// cursors), not durations: the duration parser rejects values beyond int
	// range, which a cursor legitimately exceeds.
	long rt = defaultValue;
	if (auto it = m_message.m_query.find(key); it != m_message.m_query.end())
	{
		try
		{
			rt = std::stoll(it->second);
		}
		catch (const std::exception &)
		{
			rt = defaultValue;
		}
		if (rt < 0)
			rt = defaultValue;
		else if (min < max && (rt < min || rt > max))
			rt = defaultValue;
	}
	return rt;
}

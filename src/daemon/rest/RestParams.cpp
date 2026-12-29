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

long RestParams::duration(const std::string &key, long defaultValue, long min, long max) const
{
	long rt = defaultValue;
	if (auto it = m_message.m_query.find(key); it != m_message.m_query.end())
	{
		rt = DurationParse::parse(it->second);
		if (rt < 0)
			rt = defaultValue;
		else if (min < max && (rt < min || rt > max))
			rt = defaultValue;
	}
	return rt;
}

long RestParams::integer(const std::string &key, long defaultValue, long min, long max) const
{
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

bool RestParams::isSyncRun() const
{
	const auto it = m_message.m_query.find("sync");
	return it != m_message.m_query.end() && it->second == "1";
}

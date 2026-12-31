#pragma once

#include <string>

class HttpRequest;

/// Query-parameter binding over HttpRequest::m_query; duration() parses seconds/ISO8601, integer() plain integers.
class RestParams
{
public:
	explicit RestParams(const HttpRequest &message);

	std::string string(const std::string &key) const;
	long duration(const std::string &key, long defaultValue, long min, long max) const;
	long integer(const std::string &key, long defaultValue, long min, long max) const;

	// POST /appmesh/apps/run: only sync=1 blocks until exit (value, not presence); sync=0 stays async.
	// The agent forwards a run with the prompt-reply client exactly when the value is not "1".
	bool isSyncRun() const;

private:
	const HttpRequest &m_message;
};

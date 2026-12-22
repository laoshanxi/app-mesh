// src/daemon/rest/RestParams.h
#pragma once

#include <string>

class HttpRequest;

/// Query-parameter binding shared by every REST handler: the single place that
/// reads HttpRequest::m_query. duration() parses plain seconds and ISO8601
/// durations ("PT30S"); integer() parses plain integers for positions and
/// indices (byte offsets, log cursors) that a duration parser would reject.
class RestParams
{
public:
	explicit RestParams(const HttpRequest &message);

	std::string string(const std::string &key) const;
	long duration(const std::string &key, long defaultValue, long min, long max) const;
	long integer(const std::string &key, long defaultValue, long min, long max) const;

	// POST /appmesh/apps/run picks its variant by the sync VALUE, never by key
	// presence: only sync=1 blocks until exit. sync=0 must stay asynchronous —
	// the agent forwards a run with the prompt-reply client exactly when the
	// value is not "1", and the OpenAPI schema declares the query boolean.
	bool isSyncRun() const;

private:
	const HttpRequest &m_message;
};

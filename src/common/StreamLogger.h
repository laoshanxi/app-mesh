#pragma once

#include <sstream>

#include <spdlog/spdlog.h>

class StreamLogger
{
public:
	StreamLogger(spdlog::level::level_enum lvl, spdlog::source_loc loc) : lvl_(lvl), loc_(loc) {}

	// The destructor performs the actual logging.
	~StreamLogger() { spdlog::log(loc_, lvl_, oss_.str()); }

	template <typename T> StreamLogger &operator<<(const T &val)
	{
		oss_ << val;
		return *this;
	}

private:
	spdlog::level::level_enum lvl_;
	spdlog::source_loc loc_;
	std::ostringstream oss_;
};

// Voidify lets the ternary LOG_STREAM macro work safely inside unbraced if/else blocks.
class LogVoidify
{
public:
	void operator&(std::ostream &) {}
	void operator&(const StreamLogger &) {}
};

#define LOG_STREAM(level)                                                                                                   \
	!(spdlog::should_log(level))                                                                                            \
		? (void)0                                                                                                           \
		: LogVoidify() & StreamLogger(level, spdlog::source_loc{__FILE__, __LINE__, SPDLOG_FUNCTION})

#define LOG_DBG LOG_STREAM(spdlog::level::debug)
#define LOG_INF LOG_STREAM(spdlog::level::info)
#define LOG_WAR LOG_STREAM(spdlog::level::warn)
#define LOG_ERR LOG_STREAM(spdlog::level::err)
#define LOG_CRT LOG_STREAM(spdlog::level::critical)

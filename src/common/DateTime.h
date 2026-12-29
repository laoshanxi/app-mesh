#pragma once

#include <chrono>
#include <memory>
#include <mutex>
#include <string>

#include <boost/date_time/local_time/local_time.hpp>
#include <boost/date_time/posix_time/posix_time.hpp>

constexpr const char *ISO8601FORMAT_IN_SECONDS = "%Y-%m-%d %H:%M:%S%F%ZP";
constexpr const char *ISO8601FORMAT_IN_MINUTES = "%Y-%m-%d %H:%M%F%ZP";
constexpr const char *ISO8601FORMAT_OUT = "%Y-%m-%dT%H:%M:%S%F%Q";
constexpr const char *RFC3339FORMAT = "%Y-%m-%dT%H:%M:%S%FZ";

class MachineTimeZone : public boost::local_time::custom_time_zone
{
	using base_type = boost::local_time::custom_time_zone;
	using time_duration_type = base_type::time_duration_type;

public:
	MachineTimeZone();

	/// @note This method is not precise; real offset may be several seconds off
	static boost::posix_time::time_duration getUtcOffset();

	static std::string getStdZoneAbbrev();

private:
	static std::once_flag s_offsetInitFlag;
	static std::once_flag s_abbrevInitFlag;
	static boost::posix_time::time_duration s_utcOffset;
	static std::string s_zoneAbbrev;
};

class DateTime
{
public:
	using TimePoint = std::chrono::system_clock::time_point;
	using Duration = std::chrono::system_clock::duration;
	using BoostDuration = boost::posix_time::time_duration;
	using TimeZonePtr = boost::local_time::time_zone_ptr;

	DateTime() = delete;
	DateTime(const DateTime &) = delete;
	DateTime &operator=(const DateTime &) = delete;
	DateTime(DateTime &&) = delete;
	DateTime &operator=(DateTime &&) = delete;

	/// @return Posix zone string (e.g., "+08:00:00") in format [%H:%M:%S]
	static std::string getLocalZoneUtcOffset();

	/// @param posixZone Posix zone string (e.g., "+08:00:00"). Empty uses local zone.
	/// @thread_safety Thread-safe
	static TimeZonePtr initOutputFormatPosixZone(const std::string &posixZone);

	/// @param strTime DateTime string (e.g., "2017-09-11 21:52:13+00:00" or "2017-09-11 21:52:13")
	/// @param posixTimeZone Optional timezone (e.g., "+07:00"). Empty uses local zone.
	/// @throws std::invalid_argument if parsing fails
	static TimePoint parseISO8601DateTime(const std::string &strTime, const std::string &posixTimeZone = "");

	static std::string formatISO8601Time(const TimePoint &time);

	/// @return Formatted date-time string, empty on error
	/// @see https://www.boost.org/doc/libs/1_69_0/doc/html/date_time/date_time_io.html#date_time.format_flags
	static std::string formatLocalTime(const TimePoint &time, const char *fmt = ISO8601FORMAT_OUT);

	/// @param time UTC time_point
	static std::string formatRFC3339Time(const TimePoint &time);

	/// @param strTime ISO8601 formatted string (e.g., "2020-10-11T19:50:00+08:00")
	/// @return Timezone portion (e.g., "+08:00"), empty if not found
	static std::string getISO8601TimeZone(const std::string &strTime) noexcept;

	/// @param time The time_point (interpreted as UTC)
	static BoostDuration pickDayTimeUtcDuration(const TimePoint &time) noexcept;

	/// @param strTime Time string in format [%H:%M:%S] or [%H:%M] or [%H]
	static BoostDuration parseDayTimeUtcDuration(const std::string &strTime);

	/// @return Reduced string with trailing ":00" removed from timezone
	static std::string reducePosixZone(const std::string &timeStr);

private:
	static TimeZonePtr getOutputPosixZone();

	static TimeZonePtr getLocalPosixZone();

	static std::mutex s_outputZoneMutex;
	static TimeZonePtr s_outputPosixZone;
	static std::once_flag s_localZoneInitFlag;
	static TimeZonePtr s_localPosixZone;
	static std::string s_localZoneOffset;
};

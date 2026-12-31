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

	/// Not precise; real offset may be several seconds off.
	/// Calculated once at first access and cached.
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

	/// Posix zone string (e.g., "+08:00:00").
	static std::string getLocalZoneUtcOffset();
	/// Resolve a Posix zone string; empty uses the local zone.
	static TimeZonePtr initOutputFormatPosixZone(const std::string &posixZone);
	/// Remove the trailing ":00" from a timezone offset.
	static std::string reducePosixZone(const std::string &timeStr);

	/// Parse an ISO8601 date-time; throws std::invalid_argument on failure.
	static TimePoint parseISO8601DateTime(const std::string &strTime, const std::string &posixTimeZone = "");
	/// Timezone portion of an ISO8601 string; empty if not found.
	static std::string getISO8601TimeZone(const std::string &strTime) noexcept;
	/// Parse a day-time string in [%H:%M:%S], [%H:%M] or [%H].
	static BoostDuration parseDayTimeUtcDuration(const std::string &strTime);

	static std::string formatISO8601Time(const TimePoint &time);
	/// Formatted date-time string, empty on error.
	static std::string formatLocalTime(const TimePoint &time, const char *fmt = ISO8601FORMAT_OUT);
	/// Format a UTC time as RFC3339.
	static std::string formatRFC3339Time(const TimePoint &time);

	/// Extract the UTC day-time duration from time.
	static BoostDuration pickDayTimeUtcDuration(const TimePoint &time) noexcept;

private:
	static TimeZonePtr getOutputPosixZone();
	static TimeZonePtr getLocalPosixZone();

	static std::mutex s_outputZoneMutex;
	static TimeZonePtr s_outputPosixZone;
	static std::once_flag s_localZoneInitFlag;
	static TimeZonePtr s_localPosixZone;
	static std::string s_localZoneOffset;
};

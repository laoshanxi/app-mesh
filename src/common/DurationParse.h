#pragma once

#include <string>

/// Durations in ISO8601 comes in two formats:
///     PnYnMnDTnHnMnS - P<date>T<time>
///     PnW - the week format
/// https://github.com/bretterer/iso_duration_converter
class DurationParse
{
public:
	/// @param duration : ISO8601 Duration, "PT8S","PT5M", "PT6M4S"
	/// @return total seconds; a negative numeric input returns negative seconds,
	///         callers validate the sign for their context
	static int parse(const std::string &duration);

	static std::string compose(int time, bool weekMode = false);

private:
	static int parsePart(const std::string &mode, const std::string &regexPart);
	static void composePart(const std::string &mode, int &totalTime, std::string &composedDuration);

	static int extractInt(const std::string &str);
};

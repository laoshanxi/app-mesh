#pragma once

#include <string>

/// Parse and compose ISO8601 durations (PnYnMnDTnHnMnS or PnW).
class DurationParse
{
public:
	/// @param duration ISO8601 duration, e.g. "PT8S", "PT5M", "PT6M4S"
	/// @return Total seconds; negative numeric input returns negative seconds; callers own the sign check.
	static int parse(const std::string &duration);

	static std::string compose(int time, bool weekMode = false);

private:
	static int extractInt(const std::string &str);
	static int parsePart(const std::string &mode, const std::string &regexPart);
	static void composePart(const std::string &mode, int &totalTime, std::string &composedDuration);
};

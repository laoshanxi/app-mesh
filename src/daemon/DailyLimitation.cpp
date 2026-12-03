// src/daemon/DailyLimitation.cpp
#include "DailyLimitation.h"
#include "../common/DateTime.h"
#include "../common/Utility.h"

DailyLimitation::DailyLimitation() {}

DailyLimitation::~DailyLimitation() {}

bool DailyLimitation::operator==(const std::shared_ptr<DailyLimitation> &obj) const
{
	if (obj == nullptr)
		return false;
	return (m_startTimeValue == obj->m_startTimeValue && m_endTimeValue == obj->m_endTimeValue);
}

void DailyLimitation::dump()
{
	const static char fname[] = "DailyLimitation::dump() ";

	LOG_DBG << fname << "m_startTime:" << m_startTimeValue;
	LOG_DBG << fname << "m_endTime:" << m_endTimeValue;
}

Json::Value DailyLimitation::AsJson() const
{
	Json::Value result = Json::Value(Json::objectValue);
	result[JSON_KEY_DAILY_LIMITATION_daily_start] = (m_startTimeValue.total_seconds());
	result[JSON_KEY_DAILY_LIMITATION_daily_end] = (m_endTimeValue.total_seconds());
	return result;
}

std::shared_ptr<DailyLimitation> DailyLimitation::FromJson(const Json::Value &jsonObj)
{
	std::shared_ptr<DailyLimitation> result;
	if (!jsonObj.isNull())
	{
		if (!(HAS_JSON_FIELD(jsonObj, JSON_KEY_DAILY_LIMITATION_daily_start) &&
			  HAS_JSON_FIELD(jsonObj, JSON_KEY_DAILY_LIMITATION_daily_end)))
		{
			throw std::invalid_argument("should both have daily_start and daily_end parameter");
		}
		const auto &startVal = jsonObj[JSON_KEY_DAILY_LIMITATION_daily_start];
		const auto &endVal = jsonObj[JSON_KEY_DAILY_LIMITATION_daily_end];
		if (!startVal.isInt64() || !endVal.isInt64() || startVal.asInt64() < 0 || endVal.asInt64() < 0)
		{
			throw std::invalid_argument("daily_start and daily_end must be non-negative integers");
		}
		result = std::make_shared<DailyLimitation>();
		// Existing clients send either UTC seconds-of-day or epoch seconds.
		constexpr int64_t secondsPerDay = 24 * 60 * 60;
		result->m_startTimeValue = boost::posix_time::seconds(startVal.asInt64() % secondsPerDay);
		result->m_endTimeValue = boost::posix_time::seconds(endVal.asInt64() % secondsPerDay);
	}
	return result;
}

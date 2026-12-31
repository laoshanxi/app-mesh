#include "ResourceLimitation.h"
#include "../common/Utility.h"
#include <cmath>
#include <stdexcept>

ResourceLimitation::ResourceLimitation()
	: m_memoryMb(0), m_memoryVirtMb(0), m_memoryVirtSpecified(false), m_cpuShares(0), m_cpuCores(0)
{
}

ResourceLimitation::~ResourceLimitation() {}

bool ResourceLimitation::operator==(const std::shared_ptr<ResourceLimitation> &obj) const
{
	if (obj == nullptr)
		return false;
	return (m_cpuShares == obj->m_cpuShares && m_memoryMb == obj->m_memoryMb && m_memoryVirtMb == obj->m_memoryVirtMb &&
			m_memoryVirtSpecified == obj->m_memoryVirtSpecified && m_cpuCores == obj->m_cpuCores && m_name == obj->m_name);
}

void ResourceLimitation::dump()
{
	const static char fname[] = "ResourceLimitation::dump() ";

	LOG_DBG << fname << "m_memoryMb:" << m_memoryMb;
	LOG_DBG << fname << "m_memoryVirtMb:" << m_memoryVirtMb;
	LOG_DBG << fname << "m_memoryVirtSpecified:" << m_memoryVirtSpecified;
	LOG_DBG << fname << "m_cpuShares:" << m_cpuShares;
	LOG_DBG << fname << "m_cpuCores:" << m_cpuCores;
}

Json::Value ResourceLimitation::AsJson()
{
	Json::Value result = Json::Value(Json::objectValue);

	result[JSON_KEY_RESOURCE_LIMITATION_memory_mb] = (m_memoryMb);
	if (m_memoryVirtSpecified)
		result[JSON_KEY_RESOURCE_LIMITATION_memory_virt_mb] = (m_memoryVirtMb);
	result[JSON_KEY_RESOURCE_LIMITATION_cpu_shares] = (m_cpuShares);
	if (m_cpuCores > 0)
		result[JSON_KEY_RESOURCE_LIMITATION_cpu] = (m_cpuCores);
	return result;
}

std::shared_ptr<ResourceLimitation> ResourceLimitation::FromJson(const Json::Value &jsonObj, const std::string &appName)
{
	std::shared_ptr<ResourceLimitation> result;
	if (!jsonObj.isNull())
	{
		// The application-level unknown-field check does not descend into nested objects;
		// reject unknown resource_limit keys here so a near-miss like "memory" fails loudly.
		for (const auto &key : jsonObj.getMemberNames())
		{
			if (key != JSON_KEY_RESOURCE_LIMITATION_memory_mb && key != JSON_KEY_RESOURCE_LIMITATION_memory_virt_mb &&
				key != JSON_KEY_RESOURCE_LIMITATION_cpu_shares && key != JSON_KEY_RESOURCE_LIMITATION_cpu)
				throw std::invalid_argument("unknown resource_limit field(s): " + key +
											"; see the Application schema in the REST API documentation");
		}
		result = std::make_shared<ResourceLimitation>();
		const auto isFractional = [&jsonObj](const std::string &key)
		{
			const Json::Value &value = jsonObj[key];
			return value.isNumeric() && value.isDouble() && value.asDouble() != std::floor(value.asDouble());
		};
		if (isFractional(JSON_KEY_RESOURCE_LIMITATION_memory_mb) || isFractional(JSON_KEY_RESOURCE_LIMITATION_memory_virt_mb) ||
			isFractional(JSON_KEY_RESOURCE_LIMITATION_cpu_shares))
			throw std::invalid_argument("resource limits memory_mb, memory_virt_mb and cpu_shares must be integers");
		result->m_memoryMb = GET_JSON_INT_VALUE(jsonObj, JSON_KEY_RESOURCE_LIMITATION_memory_mb);
		result->m_memoryVirtMb = GET_JSON_INT_VALUE(jsonObj, JSON_KEY_RESOURCE_LIMITATION_memory_virt_mb);
		result->m_memoryVirtSpecified = jsonObj.isMember(JSON_KEY_RESOURCE_LIMITATION_memory_virt_mb);
		result->m_cpuShares = GET_JSON_INT_VALUE(jsonObj, JSON_KEY_RESOURCE_LIMITATION_cpu_shares);
		if (HAS_JSON_FIELD(jsonObj, JSON_KEY_RESOURCE_LIMITATION_cpu) &&
			jsonObj[JSON_KEY_RESOURCE_LIMITATION_cpu].isNumeric())
			result->m_cpuCores = jsonObj[JSON_KEY_RESOURCE_LIMITATION_cpu].asDouble();
		result->m_name = appName;
		if (result->m_memoryMb < 0 || result->m_memoryVirtMb < 0 || result->m_cpuShares < 0)
			throw std::invalid_argument("resource limits cannot be negative");
		if (result->m_cpuShares > 0 && (result->m_cpuShares < 2 || result->m_cpuShares > 262144))
			throw std::invalid_argument("cpu_shares must be between 2 and 262144");
		if (result->m_cpuCores < 0 || result->m_cpuCores > 1024)
			throw std::invalid_argument("cpu (cores) must be between 0 and 1024");
		if (result->m_memoryVirtSpecified && (result->m_memoryMb <= 0 || result->m_memoryVirtMb < result->m_memoryMb))
			throw std::invalid_argument(
				"memory_virt_mb requires positive memory_mb and must be greater than or equal to it");
		if (0 == result->m_memoryMb && !result->m_memoryVirtSpecified && 0 == result->m_cpuShares && 0 == result->m_cpuCores)
		{
			return nullptr;
		}
	}
	return result;
}

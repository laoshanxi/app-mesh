#pragma once

#include <cstdint>
#include <mutex>
#include <string>

#include <json/json.h>

class AuthorizationStore;
class TenancyStore;

class ReplicationSnapshot
{
public:
	static constexpr std::int64_t VERSION = 2;
	static constexpr const char *ATOMIC_CAPABILITY = "authorization+tenancy-atomic-v2";

	static std::recursive_mutex &mutex();
	static Json::Value capture(const AuthorizationStore &authorization, const TenancyStore &tenancy);
	static bool apply(AuthorizationStore &authorization, TenancyStore &tenancy, const Json::Value &root);
	static Json::Value recoveredSection(const char *section);
	static std::string contentHash(const Json::Value &root);
};

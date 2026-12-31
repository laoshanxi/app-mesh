#include "Security.h"

#include <algorithm>
#include <cctype>

#include "../../common/Utility.h"
#include "../Configuration.h"
#include "AccessTokenStore.h"
#include "SecurityOidc.h"

std::shared_ptr<Security> Security::m_instance = nullptr;
std::recursive_mutex Security::m_mutex;

void Security::init()
{
	const static char fname[] = "Security::init() ";
	auto instance = std::make_shared<SecurityOidc>();
	instance->initialize();
	std::lock_guard guard(m_mutex);
	m_instance = std::move(instance);
	LOG_INF << fname << "OIDC authentication and App Mesh authorization initialized";
}

std::shared_ptr<Security> Security::instance()
{
	std::lock_guard guard(m_mutex);
	if (!m_instance)
		throw std::logic_error("Security accessed before initialization");
	return m_instance;
}

Principal Security::authenticateBearerAuthorization(const std::string &authorization)
{
	const auto value = Utility::stdStringTrim(authorization);
	if (value.size() > 8 * 1024)
		throw std::domain_error("Authorization header is too large");
	return instance()->authenticate(validatedBearerToken(value));
}

std::string Security::validatedBearerToken(const std::string &authorization)
{
	const auto token = Utility::bearerCredential(authorization);
	if (token.empty())
		throw std::domain_error("Authorization header must use the Bearer scheme");
	if (token.find_first_of(" \t\r\n") != std::string::npos)
		throw std::domain_error("Bearer token is empty or malformed");
	return token;
}

std::function<bool()> Security::accessTokenRevalidator(const std::string &authorization)
{
	const auto trimmed = Utility::stdStringTrim(authorization);
	if (trimmed.empty())
		return {};
	try
	{
		const auto bearer = validatedBearerToken(trimmed);
		if (!AccessTokenStore::isAccessToken(bearer))
			return {};
		return [bearer]()
		{
			try
			{
				instance()->authenticate(bearer);
				return true;
			}
			catch (...)
			{
				return false;
			}
		};
	}
	catch (...)
	{
		return {};
	}
}

void Security::requirePermission(const std::string &principalId, const std::string &permission)
{
	const static char fname[] = "Security::requirePermission() ";
	if (principalId.empty())
		throw std::domain_error("No authenticated principal is bound to the transport");
	const auto granted = instance()->permissions(principalId);
	if (!permission.empty() && granted.count(permission) == 0)
	{
		// Details stay in the log; the client-facing message must not leak ids or permission names.
		LOG_WAR << fname << "principal <" << principalId << "> lacks required permission <" << permission << ">";
		throw AuthorizationException("Permission denied");
	}
}

std::string Security::anonymousPrincipalId()
{
	return Configuration::instance()->anonymousRoles().empty() ? std::string{} : AuthorizationStore::anonymousPrincipalId();
}

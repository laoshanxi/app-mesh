#pragma once

#include <map>
#include <memory>
#include <string>

#include "../../common/JwtHelper.h"
#include "../../common/Utility.h"

class Application;
class DaemonContext;
class HttpRequest;

class RestBase
{
public:
	explicit RestBase(DaemonContext &context);
	virtual ~RestBase();

protected:
	/// Check permission for the request, returns the authenticated principal ID.
	std::string permissionCheck(const std::shared_ptr<HttpRequest> &message, const std::string &permission);
	std::string getBearerToken(const std::shared_ptr<HttpRequest> &message);
	void checkAppAccessPermission(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &app,
								  const std::string &action, const std::string &authenticatedPrincipal = "");

	DaemonContext &m_context;
};

#define REST_INFO_PRINT                                                                                                     \
	LOG_DBG << "Function: " << __FUNCTION__ << " Method: " << message->m_method << " URI: " << message->m_relative_uri      \
			<< " Remote: " << message->m_remote_address;

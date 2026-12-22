// src/daemon/rest/RestBase.h
#pragma once

#include <map>
#include <memory>
#include <string>

#include "../../common/JwtHelper.h"
#include "../../common/Utility.h"

class Application;
class DaemonContext;
class HttpRequest;

/// REST base class: Dex bearer extraction and permission checking shared by
/// the domain handlers. Dependencies come from the DaemonContext injected at
/// construction; stores and engines outside it are reached transitionally.
class RestBase
{
public:
	explicit RestBase(DaemonContext &context);
	virtual ~RestBase();

protected:
	/// Check permission for the request, returns the authenticated principal ID.
	std::string permissionCheck(const std::shared_ptr<HttpRequest> &message, const std::string &permission);
	/// Extract and normalize the Dex bearer token from the Authorization header.
	std::string getBearerToken(const std::shared_ptr<HttpRequest> &message);
	/// Resource-level application authorization through the AuthorizationEngine.
	void checkAppAccessPermission(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &app,
								  const std::string &action, const std::string &authenticatedPrincipal = "");

	DaemonContext &m_context;
};

#define REST_INFO_PRINT                                                                                                     \
	LOG_DBG << "Function: " << __FUNCTION__ << " Method: " << message->m_method << " URI: " << message->m_relative_uri      \
			<< " Remote: " << message->m_remote_address;

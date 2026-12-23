// src/daemon/rest/RestBase.h
#pragma once

#include <map>
#include <memory>

#include <boost/regex.hpp>

#include "../../common/JwtHelper.h"
#include "../../common/Utility.h"

class Application;
class HttpRequest;

/// REST base class: routing, Dex bearer extraction, and permission checking.
class RestBase
{
public:
    explicit RestBase();
    virtual ~RestBase();
protected:
    /// Dispatch REST request to specific functions
    virtual void handleRest(const std::shared_ptr<HttpRequest> &message, const std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> &restFunctions);
    /// Bind a REST path to a function (supports regex)
    void bindRestMethod(const web::http::method &method, const std::string &path, std::function<void(const std::shared_ptr<HttpRequest> &)> func);

public:
    void handle_get(const std::shared_ptr<HttpRequest> &message);
    void handle_put(const std::shared_ptr<HttpRequest> &message);
    void handle_post(const std::shared_ptr<HttpRequest> &message);
    void handle_patch(const std::shared_ptr<HttpRequest> &message);
    void handle_delete(const std::shared_ptr<HttpRequest> &message);
    void handle_options(const std::shared_ptr<HttpRequest> &message);
    void handle_head(const std::shared_ptr<HttpRequest> &message);

protected:
    /// Check permission for the request, returns the authenticated principal ID.
    std::string permissionCheck(const std::shared_ptr<HttpRequest> &message, const std::string &permission);
    /// Extract and normalize the Dex bearer token from the Authorization header.
    std::string getBearerToken(const std::shared_ptr<HttpRequest> &message);
    /// Resource-level application authorization through the AuthorizationEngine
    /// (namespace, owner, bindings, and legacy share bits in one decision).
    void checkAppAccessPermission(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &app,
                                  const std::string &action, const std::string &authenticatedPrincipal = "");

protected:
    // API functions
    std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> m_restGetFunctions;
    std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> m_restPutFunctions;
    std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> m_restPostFunctions;
    std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> m_restPatchFunctions;
    std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> m_restDelFunctions;
    // Route patterns compiled once at registration; the route tables are immutable after startup
    std::map<std::string, boost::regex> m_restRegexCache;
};

#define REST_INFO_PRINT                        \
    LOG_DBG                                    \
        << "Function: " << __FUNCTION__        \
        << " Method: " << message->m_method    \
        << " URI: " << message->m_relative_uri \
        << " Remote: " << message->m_remote_address;

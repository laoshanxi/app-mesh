// src/daemon/rest/handler/FileHandler.h
#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

// Route templates registered by FileHandler: the file is addressed by the
// X-File-Path header and the method selects the operation.
constexpr auto REST_PATH_FILE_DOWNLOAD = "/appmesh/files";
constexpr auto REST_PATH_FILE_UPLOAD = "/appmesh/files";
constexpr auto REST_PATH_FILE_DELETE = "/appmesh/files";
// Signed one-time upload: the issue route mints an HMAC-signed ticket (bound to
// path, overwrite, principal, jti; short TTL, single-use) that the redeem route
// accepts in lieu of the bearer.
constexpr auto REST_PATH_FILE_UPLOAD_URL = "/appmesh/files/upload-url";
constexpr auto REST_PATH_FILE_REDEEM = "/appmesh/files/redeem";

/// File management routes (TCP/WSS/forwarded face; the plain-HTTP listener
/// streams these natively in the Drogon adaptor). The file is addressed by the
/// X-File-Path header and the method selects the operation. Each route's
/// file-* permission is enforced by the router.
class FileHandler : public RestBase
{
public:
	explicit FileHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

private:
	void apiFileDownload(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFileUpload(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFileDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	/// Issue a single-use signed upload ticket for the requested target path.
	void apiFileUploadUrl(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	/// Redeem the ticket in lieu of the bearer, then run the plain upload flow.
	void apiFileRedeem(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
};

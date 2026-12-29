#pragma once

#include <memory>

#include "../RestBase.h"
#include "../RestRouter.h"

constexpr auto REST_PATH_FILE_DOWNLOAD = "/appmesh/files";
constexpr auto REST_PATH_FILE_UPLOAD = "/appmesh/files";
constexpr auto REST_PATH_FILE_DELETE = "/appmesh/files";
// Signed upload: issue mints an HMAC-signed short-TTL ticket (path, overwrite, principal, jti); redeem uses it, no bearer.
constexpr auto REST_PATH_FILE_UPLOAD_URL = "/appmesh/files/upload-url";
constexpr auto REST_PATH_FILE_REDEEM = "/appmesh/files/redeem";

class FileHandler : public RestBase
{
public:
	explicit FileHandler(DaemonContext &context);

	void registerRoutes(RestRouter &router);

private:
	void apiFileDownload(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFileUpload(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFileUploadUrl(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFileRedeem(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
	void apiFileDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params);
};

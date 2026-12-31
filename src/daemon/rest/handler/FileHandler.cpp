#include "FileHandler.h"

#include "../../DaemonContext.h"

#include <filesystem>
#include <optional>

#include "../../../common/Utility.h"
#include "../../Configuration.h"
#include "../UploadTicket.h"
#include "../http/FileUpload.h"
#include "../http/HttpRequest.h"

namespace
{
	// Shared path gate for both file endpoints; the jail and the daemon-tree
	// exclusion live in Utility::validateFilePath so every transport applies them.
	bool rejectFilePath(const std::shared_ptr<HttpRequest> &message, const std::string &file,
						const std::shared_ptr<Configuration> &config, const std::string &principalWorkspaceDir)
	{
		if (!Utility::validateFilePath(file, config->getFileAllowedBaseDir(), principalWorkspaceDir))
		{
			message->reply(web::http::status_codes::Forbidden,
						   Utility::text2json(Utility::filePathNotAllowedMessage(config->getFileAllowedBaseDir(),
																				 principalWorkspaceDir)));
			return true;
		}
		return false;
	}

	// X-File-Path prologue answering 400 only (missing header, too long); the jail check stays
	// separate because a redeeming ticket scopes it to the ticket's principal, not the bearer's.
	std::optional<std::string> requiredFilePathHeader(const std::shared_ptr<HttpRequest> &message)
	{
		if (!message->m_headers.contains(HTTP_HEADER_KEY_file_path))
		{
			message->reply(web::http::status_codes::BadRequest, Utility::text2json("header 'X-File-Path' not found"));
			return std::nullopt;
		}
		const auto file = Utility::decodeHeaderFilePath(message->m_headers.get(HTTP_HEADER_KEY_file_path));
		if (!FileUploadInfo::isPathLengthValid(file))
		{
			message->reply(web::http::status_codes::BadRequest, Utility::text2json("File path or filename is too long"));
			return std::nullopt;
		}
		return file;
	}

	// Shared X-File-Path prologue of the file endpoints: replies (400/403) and returns
	// empty when the header is missing or the path fails the jail.
	std::optional<std::string> requiredFilePath(const std::shared_ptr<HttpRequest> &message,
												const std::shared_ptr<Configuration> &config,
												const std::string &principalWorkspaceDir)
	{
		const auto file = requiredFilePathHeader(message);
		if (!file || rejectFilePath(message, *file, config, principalWorkspaceDir))
			return std::nullopt;
		return file;
	}
}

FileHandler::FileHandler(DaemonContext &context) : RestBase(context) {}

void FileHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::GET, REST_PATH_FILE_DOWNLOAD, PERMISSION_KEY_file_download,
					std::bind(&FileHandler::apiFileDownload, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_FILE_UPLOAD, PERMISSION_KEY_file_upload,
					std::bind(&FileHandler::apiFileUpload, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_FILE_DELETE, PERMISSION_KEY_file_delete,
					std::bind(&FileHandler::apiFileDelete, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_FILE_UPLOAD_URL, PERMISSION_KEY_file_upload,
					std::bind(&FileHandler::apiFileUploadUrl, this, _1, _2));
	// The redeem route declares no permission: the upload ticket itself is the
	// credential, validated by the handler in lieu of the bearer.
	router.addRoute(web::http::methods::POST, REST_PATH_FILE_REDEEM, "",
					std::bind(&FileHandler::apiFileRedeem, this, _1, _2));
}

void FileHandler::apiFileDownload(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "FileHandler::apiFileDownload() ";

	// The caller's own principal workspace is the only workspaces/ subtree the jail opens for it.
	const auto jailWorkspace = Utility::principalWorkspaceDir(permissionCheck(message, ""));
	const auto filePath = requiredFilePath(message, m_context.configuration(), jailWorkspace);
	if (!filePath)
		return;
	const auto &file = *filePath;

	// Directory (any existing non-regular file) answers 400 first: isFileExist()
	// excludes directories, so testing it first would drop directories into 404.
	std::error_code statEc;
	if (std::filesystem::exists(file, statEc) && !std::filesystem::is_regular_file(file, statEc))
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("Path is not a regular file"));
		return;
	}
	if (!Utility::isFileExist(file))
	{
		message->reply(web::http::status_codes::NotFound, Utility::text2json("file not found"));
		return;
	}

	LOG_DBG << fname << "Downloading file <" << file << ">";

	auto headers = Utility::fileAttributeHeaders(file);
	auto body = HttpRequest::emptyJsonMessage();
	if (message->m_headers.get(HTTP_HEADER_KEY_X_Recv_File_Socket) == "true")
	{
		LOG_DBG << fname << "Download file from socket";
		headers[HTTP_HEADER_KEY_X_Recv_File_Socket] = Utility::encode64(file);
		// Daemon-set reply header: the TCP face re-runs the jail with this scope before streaming.
		headers[HTTP_HEADER_KEY_file_jail_workspace] = Utility::encode64(jailWorkspace);
		body = Utility::text2json("Please recieve file from socket");
		message->reply(web::http::status_codes::OK, body, headers);
		return;
	}

	if (0 == message->m_headers.count(HTTP_HEADER_KEY_APPMESH_FORWARDED))
	{
		message->reply(web::http::status_codes::OK, body, headers);
		return;
	}
	// A forwarded request has no socket to stream on: the file content is the
	// response body (bounded; larger files need a streaming surface).
	// Open-then-verify: the fd pins the inode that passed the jail check, so the body can only
	// come from the validated file, never a swapped symlink component.
	std::string resolvedPath;
	bool jailRejected = false;
	const int fd = Utility::openFileWithinJail(file, false, m_context.configuration()->getFileAllowedBaseDir(),
											   jailWorkspace, resolvedPath, &jailRejected);
	if (fd < 0)
	{
		if (jailRejected)
		{
			LOG_ERR << fname << "Resolved file path is not allowed | FilePath=" << file;
			message->reply(web::http::status_codes::Forbidden,
						   Utility::text2json(Utility::filePathNotAllowedMessage(
							   m_context.configuration()->getFileAllowedBaseDir(), jailWorkspace)));
			return;
		}
		message->reply(web::http::status_codes::InternalError, Utility::text2json("failed to read file"));
		return;
	}
	std::vector<std::uint8_t> content;
	{
		// attach(fd), not the fd ctor: its good()==false would be misread as a read
		// failure below; attach() takes ownership of the descriptor.
		FdFileStream input;
		input.attach(fd);
		char buf[64 * 1024];
		for (;;)
		{
			const auto n = input.read(buf, sizeof(buf));
			if (n <= 0)
				break;
			content.insert(content.end(), buf, buf + n);
			if (content.size() > MAX_HTTP_BODY_SIZE)
			{
				message->reply(web::http::status_codes::RequestEntityTooLarge,
							   Utility::text2json("file is too large for the buffered download surface"));
				return;
			}
		}
		if (!input.good())
		{
			message->reply(web::http::status_codes::InternalError, Utility::text2json("failed to read file"));
			return;
		}
	}
	message->reply(message->m_relative_uri, message->m_uuid, content, headers, web::http::status_codes::OK,
				   web::http::mime_types::application_octetstream);
}

void FileHandler::apiFileUpload(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	apiFileUploadAs(message, permissionCheck(message, ""));
}

void FileHandler::apiFileUploadAs(const std::shared_ptr<HttpRequest> &message, const std::string &principalId)
{
	const static char fname[] = "FileHandler::apiFileUpload() ";
	// The ticket redeem flow passes the ticket's principal; the jail opens only that workspace.
	const auto jailWorkspace = Utility::principalWorkspaceDir(principalId);
	const auto filePath = requiredFilePath(message, m_context.configuration(), jailWorkspace);
	if (!filePath)
		return;
	const auto &file = *filePath;

	// Reject before any byte lands: an invalid mode must not yield a committed
	// upload whose permissions were silently skipped.
	const auto fileMode = message->m_headers.get(HTTP_HEADER_KEY_file_mode);
	if (!fileMode.empty() && !Utility::parseFilePermission(fileMode))
	{
		message->reply(web::http::status_codes::BadRequest,
					   Utility::text2json("Invalid X-File-Mode: use decimal permission bits 0-511 (493 for 0755); "
										  "octal text such as 755 is rejected"));
		return;
	}

	std::error_code pathEc;
	// A symlink leaf would answer a misleading 409 or silently swap the link target.
	if (std::filesystem::is_symlink(file, pathEc))
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("Symlinks not allowed"));
		return;
	}
	if (std::filesystem::is_directory(file, pathEc))
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("destination is a directory"));
		return;
	}

	const auto overwrite = message->m_headers.get(HTTP_HEADER_KEY_file_overwrite) == "true";
	if (!overwrite && Utility::isFileExist(file))
	{
		message->reply(web::http::status_codes::Conflict, Utility::text2json("file already exist"));
		return;
	}

	LOG_DBG << fname << "Uploading file <" << file << ">";

	std::map<std::string, std::string> headers;
	auto body = HttpRequest::emptyJsonMessage();
	if (message->m_headers.get(HTTP_HEADER_KEY_X_Send_File_Socket) == "true")
	{
		LOG_DBG << fname << "Upload file from socket";
		headers[HTTP_HEADER_KEY_X_Send_File_Socket] = Utility::encode64(file);
		// Daemon-set reply header: the TCP face re-runs the jail with this scope before arming.
		headers[HTTP_HEADER_KEY_file_jail_workspace] = Utility::encode64(jailWorkspace);
		if (message->m_headers.get("X-File-Upload-Ack") == "true")
			headers["X-File-Upload-Ack"] = "true";
		body = Utility::text2json("Please send file from socket");
		message->reply(web::http::status_codes::OK, body, headers);
	}
	else if (message->m_body && !message->m_body->empty())
	{
		// The payload rides in the request body (a forwarded or envelope upload);
		// the socket arm above is the agent/TCP-SDK streaming path.
		if (message->m_body->size() > MAX_UPLOAD_SIZE)
			throw std::invalid_argument("upload exceeds the size limit");
		const auto tempPath = FileUploadInfo::makeTempPath(file);
		if (!FileUploadInfo::isPathLengthValid(tempPath))
		{
			message->reply(web::http::status_codes::BadRequest, Utility::text2json("File path or filename is too long"));
			return;
		}
		FileUploadInfo upload(file, tempPath, message->m_headers, overwrite,
							  m_context.configuration()->getFileAllowedBaseDir(), jailWorkspace);
		if (upload.m_rejected)
		{
			// The fd check saw the resolved temp location leave the jail: a
			// component was swapped between validation and open.
			LOG_ERR << fname << "Resolved upload path is not allowed | FilePath=" << file;
			message->reply(web::http::status_codes::Forbidden,
						   Utility::text2json(Utility::filePathNotAllowedMessage(
							   m_context.configuration()->getFileAllowedBaseDir(), jailWorkspace)));
			return;
		}
		if (!upload.m_file.is_open())
			throw std::runtime_error("failed to create the upload file");
		upload.m_file.write(reinterpret_cast<const char *>(message->m_body->data()),
							static_cast<std::streamsize>(message->m_body->size()));
		const auto commitResult = upload.commit();
		if (!upload.m_file.good() || commitResult == FileUploadInfo::CommitResult::Failed)
			throw std::runtime_error("failed to write the upload file");
		if (commitResult == FileUploadInfo::CommitResult::AlreadyExists)
		{
			// A concurrent upload won the non-overwrite race after the precheck.
			message->reply(web::http::status_codes::Conflict, Utility::text2json("file already exist"));
			return;
		}
		Utility::applyFilePermission(file, message->m_headers, upload.fd());
		LOG_INF << fname << "File uploaded successfully: " << file << " (" << message->m_body->size() << " bytes)";
		Json::Value respJson;
		respJson["status"] = "success";
		respJson["file"] = std::filesystem::path(file).filename().string();
		respJson["size"] = static_cast<Json::UInt64>(message->m_body->size());
		message->reply(web::http::status_codes::OK, respJson);
		return;
	}
	else
	{
		message->reply(web::http::status_codes::OK, body, headers);
	}
}

void FileHandler::apiFileUploadUrl(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "FileHandler::apiFileUploadUrl() ";
	// The router already enforced file-upload; this resolves the principal the
	// ticket binds to (re-authentication is idempotent).
	const auto principalId = permissionCheck(message, "");

	if (!message->m_body || message->m_body->empty())
		throw std::invalid_argument("request body is required");
	const auto request = message->extractJsonObject();
	// No trimming: the ticket must bind the exact path string the redeem request
	// will carry (leading/trailing spaces are legal in POSIX names).
	if (!request.isMember("file_path") || !request["file_path"].isString())
		throw std::invalid_argument("file_path must be a non-empty string");
	const auto file = request["file_path"].asString();
	if (file.empty())
		throw std::invalid_argument("file_path must be a non-empty string");
	if (!FileUploadInfo::isPathLengthValid(file))
		throw std::invalid_argument("File path or filename is too long");
	// Issue-time jail check, scoped to the issuer's own workspace; the redeem endpoint re-runs the
	// full path gate with the same principal.
	if (rejectFilePath(message, file, m_context.configuration(), Utility::principalWorkspaceDir(principalId)))
		return;

	bool overwrite = false;
	if (request.isMember("overwrite"))
	{
		if (!request["overwrite"].isBool())
			throw std::invalid_argument("overwrite must be a boolean");
		overwrite = request["overwrite"].asBool();
	}
	std::int64_t ttlSeconds = 120;
	if (request.isMember("expires_in"))
	{
		if (!request["expires_in"].isIntegral())
			throw std::invalid_argument("expires_in must be an integer number of seconds");
		ttlSeconds = request["expires_in"].asInt64();
	}

	const auto issued = UploadTicket::instance().issue(file, overwrite, principalId, ttlSeconds);
	const auto &[ticket, claims] = issued;
	LOG_INF << fname << "Issued single-use upload ticket for <" << file << "> to <" << principalId << "> (ttl " << ttlSeconds
			<< "s)";

	Json::Value headers(Json::objectValue);
	headers[HTTP_HEADER_KEY_file_path] = Utility::encodeURIComponent(file);
	if (overwrite)
		headers[HTTP_HEADER_KEY_file_overwrite] = "true";
	headers[UPLOAD_TICKET_HTTP_HEADER] = ticket;

	Json::Value response;
	response["upload_url"] = REST_PATH_FILE_REDEEM;
	response["method"] = "POST";
	response["headers"] = headers;
	response["expires_at"] = claims.expiresAt;
	// A ticket is a credential: shown exactly once, never cacheable.
	message->reply(web::http::status_codes::OK, response, {{"Cache-Control", "no-store"}});
}

void FileHandler::apiFileRedeem(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "FileHandler::apiFileRedeem() ";
	const auto filePath = requiredFilePathHeader(message);
	if (!filePath)
		return;
	// A bad, expired, mismatched or replayed ticket is an authentication
	// failure: std::domain_error maps to 401 in the router dispatch.
	const auto overwrite = message->m_headers.get(HTTP_HEADER_KEY_file_overwrite) == "true";
	const auto claims =
		UploadTicket::instance().redeem(message->m_headers.get(UPLOAD_TICKET_HTTP_HEADER), *filePath, overwrite);
	LOG_INF << fname << "Redeemed single-use upload ticket <" << claims.jti << "> issued to <" << claims.principalId
			<< "> for <" << *filePath << ">";
	// Same upload surface as the bearer flow, but the ticket's principal scopes the jail below:
	// the mode, symlink, overwrite and jail gates all re-run against the request itself.
	apiFileUploadAs(message, claims.principalId);
}

void FileHandler::apiFileDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "FileHandler::apiFileDelete() ";
	const auto jailWorkspace = Utility::principalWorkspaceDir(permissionCheck(message, ""));
	const auto filePath = requiredFilePath(message, m_context.configuration(), jailWorkspace);
	if (!filePath)
		return;
	const auto &file = *filePath;

	// Pin-then-verify delete: unlinkat targets the dirfd-pinned parent re-verified
	// against the jail, so a symlink swap cannot steer the delete outside the jail.
	std::string resolvedPath;
	switch (Utility::unlinkFileWithinJail(file, m_context.configuration()->getFileAllowedBaseDir(), jailWorkspace,
										  resolvedPath))
	{
	case Utility::JailUnlinkStatus::Removed:
		break;
	case Utility::JailUnlinkStatus::Rejected:
		message->reply(web::http::status_codes::Forbidden,
					   Utility::text2json(Utility::filePathNotAllowedMessage(
						   m_context.configuration()->getFileAllowedBaseDir(), jailWorkspace)));
		return;
	case Utility::JailUnlinkStatus::NotFound:
		// Missing leaf or a (never-deletable) directory; a symlink leaf lands in Rejected.
		message->reply(web::http::status_codes::NotFound, Utility::text2json("file not found"));
		return;
	case Utility::JailUnlinkStatus::Failed:
	default:
		message->reply(web::http::status_codes::InternalError, Utility::text2json("failed to remove the file"));
		return;
	}
	LOG_INF << fname << "File deleted: " << (resolvedPath.empty() ? file : resolvedPath);
	message->reply(web::http::status_codes::OK, Utility::text2json("success"));
}

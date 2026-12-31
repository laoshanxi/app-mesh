#include "FileTransferHandler.h"

#include <utility>

#include "../../../../common/StreamLogger.h"
#include "../../../../common/Utility.h"
#include "../../../../common/json.h"
#include "../../../Configuration.h"
#include "../../event/Data.h"
#include "FrameCodec.h"

namespace
{
	constexpr auto HTTP_HEADER_KEY_X_File_Upload_Ack = "X-File-Upload-Ack";
}

bool FileTransferHandler::onFrameReceived(const std::string &data, int clientId)
{
	if (m_uploadDraining)
	{
		if (data.empty())
			m_uploadDraining = false;
		return true;
	}
	if (m_pendingUpload)
	{
		recvNextUploadChunk(data, clientId);
		return true;
	}
	return false;
}

void FileTransferHandler::prepareTransfer(Response &resp, int clientId, const std::string &requestMethod,
										  FrameSender ackSender)
{
	const static char fname[] = "FileTransferHandler::prepareTransfer() ";

	// The socket arm's jail scope rides a daemon-set reply header (FileHandler); absent or undecodable
	// leaves the workspaces/ subtree closed, so an unknown scope can only ever fail closed.
	const auto workspaceHeader = resp.headers.find(HTTP_HEADER_KEY_file_jail_workspace);
	auto jailWorkspace =
		workspaceHeader == resp.headers.end() ? std::string() : Utility::decode64(workspaceHeader->second);
	// The header is daemon-set; still keep the scope inside the workspaces root so misuse cannot widen it.
	const auto workspacesRoot = (fs::path(Utility::getWorkDir()) / APPMESH_WORKSPACES_DIR).string();
	if (!Utility::startWith(jailWorkspace, workspacesRoot + std::string(1, fs::path::preferred_separator)))
		jailWorkspace.clear();

	// One transfer per connection: after an arm the wire carries raw frames, so a second arm while one
	// is pending would cross-wire the state. Refuse it; the existing transfer continues undisturbed.
	if (m_pendingUpload || m_uploadDraining || m_pendingDownload)
	{
		auto msg = JSON::dump(Utility::text2json("A file transfer is already active on this connection"));
		resp.http_status = web::http::status_codes::Conflict;
		resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
		resp.headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
		resp.headers.erase(HTTP_HEADER_KEY_X_Recv_File_Socket);
		LOG_ERR << fname << "Refused a second concurrent transfer | ClientID=" << clientId;
		return;
	}

	if (resp.http_status == web::http::status_codes::OK && resp.request_uri == REST_PATH_FILES &&
		requestMethod == web::http::methods::POST && !resp.body.empty() &&
		resp.headers.count(HTTP_HEADER_KEY_X_Send_File_Socket))
	{
		// Defense-in-depth: re-validate with the shared helpers (RestHandler already validated).
		const auto fileName = Utility::decode64(resp.headers.find(HTTP_HEADER_KEY_X_Send_File_Socket)->second);
		if (!FileUploadInfo::isPathLengthValid(fileName))
		{
			auto msg = JSON::dump(Utility::text2json("File path or filename is too long"));
			resp.http_status = web::http::status_codes::BadRequest;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp.headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
			LOG_ERR << fname << "File path too long in upload | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		if (!Utility::validateFilePath(fileName, Configuration::instance()->getFileAllowedBaseDir(), jailWorkspace))
		{
			auto msg = JSON::dump(Utility::text2json(Utility::filePathNotAllowedMessage(
				Configuration::instance()->getFileAllowedBaseDir(), jailWorkspace)));
			resp.http_status = web::http::status_codes::Forbidden;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Path traversal detected in upload | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}

		// Same leaf rule as the drogon face: a symlink leaf answers a misleading 409 or silently swaps the link.
		std::error_code linkEc;
		if (fs::is_symlink(fs::path(fileName), linkEc))
		{
			auto msg = JSON::dump(Utility::text2json("Symlinks not allowed"));
			resp.http_status = web::http::status_codes::BadRequest;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Upload target is a symlink | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}

		// Temp file lives in the destination's directory so the commit stays on the same filesystem.
		const auto tempName = FileUploadInfo::makeTempPath(fileName);
		if (!FileUploadInfo::isPathLengthValid(tempName))
		{
			auto msg = JSON::dump(Utility::text2json("File path or filename is too long"));
			resp.http_status = web::http::status_codes::BadRequest;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp.headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
			LOG_ERR << fname << "Temp upload path too long | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		// Same strict X-File-Mode contract as the REST faces: the REST route validated it already, this re-checks forwarded envelopes.
		const auto fileMode = resp.file_upload_request_headers.get(HTTP_HEADER_KEY_file_mode);
		if (!fileMode.empty() && !Utility::parseFilePermission(fileMode))
		{
			auto msg = JSON::dump(Utility::text2json("Invalid X-File-Mode: use decimal permission bits 0-511 "
													 "(493 for 0755); octal text such as 755 is rejected"));
			resp.http_status = web::http::status_codes::BadRequest;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp.headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
			LOG_ERR << fname << "Invalid X-File-Mode in upload | ClientID=" << clientId;
			return;
		}

		const auto overwrite = resp.file_upload_request_headers.count(HTTP_HEADER_KEY_file_overwrite) != 0 &&
							   resp.file_upload_request_headers.find(HTTP_HEADER_KEY_file_overwrite)->second == "true";
		auto uploadInfo = std::make_unique<FileUploadInfo>(fileName, tempName, resp.file_upload_request_headers, overwrite,
														   Configuration::instance()->getFileAllowedBaseDir(),
														   jailWorkspace);
		if (uploadInfo->m_rejected)
		{
			// The fd check saw the resolved temp location leave the jail: a component was swapped between validation and open.
			auto msg = JSON::dump(Utility::text2json(Utility::filePathNotAllowedMessage(
				Configuration::instance()->getFileAllowedBaseDir(), jailWorkspace)));
			resp.http_status = web::http::status_codes::Forbidden;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Path traversal detected in upload | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		if (!uploadInfo->m_file.is_open())
		{
			auto msg = JSON::dump(Utility::text2json("Failed open file"));
			resp.http_status = web::http::status_codes::InternalError;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Upload file creation failed | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		m_pendingUpload = std::move(uploadInfo);
		m_uploadDraining = false;
		m_uploadAck = resp.file_upload_request_headers.get(HTTP_HEADER_KEY_X_File_Upload_Ack) == "true";
		m_uploadUuid = m_uploadAck ? resp.uuid : std::string();
		m_uploadAckSender = m_uploadAck ? std::move(ackSender) : nullptr;
		LOG_INF << fname << "Upload file transfer initiated | ClientID=" << clientId << " | FilePath=" << fileName;
	}

	else if (resp.http_status == web::http::status_codes::OK && resp.request_uri == REST_PATH_FILES &&
			 requestMethod == web::http::methods::GET && !resp.body.empty() &&
			 resp.headers.count(HTTP_HEADER_KEY_X_Recv_File_Socket))
	{
		const auto fileName = Utility::decode64(resp.headers.find(HTTP_HEADER_KEY_X_Recv_File_Socket)->second);
		if (!FileUploadInfo::isPathLengthValid(fileName))
		{
			auto msg = JSON::dump(Utility::text2json("File path or filename is too long"));
			resp.http_status = web::http::status_codes::BadRequest;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp.headers.erase(HTTP_HEADER_KEY_X_Recv_File_Socket);
			LOG_ERR << fname << "File path too long in download | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		if (!Utility::validateFilePath(fileName, Configuration::instance()->getFileAllowedBaseDir(), jailWorkspace))
		{
			auto msg = JSON::dump(Utility::text2json(Utility::filePathNotAllowedMessage(
				Configuration::instance()->getFileAllowedBaseDir(), jailWorkspace)));
			resp.http_status = web::http::status_codes::Forbidden;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Path traversal detected in download | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}

		// Open-then-verify: the fd serves exactly the file whose resolved location passed the jail
		// check, so a post-validation symlink swap cannot exfiltrate.
		std::string resolvedPath;
		bool jailRejected = false;
		const int fd = Utility::openFileWithinJail(fileName, false, Configuration::instance()->getFileAllowedBaseDir(),
												   jailWorkspace, resolvedPath, &jailRejected);
		if (fd < 0)
		{
			if (jailRejected)
			{
				auto msg = JSON::dump(Utility::text2json(Utility::filePathNotAllowedMessage(
					Configuration::instance()->getFileAllowedBaseDir(), jailWorkspace)));
				resp.http_status = web::http::status_codes::Forbidden;
				resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
				LOG_ERR << fname << "Path traversal detected in download | ClientID=" << clientId
						<< " | FilePath=" << fileName;
				return;
			}
			auto msg = JSON::dump(Utility::text2json("Failed to open file for reading"));
			resp.http_status = web::http::status_codes::InternalError;
			resp.body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Download file access failed | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		m_pendingDownload = std::make_unique<FdFileStream>(fd);
		LOG_INF << fname << "Download file transfer initiated | ClientID=" << clientId << " | FilePath=" << fileName;
	}
}

void FileTransferHandler::startDownload(const trantor::TcpConnectionPtr &conn, int clientId)
{
	const static char fname[] = "FileTransferHandler::startDownload() ";

	if (!m_pendingDownload)
		return;

	// Generator node: refilled as the socket drains (backpressure), each chunk framed with its own
	// header; a zero-length body frame ends the transfer.
	std::shared_ptr<FdFileStream> stream = std::move(m_pendingDownload);
	auto terminatorSent = std::make_shared<bool>(false);
	conn->sendStream(
		[stream = std::move(stream), terminatorSent = std::move(terminatorSent)](char *buf, std::size_t size) -> std::size_t
		{
			if (buf == nullptr || !stream)
				return 0; // nullptr buf = the node releasing us
			if (*terminatorSent)
				return 0;
			if (size <= TCP_MESSAGE_HEADER_LENGTH)
			{
				LOG_ERR << "FileTransferHandler::startDownload() stream buffer too small: " << size;
				return 0;
			}

			const auto payloadCapacity = size - TCP_MESSAGE_HEADER_LENGTH;
			stream->read(buf + TCP_MESSAGE_HEADER_LENGTH, static_cast<std::streamsize>(payloadCapacity));
			const auto readSize = static_cast<std::size_t>(stream->gcount());

			// Header plus payload; a zero-length body ends the transfer. A read error also ends it,
			// but is only logged daemon-side (the frame protocol has no error marker).
			tcpframe::writeHeader(buf, readSize);
			if (readSize == 0)
			{
				// A clean EOF is not a failure; only an errored short read ends the transfer without its data.
				if (!stream->good() && !stream->eof())
					LOG_ERR << "FileTransferHandler::startDownload() read error (errno=" << errno
							<< ") ended the download stream early";
				*terminatorSent = true;
			}
			return TCP_MESSAGE_HEADER_LENGTH + readSize;
		});

	LOG_INF << fname << "Download stream armed | ClientID=" << clientId;
}

void FileTransferHandler::recvNextUploadChunk(const std::string &data, int clientId)
{
	const static char fname[] = "FileTransferHandler::recvNextUploadChunk() ";

	if (!m_pendingUpload)
		return;

	if (!data.empty())
	{
		if (data.size() > MAX_UPLOAD_SIZE - m_pendingUpload->m_bytesWritten)
		{
			LOG_ERR << fname << "Upload exceeds size limit | ClientID=" << clientId
					<< " | FilePath=" << m_pendingUpload->m_filePath;
			m_pendingUpload.reset();
			m_uploadDraining = true;
			sendUploadAck(web::http::status_codes::RequestEntityTooLarge, "Upload exceeds size limit");
			return;
		}
		m_pendingUpload->m_bytesWritten += data.size();
		m_pendingUpload->m_file.write(data.data(), static_cast<std::streamsize>(data.size()));
		if (!m_pendingUpload->m_file.good())
		{
			LOG_ERR << fname << "File write operation failed during upload | ClientID=" << clientId
					<< " | FilePath=" << m_pendingUpload->m_filePath;
			m_pendingUpload.reset();
			m_uploadDraining = true;
			sendUploadAck(web::http::status_codes::InternalError, "File write error");
		}
	}
	else
	{
		const auto dst = m_pendingUpload->m_filePath;
		const auto result = m_pendingUpload->commit();
		if (result == FileUploadInfo::CommitResult::Committed)
		{
			Utility::applyFilePermission(dst, m_pendingUpload->m_requestHeaders, m_pendingUpload->fd());
			LOG_INF << fname << "File upload completed successfully | ClientID=" << clientId << " | Destination=" << dst;
			m_pendingUpload.reset();
			sendUploadAck(web::http::status_codes::OK, "Success");
		}
		else if (result == FileUploadInfo::CommitResult::AlreadyExists)
		{
			LOG_WAR << fname << "Concurrent upload already created the destination | ClientID=" << clientId
					<< " | Destination=" << dst;
			m_pendingUpload.reset();
			sendUploadAck(web::http::status_codes::Conflict, "File already exists");
		}
		else
		{
			LOG_ERR << fname << "Failed to commit uploaded file | ClientID=" << clientId << " | Destination=" << dst;
			m_pendingUpload.reset();
			sendUploadAck(web::http::status_codes::InternalError, "Failed to commit uploaded file");
		}
	}
}

void FileTransferHandler::sendUploadAck(web::http::status_code status, const std::string &reason)
{
	if (!m_uploadAck || !m_uploadAckSender)
		return;
	m_uploadAck = false;
	auto sender = std::exchange(m_uploadAckSender, nullptr);
	const auto uuid = std::exchange(m_uploadUuid, {});

	Response ack;
	ack.uuid = uuid;
	ack.request_uri = REST_PATH_FILES;
	ack.http_status = status;
	ack.body_msg_type = web::http::mime_types::application_json;
	ack.headers[web::http::header_names::content_type] = web::http::mime_types::application_json;
	const auto msg = JSON::dump(Utility::text2json(reason));
	ack.body.assign(msg.begin(), msg.end());
	sender(ack.serialize());
}

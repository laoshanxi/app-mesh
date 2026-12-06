// src/daemon/rest/FileTransferHandler.cpp
#include "FileTransferHandler.h"
#include "Data.h"
#include "SocketStream.h"
#include "../Configuration.h"

namespace
{
	constexpr auto HTTP_HEADER_KEY_X_File_Upload_Ack = "X-File-Upload-Ack";
}

bool FileTransferHandler::onDataReceived(std::vector<std::uint8_t> &data, int clientId, const FrameSender &ackSender)
{
	if (m_pendingUpload)
	{
		recvNextUploadChunk(data, clientId, ackSender);
		return true;
	}
	return false;
}

void FileTransferHandler::onDataSent(SocketStream &stream, int clientId)
{
	if (m_pendingDownload)
	{
		sendNextDownloadChunk(stream, clientId);
	}
}

void FileTransferHandler::prepareTransfer(std::unique_ptr<Response> &resp, int clientId, const std::string &requestMethod)
{
	const static char fname[] = "FileTransferHandler::prepareTransfer() ";

	// One transfer per connection: the wire protocol consumes raw frames after
	// an arm, so a second arm while one is pending would cross-wire the state.
	// Refuse it; the existing transfer continues undisturbed.
	if (m_pendingUpload || m_pendingDownload)
	{
		auto msg = Utility::text2json("A file transfer is already active on this connection").dump();
		resp->http_status = web::http::status_codes::Conflict;
		resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
		resp->headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
		resp->headers.erase(HTTP_HEADER_KEY_X_Recv_File_Socket);
		LOG_ERR << fname << "Refused a second concurrent transfer | ClientID=" << clientId;
		return;
	}

	// Check for upload request (POST arm of the shared file route)
	if (resp->http_status == web::http::status_codes::OK &&
		resp->request_uri == REST_PATH_FILES &&
		requestMethod == web::http::methods::POST && !resp->body.empty() &&
		resp->headers.count(HTTP_HEADER_KEY_X_Send_File_Socket))
	{
		// Defense-in-depth: re-validate using shared validation (RestHandler already validated)
		const auto fileName = Utility::decode64(resp->headers.find(HTTP_HEADER_KEY_X_Send_File_Socket)->second);
		if (!FileUploadInfo::isPathLengthValid(fileName))
		{
			auto msg = Utility::text2json("File path or filename is too long").dump();
			resp->http_status = web::http::status_codes::BadRequest;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp->headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
			LOG_ERR << fname << "File path too long in upload | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		if (!Utility::validateFilePath(fileName, Configuration::instance()->getFileAllowedBaseDir()))
		{
			auto msg = Utility::text2json(
				Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())).dump();
			resp->http_status = web::http::status_codes::Forbidden;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Path traversal detected in upload | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}

		// Same leaf rule as the REST face: a symlink leaf answers a misleading 409 or silently swaps the link.
		boost::system::error_code linkEc;
		if (fs::is_symlink(fs::path(fileName), linkEc))
		{
			auto msg = Utility::text2json("Symlinks not allowed").dump();
			resp->http_status = web::http::status_codes::BadRequest;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Upload target is a symlink | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}

		// Temp file lives in the destination's directory so the commit stays on the same filesystem.
		const auto tempName = FileUploadInfo::makeTempPath(fileName);
		if (!FileUploadInfo::isPathLengthValid(tempName))
		{
			auto msg = Utility::text2json("File path or filename is too long").dump();
			resp->http_status = web::http::status_codes::BadRequest;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp->headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
			LOG_ERR << fname << "Temp upload path too long | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		// Same strict X-File-Mode contract as the REST faces; the REST route
		// validated it already, this re-checks forwarded envelopes.
		const auto fileMode = resp->file_upload_request_headers.get(HTTP_HEADER_KEY_file_mode);
		if (!fileMode.empty() && !Utility::parseFilePermission(fileMode))
		{
			auto msg = Utility::text2json("Invalid X-File-Mode: use decimal permission bits 0-511 "
										  "(493 for 0755); octal text such as 755 is rejected").dump();
			resp->http_status = web::http::status_codes::BadRequest;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp->headers.erase(HTTP_HEADER_KEY_X_Send_File_Socket);
			LOG_ERR << fname << "Invalid X-File-Mode in upload | ClientID=" << clientId;
			return;
		}

		const auto overwrite = resp->file_upload_request_headers.count(HTTP_HEADER_KEY_file_overwrite) != 0 &&
							   resp->file_upload_request_headers.find(HTTP_HEADER_KEY_file_overwrite)->second == "true";
		auto uploadInfo = std::make_unique<FileUploadInfo>(fileName, tempName, resp->file_upload_request_headers, overwrite,
														   Configuration::instance()->getFileAllowedBaseDir());
		if (uploadInfo->m_rejected)
		{
			// The fd check saw the resolved temp location leave the jail: a
			// component was swapped between validation and open.
			auto msg = Utility::text2json(
				Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())).dump();
			resp->http_status = web::http::status_codes::Forbidden;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Path traversal detected in upload | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		if (!uploadInfo->m_file.is_open())
		{
			auto msg = Utility::text2json("Failed open file").dump();
			resp->http_status = web::http::status_codes::InternalError;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Upload file creation failed | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		m_pendingUpload = std::move(uploadInfo);
		// The agent parks on a commit ack frame keyed by the request uuid.
		m_uploadAck = resp->file_upload_request_headers.get(HTTP_HEADER_KEY_X_File_Upload_Ack) == "true";
		m_uploadUuid = m_uploadAck ? resp->uuid : std::string();
		LOG_INF << fname << "Upload file transfer initiated | ClientID=" << clientId << " | FilePath=" << fileName;
	}

	// Check for download request (GET arm of the shared file route)
	else if (resp->http_status == web::http::status_codes::OK &&
		resp->request_uri == REST_PATH_FILES &&
		requestMethod == web::http::methods::GET && !resp->body.empty() &&
		resp->headers.count(HTTP_HEADER_KEY_X_Recv_File_Socket))
	{
		const auto fileName = Utility::decode64(resp->headers.find(HTTP_HEADER_KEY_X_Recv_File_Socket)->second);
		if (!FileUploadInfo::isPathLengthValid(fileName))
		{
			auto msg = Utility::text2json("File path or filename is too long").dump();
			resp->http_status = web::http::status_codes::BadRequest;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			resp->headers.erase(HTTP_HEADER_KEY_X_Recv_File_Socket);
			LOG_ERR << fname << "File path too long in download | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		if (!Utility::validateFilePath(fileName, Configuration::instance()->getFileAllowedBaseDir()))
		{
			auto msg = Utility::text2json(
				Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())).dump();
			resp->http_status = web::http::status_codes::Forbidden;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Path traversal detected in download | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}

		// Open-then-verify: the fd serves exactly the file whose resolved location
		// passed the jail check, so a post-validation symlink swap cannot exfiltrate.
		std::string resolvedPath;
		bool jailRejected = false;
		const int fd = Utility::openFileWithinJail(fileName, false, Configuration::instance()->getFileAllowedBaseDir(),
												   resolvedPath, &jailRejected);
		if (fd < 0)
		{
			if (jailRejected)
			{
				auto msg = Utility::text2json(
					Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())).dump();
				resp->http_status = web::http::status_codes::Forbidden;
				resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
				LOG_ERR << fname << "Path traversal detected in download | ClientID=" << clientId
						<< " | FilePath=" << fileName;
				return;
			}
			auto msg = Utility::text2json("Failed to open file for reading").dump();
			resp->http_status = web::http::status_codes::InternalError;
			resp->body = std::vector<std::uint8_t>(msg.begin(), msg.end());
			LOG_ERR << fname << "Download file access failed | ClientID=" << clientId << " | FilePath=" << fileName;
			return;
		}
		m_pendingDownload = std::make_unique<FdFileStream>(fd);
		LOG_INF << fname << "Download file transfer initiated | ClientID=" << clientId << " | FilePath=" << fileName;
	}
}

void FileTransferHandler::sendNextDownloadChunk(SocketStream &stream, int clientId)
{
	const static char fname[] = "FileTransferHandler::sendNextDownloadChunk() ";

	if (!m_pendingDownload)
		return;

	std::string buffer(TCP_CHUNK_BLOCK_SIZE, '\0');
	m_pendingDownload->read(&buffer[0], static_cast<std::streamsize>(TCP_CHUNK_BLOCK_SIZE));
	const auto readSize = static_cast<size_t>(m_pendingDownload->gcount());

	if (readSize > 0)
	{
		buffer.resize(readSize);
		stream.send(std::move(buffer));
	}
	else
	{
		// A clean end of file is not a failure; only an errored short
		// read ends the transfer without its data.
		if (!m_pendingDownload->good() && !m_pendingDownload->eof())
			LOG_ERR << fname << "read error ended the download stream early | ClientID=" << clientId;
		LOG_INF << fname << "File download transfer completed | ClientID=" << clientId;
		m_pendingDownload.reset();
		stream.send("", 0); // Signal end of transfer
	}
}

void FileTransferHandler::recvNextUploadChunk(std::vector<std::uint8_t> &data, int clientId, const FrameSender &ackSender)
{
	const static char fname[] = "FileTransferHandler::recvNextUploadChunk() ";

	if (!m_pendingUpload)
		return;

	if (!data.empty())
	{
		if (m_pendingUpload->m_bytesWritten + data.size() > MAX_UPLOAD_SIZE)
		{
			LOG_ERR << fname << "Upload exceeds size limit | ClientID=" << clientId << " | FilePath=" << m_pendingUpload->m_filePath;
			m_pendingUpload.reset(); // same as a write error: temp file is dropped, nothing is committed
			sendUploadAck(web::http::status_codes::RequestEntityTooLarge, "Upload exceeds size limit", ackSender);
			return;
		}
		m_pendingUpload->m_bytesWritten += data.size();
		m_pendingUpload->m_file.write(reinterpret_cast<const char *>(data.data()), data.size());
		if (!m_pendingUpload->m_file.good())
		{
			LOG_ERR << fname << "File write operation failed during upload | ClientID=" << clientId << " | FilePath=" << m_pendingUpload->m_filePath;
			m_pendingUpload.reset(); // FileUploadInfo dtor closes and removes the partial temp file
			sendUploadAck(web::http::status_codes::InternalError, "File write error", ackSender);
		}
	}
	else
	{
		// EOF: commit without replacing unless asked. A concurrent upload that won
		// the destination keeps its file; the client's precheck already answered OK,
		// so this side only logs. The pinned dirfd keeps the publish inside the
		// verified directory even if a parent component was swapped meanwhile.
		const auto dst = m_pendingUpload->m_filePath;
		const auto result = m_pendingUpload->commit();
		if (result == FileUploadInfo::CommitResult::Committed)
		{
			Utility::applyFilePermission(dst, m_pendingUpload->m_requestHeaders, m_pendingUpload->fd());
			LOG_INF << fname << "File upload completed successfully | ClientID=" << clientId << " | Destination=" << dst;
			m_pendingUpload.reset();
			sendUploadAck(web::http::status_codes::OK, "Success", ackSender);
		}
		else if (result == FileUploadInfo::CommitResult::AlreadyExists)
		{
			LOG_ERR << fname << "Destination already exists at commit time | ClientID=" << clientId << " | Destination=" << dst;
			m_pendingUpload.reset();
			sendUploadAck(web::http::status_codes::Conflict, "File already exists", ackSender);
		}
		else
		{
			LOG_ERR << fname << "Failed to commit uploaded file via rename | ClientID=" << clientId << " | Destination=" << dst;
			m_pendingUpload.reset();
			sendUploadAck(web::http::status_codes::InternalError, "Failed to commit uploaded file", ackSender);
		}
	}
}

void FileTransferHandler::sendUploadAck(web::http::status_code status, const std::string &reason, const FrameSender &ackSender)
{
	if (!m_uploadAck || !ackSender)
		return;
	m_uploadAck = false;
	const std::string uuid = m_uploadUuid;
	m_uploadUuid.clear();

	Response ack;
	ack.uuid = uuid;
	ack.request_uri = REST_PATH_FILES;
	ack.http_status = status;
	ack.body_msg_type = web::http::mime_types::application_json;
	ack.headers[web::http::header_names::content_type] = web::http::mime_types::application_json;
	const auto msg = Utility::text2json(reason).dump();
	ack.body.assign(msg.begin(), msg.end());
	ackSender(ack.serialize());
}

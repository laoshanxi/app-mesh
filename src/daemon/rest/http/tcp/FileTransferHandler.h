#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include <trantor/net/TcpConnection.h>

#include "../../../../common/Utility.h"
#include "../FileUpload.h"

class Response;

// Wire: raw 8-byte-header frames (no msgpack) after the handshake; empty frame ends transfer; callers hold transfer_mutex().
class FileTransferHandler
{
public:
	using FrameSender = std::function<void(const std::string &)>;

	FileTransferHandler() = default;
	~FileTransferHandler() = default;

	FileTransferHandler(const FileTransferHandler &) = delete;
	FileTransferHandler &operator=(const FileTransferHandler &) = delete;

	std::mutex &transfer_mutex() { return m_transfer_mutex; }

	/// IO loop; true when the frame payload was consumed as upload data.
	bool onFrameReceived(const std::string &data, int clientId);

	/// Reply path (worker thread): inspect headers to arm upload/download state before the reply.
	/// The shared file route is method-addressed: requestMethod picks the upload (POST) vs download (GET) arm.
	void prepareTransfer(Response &resp, int clientId, const std::string &requestMethod, FrameSender ackSender = nullptr);

	/// Reply path (worker thread), after the response frame was queued.
	void startDownload(const trantor::TcpConnectionPtr &conn, int clientId);

private:
	void recvNextUploadChunk(const std::string &data, int clientId);
	void sendUploadAck(web::http::status_code status, const std::string &reason);

	std::mutex m_transfer_mutex;
	std::unique_ptr<FileUploadInfo> m_pendingUpload;
	std::unique_ptr<FdFileStream> m_pendingDownload;
	bool m_uploadDraining{false};
	bool m_uploadAck{false};
	std::string m_uploadUuid;
	FrameSender m_uploadAckSender;
};

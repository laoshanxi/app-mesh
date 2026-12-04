// src/daemon/rest/SocketServer.h
#pragma once

#include "Data.h"
#include "FileTransferHandler.h"
#include "SocketStream.h"

#include <memory>

// Server-side socket handler. Managed by ACE_Acceptor.
class SocketServer : public SocketStream
{

public:
    SocketServer(ACE_SSL_Context *ctx = ACE_SSL_Context::instance(), ACE_Reactor *reactor = ACE_Reactor::instance());
    virtual ~SocketServer();

    // = Hooks for opening.
    virtual int open(void *acceptor_or_connector = nullptr) override;

    // requestMethod picks the file-transfer arm of the shared file route on the reply path.
    static bool replyTcp(int clientId, std::unique_ptr<Response> &&resp, const std::string &requestMethod = {});
    static void closeClient(int clientID);
	static bool isLoopbackClient(int clientId);

    int getId() const;
    static SocketStreamPtr findClient(int clientId);

private:
    const int m_id; // Unique, constant ID for this client session.
    FileTransferHandler m_fileTransfer;
};

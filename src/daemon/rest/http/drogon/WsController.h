#ifndef DGN_WS_CONTROLLER_H
#define DGN_WS_CONTROLLER_H

#include <string>

#include <drogon/HttpFilter.h>
#include <drogon/WebSocketController.h>

namespace dgn
{
	constexpr const char *WS_SUBPROTOCOL = "appmesh-ws";

	// Accepted sub-protocol for a client offer; "" when none is supported.
	std::string negotiateWsSubprotocol(const std::string &offered);

	// Rejection answers the upgrade with HTTP 401 instead of completing the
	// handshake.
	class WsAuthFilter : public drogon::HttpFilter<WsAuthFilter>
	{
	public:
		void doFilter(const drogon::HttpRequestPtr &req, drogon::FilterCallback &&fcb,
					  drogon::FilterChainCallback &&fccb) override;
	};

	class WsController : public drogon::WebSocketController<WsController>
	{
	public:
		void handleNewConnection(const drogon::HttpRequestPtr &req, const drogon::WebSocketConnectionPtr &conn) override;
		void handleNewMessage(const drogon::WebSocketConnectionPtr &conn, std::string &&message,
							  const drogon::WebSocketMessageType &type) override;
		void handleConnectionClosed(const drogon::WebSocketConnectionPtr &conn) override;

		// Referenced by the adaptor at registration time so this translation
		// unit is never dropped by the static-library linker.
		static const std::string &registrationName() { return classTypeName(); }

		WS_PATH_LIST_BEGIN
		WS_PATH_LIST_END
	};
}
#endif

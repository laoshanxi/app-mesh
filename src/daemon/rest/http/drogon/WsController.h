#ifndef DGN_WS_CONTROLLER_H
#define DGN_WS_CONTROLLER_H

#include <string>

#include <drogon/HttpFilter.h>
#include <drogon/WebSocketController.h>

namespace dgn
{
	constexpr const char *WS_SUBPROTOCOL = "appmesh-ws";

	/// Filter rejecting an upgrade with HTTP 401 instead of completing the handshake.
	class WsAuthFilter : public drogon::HttpFilter<WsAuthFilter>
	{
	public:
		void doFilter(const drogon::HttpRequestPtr &req, drogon::FilterCallback &&fcb,
					  drogon::FilterChainCallback &&fccb) override;
	};

	/// Catch-all WebSocket endpoint registered via registerWebSocketControllerRegex() in Adaptor.cpp:
	/// all frames carry msgpack-serialized Request objects and share the REST worker pipeline.
	class WsController : public drogon::WebSocketController<WsController>
	{
	public:
		void handleNewConnection(const drogon::HttpRequestPtr &req, const drogon::WebSocketConnectionPtr &conn) override;
		void handleNewMessage(const drogon::WebSocketConnectionPtr &conn, std::string &&message,
							  const drogon::WebSocketMessageType &type) override;
		void handleConnectionClosed(const drogon::WebSocketConnectionPtr &conn) override;

		/// Referenced by the adaptor at registration time so this translation unit is never dropped by the linker.
		static const std::string &registrationName() { return classTypeName(); }

		/// Registered manually via registerWebSocketControllerRegex(), so the static path list stays empty.
		WS_PATH_LIST_BEGIN
		WS_PATH_LIST_END
	};

	/// Accepted sub-protocol for a client offer; "" when none is supported.
	std::string negotiateWsSubprotocol(const std::string &offered);
	/// Resolves the principal for a WebSocket upgrade; throws on missing, invalid, or local access-token credentials.
	std::string resolveWsUpgradePrincipal(const std::string &authorization);
}
#endif

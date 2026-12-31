#pragma once

#include <cstdint>
#include <map>
#include <string>

#include "ReplayGuard.h"

/// Per-request anti-replay and signature enforcement, the shared decision point for all three
/// transports. evaluate() is pure: it decides, never replies; callers own the response.
class RequestHardening
{
public:
	struct Input
	{
		std::string method; ///< upper-case HTTP method
		std::string path;   ///< request path as carried, query stripped
		std::map<std::string, std::string> query;
		const std::uint8_t *body = nullptr; ///< null + zero size on streamed endpoints
		std::size_t bodySize = 0;
		std::string bearer;             ///< raw Authorization value, empty when absent
		std::string transportPrincipal; ///< WSS-pinned principal, empty otherwise
		/// TCP/WSS transports can receive event frames; their per-message uuid doubles as the
		/// replay nonce so old clients need no change.
		bool persistentTransport = false;
		std::string fallbackNonce; ///< request uuid
		/// The four signature headers, empty when absent.
		std::string keyId;
		std::string timestamp;
		std::string nonce;
		std::string signature;
		/// X-Appmesh-Agent-Precheck == "1": agent forwarding precheck marker (see signature-required exemption).
		bool agentPrecheck = false;
	};

	struct Decision
	{
		enum class Action
		{
			Allow,
			Reject,
		};
		Action action = Action::Allow;
		int status = 0;
		std::string reason;
		bool audit = false; ///< true when a violation was detected but tolerated
	};

	static RequestHardening &instance();

	/// Canonical signing view of a file route ("/ws" suffix stripped, empty body hashed); other paths pass through.
	static std::string canonicalFileRoute(const std::string &path, const std::uint8_t *&body, std::size_t &bodySize);

	RequestHardening() = default;

	Decision evaluate(const Input &input);
	/// Exposed for tests and for the daemon's own loopback internal capabilities,
	/// which are loopback-only and TTL-bound (see InternalCapability).
	const ReplayGuard &guard() const { return m_guard; }

private:
	RequestHardening(const RequestHardening &) = delete;
	RequestHardening &operator=(const RequestHardening &) = delete;

	ReplayGuard m_guard;
};

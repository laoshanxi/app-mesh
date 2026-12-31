#ifndef REPLY_CONTEXT_H
#define REPLY_CONTEXT_H

#include <atomic>
#include <cassert>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <utility>

class Response;

namespace WSS
{
	class ReplyContext
	{
	public:
		using Headers = std::map<std::string, std::string>;
		using ReplyCallback = std::function<void(std::string &&data, const std::string &status, const Headers &headers,
												 const std::string &contentType, bool isLast, bool isBinary)>;
		using FramedReplyCallback = std::function<void(const Response &response, bool isLast, bool isBinary)>;
		/// Framed covers every binary message-session transport: WSS and the TCP API.
		enum class ProtocolType
		{
			Http,
			Framed
		};

		explicit ReplyContext(ProtocolType protocolType, ReplyCallback callback, std::string connectionId = "",
							  uint64_t numericId = 0, std::string peerAddress = "", std::string principalId = "")
			: m_protocolType(protocolType), m_callback(std::move(callback)), m_connectionId(std::move(connectionId)),
			  m_numericId(numericId), m_peerAddress(std::move(peerAddress)), m_principalId(std::move(principalId))
		{
			assert(protocolType == ProtocolType::Http);
		}

		explicit ReplyContext(FramedReplyCallback callback, std::string connectionId = "", uint64_t numericId = 0,
							  std::string peerAddress = "", std::string principalId = "")
			: m_protocolType(ProtocolType::Framed), m_framedCallback(std::move(callback)),
			  m_connectionId(std::move(connectionId)), m_numericId(numericId), m_peerAddress(std::move(peerAddress)),
			  m_principalId(std::move(principalId))
		{
		}

		ReplyContext(const ReplyContext &) = delete;
		ReplyContext &operator=(const ReplyContext &) = delete;

		void replyHTTP(std::string &&httpStatus, std::string &&body, Headers &&headers, std::string &&contentType)
		{
			invokeCallback(std::move(body), httpStatus, headers, contentType, true, false);
		}

		void replyWebSocket(const Response &response, bool isLast = false, bool isBinary = true)
		{
			invokeFramedCallback(response, isLast, isBinary);
		}

		bool isCompleted() const
		{
			std::lock_guard lock(m_mutex);
			return m_completed;
		}

		/// Prevent further callbacks and release captured resources.
		void markAborted()
		{
			std::function<void()> hook;
			{
				std::lock_guard lock(m_mutex);
				m_aborted.store(true, std::memory_order_release);
				m_completed = true;
				m_callback = nullptr;
				m_framedCallback = nullptr;
				// Explicit: a moved-from hook can stay callable under the SBO.
				hook = std::exchange(m_abortHook, nullptr);
			}
			// Outside the lock: the hook tears down the transport session.
			if (hook)
				hook();
		}

		bool isAborted() const { return m_aborted.load(std::memory_order_acquire); }

		ProtocolType getProtocolType() const { return m_protocolType; }
		const std::string &getConnectionId() const { return m_connectionId; }
		uint64_t getNumericId() const { return m_numericId; }
		const std::string &getPeerAddress() const { return m_peerAddress; }
		const std::string &getPrincipalId() const { return m_principalId; }

		/// Optional hook run on the replying worker thread with the Response just before a framed reply is serialized.
		void setResponseObserver(std::function<void(Response &)> observer) { m_responseObserver = std::move(observer); }
		void notifyResponse(Response &resp)
		{
			if (m_responseObserver)
				m_responseObserver(resp);
		}

		/// Optional hook invoked when a request is abandoned without a reply; TCP closes the connection.
		void setAbortHook(std::function<void()> hook) { m_abortHook = std::move(hook); }

	private:
		void invokeCallback(std::string &&data, const std::string &status, const Headers &headers,
							const std::string &contentType, bool isLast, bool isBinary)
		{
			ReplyCallback cb = nullptr;
			{
				std::lock_guard lock(m_mutex);
				if (!m_completed && m_callback)
				{
					if (isLast)
					{
						m_completed = true;
						// Moved out so the callback is destroyed after the lock is released.
						cb = std::move(m_callback);
					}
					else
					{
						cb = m_callback;
					}
				}
			}
			if (cb)
				cb(std::move(data), status, headers, contentType, isLast, isBinary);
		}

		void invokeFramedCallback(const Response &response, bool isLast, bool isBinary)
		{
			FramedReplyCallback cb = nullptr;
			{
				std::lock_guard lock(m_mutex);
				if (!m_completed && m_framedCallback)
				{
					if (isLast)
					{
						m_completed = true;
						// Moved out so the callback is destroyed after the lock is released.
						cb = std::move(m_framedCallback);
					}
					else
					{
						cb = m_framedCallback;
					}
				}
			}
			if (cb)
				cb(response, isLast, isBinary);
		}

		ProtocolType m_protocolType;
		ReplyCallback m_callback;
		FramedReplyCallback m_framedCallback;
		std::string m_connectionId;
		uint64_t m_numericId{0};
		std::string m_peerAddress;
		std::string m_principalId;
		std::function<void(Response &)> m_responseObserver;
		std::function<void()> m_abortHook;
		bool m_completed{false};
		std::atomic<bool> m_aborted{false};
		mutable std::mutex m_mutex;
	};
}
#endif

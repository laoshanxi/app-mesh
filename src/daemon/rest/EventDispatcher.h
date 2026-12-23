// src/daemon/rest/EventDispatcher.h
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>

#include <ace/Null_Mutex.h>
#include <ace/Singleton.h>
#include <nlohmann/json.hpp>

#include "EventTypes.h"

class AppProcess;

struct ConnectionKey
{
	enum class Transport
	{
		TCP,
		WSS
	};

	Transport transport;
	int tcpClientId;
	uint64_t wssSessionId;

	static ConnectionKey tcp(int clientId)
	{
		ConnectionKey k;
		k.transport = Transport::TCP;
		k.tcpClientId = clientId;
		k.wssSessionId = 0;
		return k;
	}
	static ConnectionKey wss(uint64_t sessionId)
	{
		ConnectionKey k;
		k.transport = Transport::WSS;
		k.tcpClientId = 0;
		k.wssSessionId = sessionId;
		return k;
	}

	bool operator<(const ConnectionKey &rhs) const
	{
		if (transport != rhs.transport)
			return transport < rhs.transport;
		if (transport == Transport::TCP)
			return tcpClientId < rhs.tcpClientId;
		return wssSessionId < rhs.wssSessionId;
	}
};

struct EventEnvelope
{
	// Pre-serialized JSON (no subscription_id); toJson() splices id by string concat.
	std::shared_ptr<std::string> basePayloadDump;
	std::string subscriptionId;
	std::string eventType;
	std::string appName;

	std::string toJson() const
	{
		// basePayloadDump ends with '}'. Insert ,"subscription_id":"<id>" before it.
		std::string out;
		const auto &base = *basePayloadDump;
		out.reserve(base.size() + subscriptionId.size() + 24);
		if (!base.empty() && base.back() == '}')
		{
			out.append(base, 0, base.size() - 1);
			if (out.size() > 1)
				out.append(1, ',');
			out.append("\"subscription_id\":\"");
			out.append(subscriptionId);
			out.append("\"}");
		}
		else
		{
			out = base; // defensive: shouldn't happen with valid JSON
		}
		return out;
	}
};

using DeliveryCallback = std::function<bool(const EventEnvelope &envelope)>;
using DeliveryAuthorizer = std::function<bool(const std::string &principalId, const std::string &action,
									 const std::string &namespaceName, const std::string &appName,
									 const std::string &ownerPrincipalId, int legacyPermission, bool concreteResource)>;

struct Subscription
{
	std::string subId;
	std::string appName;
	std::string namespaceName;
	uint32_t eventMask;
	std::string userName;
	std::string authorizationAction = "subscribe";
	DeliveryCallback deliveryCb;
	DeliveryAuthorizer authorizer;
	ConnectionKey connKey;
};

class EventDispatcher
{
public:
	EventDispatcher();
	~EventDispatcher();

	std::string subscribe(const std::string &appName, uint32_t eventMask,
						  const std::string &userName, DeliveryCallback cb, ConnectionKey connKey,
						  const std::string &namespaceName = "",
						  const std::string &authorizationAction = "subscribe", DeliveryAuthorizer authorizer = {});

	// Unsubscribe by ID; userName must match the subscription owner.
	bool unsubscribe(const std::string &subId, const std::string &userName = "");

	void dispatch(const std::string &appName, AppEventType type, const nlohmann::json &data,
				  const std::string &namespaceName = "", const std::string &removedOwnerPrincipalId = "",
				  int removedLegacyPermission = 11, bool removedConcreteResource = false);

	void removeByConnection(const ConnectionKey &connKey);
	void removeByApp(const std::string &appName);

	bool hasStdoutSubscriber(const std::string &appName) const;

	// Final exit-time drain from the strategy's dispatched position to disk EOF.
	void flushStdout(const std::string &appName, AppProcess *process, long pos);

	static EventDispatcher *instance();

private:
	void removeSubscriptionLocked(const std::string &subId);

	mutable std::mutex m_mutex;
	std::mutex m_deliveryMutex;
	std::map<std::string, Subscription> m_subscriptions;
	std::multimap<std::string, std::string> m_appIndex;
	std::multimap<ConnectionKey, std::string> m_connectionIndex;

	uint64_t m_sequence{0};
};

typedef ACE_Singleton<EventDispatcher, ACE_Null_Mutex> EVENT_DISPATCHER;

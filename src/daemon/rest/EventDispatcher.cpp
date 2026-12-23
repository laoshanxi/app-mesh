// src/daemon/rest/EventDispatcher.cpp
#include "EventDispatcher.h"
#include "../../common/Utility.h"
#include "../Configuration.h"
#include "../application/Application.h"
#include "../process/AppProcess.h"
#include "../security/AuthorizationEngine.h"

EventDispatcher::EventDispatcher()
{
}

EventDispatcher::~EventDispatcher()
{
}

EventDispatcher *EventDispatcher::instance()
{
	return EVENT_DISPATCHER::instance();
}

std::string EventDispatcher::subscribe(const std::string &appName, uint32_t eventMask,
									   const std::string &userName, DeliveryCallback cb, ConnectionKey connKey,
									   const std::string &namespaceName,
									   const std::string &authorizationAction, DeliveryAuthorizer authorizer)
{
	const static char fname[] = "EventDispatcher::subscribe() ";

	auto subId = Utility::shortID();

	Subscription sub;
	sub.subId = subId;
	sub.appName = appName;
	sub.namespaceName = namespaceName;
	sub.eventMask = eventMask;
	sub.userName = userName;
	sub.authorizationAction = authorizationAction;
	sub.deliveryCb = std::move(cb);
	sub.authorizer = std::move(authorizer);
	sub.connKey = connKey;

	{
		std::lock_guard<std::mutex> lock(m_mutex);
		m_subscriptions.emplace(subId, std::move(sub));
		m_appIndex.emplace(appName, subId);
		m_connectionIndex.emplace(connKey, subId);
	}

	LOG_INF << fname << "Subscription created: " << subId << " app=" << appName << " user=" << userName;
	return subId;
}

bool EventDispatcher::unsubscribe(const std::string &subId, const std::string &userName)
{
	const static char fname[] = "EventDispatcher::unsubscribe() ";

	std::lock_guard<std::mutex> lock(m_mutex);
	auto it = m_subscriptions.find(subId);
	if (it == m_subscriptions.end())
		return false;

	if (!userName.empty() && it->second.userName != userName)
		return false;

	removeSubscriptionLocked(subId);

	LOG_INF << fname << "Subscription removed: " << subId;
	return true;
}

void EventDispatcher::dispatch(const std::string &appName, AppEventType type, const nlohmann::json &data,
							   const std::string &namespaceName, const std::string &removedOwnerPrincipalId,
							   int removedLegacyPermission, bool removedConcreteResource)
{
	const static char fname[] = "EventDispatcher::dispatch() ";

	std::string eventNamespace = namespaceName;
	std::string ownerPrincipalId;
	int legacyPermission = 11;
	bool concreteResource = false;
	// Resolve before delivery serialization: getApp() acquires the configuration lock.
	if (appName != "*")
	{
		if (const auto config = Configuration::instance())
		{
			if (const auto app = config->getApp(appName, false))
			{
				concreteResource = true;
				ownerPrincipalId = app->getOwnerPrincipalId();
				legacyPermission = app->getOwnerPermission();
				if (eventNamespace.empty())
					eventNamespace = app->getNamespace();
			}
		}
	}
	if (removedConcreteResource)
	{
		concreteResource = true;
		ownerPrincipalId = removedOwnerPrincipalId;
		legacyPermission = removedLegacyPermission;
	}

	// Delivery callbacks terminate at the transport layer and do not re-enter
	// EventDispatcher. Serialize the pass so each subscription observes ordered, non-concurrent
	// delivery, without holding the subscription-index mutex in a callback.
	std::lock_guard<std::mutex> deliveryGuard(m_deliveryMutex);
	auto seq = m_sequence++;
	auto now = std::chrono::duration_cast<std::chrono::seconds>(
				   std::chrono::system_clock::now().time_since_epoch())
				   .count();

	std::string eventTypeStr = eventTypeToString(type);
	nlohmann::json eventPayload;
	eventPayload["event_type"] = eventTypeStr;
	eventPayload["app_name"] = appName;
	if (!eventNamespace.empty())
		eventPayload["namespace"] = eventNamespace;
	eventPayload["timestamp"] = now;
	eventPayload["sequence"] = seq;
	eventPayload["data"] = data;

	// Pre-serialize ONCE; per-subscriber toJson() splices subscription_id in by
	// string concat instead of cloning the JSON DOM N times.  error_handler::replace
	// substitutes U+FFFD for invalid UTF-8 bytes (binary stdout) instead of throwing
	// a type_error.316 that would mark every STDOUT subscriber dead.
	auto basePayloadDump = std::make_shared<std::string>(eventPayload.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));

	uint32_t typeBit = static_cast<uint32_t>(type);

	struct PendingDelivery
	{
		std::string subId;
		std::string principalId;
		std::string action;
		DeliveryAuthorizer authorizer;
		DeliveryCallback cb;
	};
	std::vector<PendingDelivery> pending;
	{
		std::lock_guard<std::mutex> lock(m_mutex);

		auto collectMatching = [&](const std::string &indexKey)
		{
			auto range = m_appIndex.equal_range(indexKey);
			for (auto it = range.first; it != range.second; ++it)
			{
				auto subIt = m_subscriptions.find(it->second);
				if (subIt == m_subscriptions.end())
					continue;

				const auto &sub = subIt->second;
				if (!(sub.eventMask & typeBit))
					continue;
				if (!sub.namespaceName.empty() &&
					(eventNamespace.empty() || sub.namespaceName != eventNamespace))
					continue;

				pending.push_back({sub.subId, sub.userName, sub.authorizationAction, sub.authorizer, sub.deliveryCb});
			}
		};

		collectMatching(appName);
		if (appName != "*")
			collectMatching("*");
	}

	std::vector<std::string> deadSubscriptions;
	for (const auto &p : pending)
	{
		AuthorizationEngine::Request authorization;
		authorization.principalId = p.principalId;
		authorization.action = p.action;
		authorization.resourceType = "apps";
		authorization.namespaceName = eventNamespace;
		authorization.resourceName = appName;
		authorization.ownerPrincipalId = ownerPrincipalId;
		authorization.legacyPermission = legacyPermission;
		authorization.concreteResource = concreteResource;
		const bool authorized = p.authorizer
								? p.authorizer(p.principalId, p.action, eventNamespace, appName, ownerPrincipalId,
											   legacyPermission, concreteResource)
								: AuthorizationEngine::instance().decide(authorization).allow;
		if (appName == "*" || eventNamespace.empty() || !concreteResource || !authorized)
			continue;

		EventEnvelope envelope{basePayloadDump, p.subId, eventTypeStr, appName};
		try
		{
			if (!p.cb(envelope))
				deadSubscriptions.push_back(p.subId);
		}
		catch (const std::exception &e)
		{
			LOG_WAR << fname << "Delivery failed for sub=" << p.subId << ": " << e.what();
			deadSubscriptions.push_back(p.subId);
		}
	}

	if (!deadSubscriptions.empty())
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		for (const auto &subId : deadSubscriptions)
		{
			LOG_WAR << fname << "Removing dead subscription: " << subId;
			removeSubscriptionLocked(subId);
		}
	}
}

void EventDispatcher::removeByConnection(const ConnectionKey &connKey)
{
	const static char fname[] = "EventDispatcher::removeByConnection() ";

	std::lock_guard<std::mutex> lock(m_mutex);

	auto range = m_connectionIndex.equal_range(connKey);
	std::vector<std::string> subIds;
	for (auto it = range.first; it != range.second; ++it)
	{
		subIds.push_back(it->second);
	}
	m_connectionIndex.erase(range.first, range.second);

	for (const auto &subId : subIds)
	{
		auto subIt = m_subscriptions.find(subId);
		if (subIt != m_subscriptions.end())
		{
			auto appName = std::move(subIt->second.appName);

			// Remove from app index
			auto appRange = m_appIndex.equal_range(appName);
			for (auto ait = appRange.first; ait != appRange.second;)
			{
				if (ait->second == subId)
					ait = m_appIndex.erase(ait);
				else
					++ait;
			}
			m_subscriptions.erase(subIt);
		}
	}

	if (!subIds.empty())
	{
		LOG_INF << fname << "Removed " << subIds.size() << " subscriptions for disconnected client";
	}
}

void EventDispatcher::removeByApp(const std::string &appName)
{
	const static char fname[] = "EventDispatcher::removeByApp() ";

	std::lock_guard<std::mutex> lock(m_mutex);

	auto range = m_appIndex.equal_range(appName);
	std::vector<std::string> subIds;
	for (auto it = range.first; it != range.second; ++it)
	{
		subIds.push_back(it->second);
	}
	m_appIndex.erase(range.first, range.second);

	for (const auto &subId : subIds)
	{
		auto subIt = m_subscriptions.find(subId);
		if (subIt != m_subscriptions.end())
		{
			// Remove from connection index
			auto connRange = m_connectionIndex.equal_range(subIt->second.connKey);
			for (auto cit = connRange.first; cit != connRange.second;)
			{
				if (cit->second == subId)
					cit = m_connectionIndex.erase(cit);
				else
					++cit;
			}
			m_subscriptions.erase(subIt);
		}
	}

	if (!subIds.empty())
	{
		LOG_INF << fname << "Removed " << subIds.size() << " subscriptions for app=" << appName;
	}
}

bool EventDispatcher::hasStdoutSubscriber(const std::string &appName) const
{
	std::lock_guard<std::mutex> lock(m_mutex);
	const auto hasMatching = [&](const std::string &key)
	{
		auto range = m_appIndex.equal_range(key);
		for (auto it = range.first; it != range.second; ++it)
		{
			auto subIt = m_subscriptions.find(it->second);
			if (subIt != m_subscriptions.end() &&
				(subIt->second.eventMask & static_cast<uint32_t>(AppEventType::STDOUT_OUTPUT)))
				return true;
		}
		return false;
	};
	return hasMatching(appName) || (appName != "*" && hasMatching("*"));
}

void EventDispatcher::removeSubscriptionLocked(const std::string &subId)
{
	auto it = m_subscriptions.find(subId);
	if (it == m_subscriptions.end())
		return;

	const auto &sub = it->second;

	auto appRange = m_appIndex.equal_range(sub.appName);
	for (auto ait = appRange.first; ait != appRange.second;)
	{
		if (ait->second == subId)
			ait = m_appIndex.erase(ait);
		else
			++ait;
	}

	auto connRange = m_connectionIndex.equal_range(sub.connKey);
	for (auto cit = connRange.first; cit != connRange.second;)
	{
		if (cit->second == subId)
			cit = m_connectionIndex.erase(cit);
		else
			++cit;
	}

	m_subscriptions.erase(it);
}

void EventDispatcher::flushStdout(const std::string &appName, AppProcess *process, long pos)
{
	const static char fname[] = "EventDispatcher::flushStdout() ";

	// Read [pos, EOF] on disk and emit one final STDOUT_OUTPUT with finished=true.
	if (!process || !hasStdoutSubscriber(appName))
		return;
	try
	{
		// Capture chunk start before getOutput advances `pos` by reference, to keep
		// `position` semantics consistent with StdoutPump's start-of-chunk convention.
		const long startPos = pos;
		auto output = process->getOutputMsg(&pos, 1024 * 1024);
		if (!output.empty())
		{
			nlohmann::json data;
			data["output"] = output;
			data["position"] = startPos;
			data["finished"] = true;
			dispatch(appName, AppEventType::STDOUT_OUTPUT, data);
		}
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "Failed to flush stdout for app <" << appName << ">: " << e.what();
	}
}

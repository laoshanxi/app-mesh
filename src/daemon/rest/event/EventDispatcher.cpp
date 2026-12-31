#include "EventDispatcher.h"
#include "../../../common/Utility.h"
#include "../../../common/json.h"
#include "../../Configuration.h"
#include "../../application/Application.h"
#include "../../process/AppProcess.h"
#include "../../security/AuthorizationEngine.h"

namespace
{
	// Caller holds m_mutex.
	template <typename IndexKey>
	void removeFromIndex(std::multimap<IndexKey, std::string> &index, const IndexKey &key, const std::string &subId)
	{
		auto [first, last] = index.equal_range(key);
		for (auto it = first; it != last;)
		{
			if (it->second == subId)
				it = index.erase(it);
			else
				++it;
		}
	}
}

EventDispatcher::EventDispatcher(std::shared_ptr<Configuration> configuration) : m_configuration(std::move(configuration)) {}

EventDispatcher::~EventDispatcher() {}

std::string EventDispatcher::subscribe(const std::string &appName, uint32_t eventMask, const std::string &userName,
									   DeliveryCallback cb, ConnectionKey connKey, const std::string &namespaceName,
									   const std::string &authorizationAction, DeliveryAuthorizer authorizer,
									   DeliveryTokenValidator tokenValidator)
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
	sub.tokenValidator = std::move(tokenValidator);
	sub.connKey = connKey;

	{
		std::lock_guard lock(m_mutex);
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

	std::lock_guard lock(m_mutex);
	auto it = m_subscriptions.find(subId);
	if (it == m_subscriptions.end())
		return false;

	if (!userName.empty() && it->second.userName != userName)
		return false;

	removeSubscriptionLocked(subId);

	LOG_INF << fname << "Subscription removed: " << subId;
	return true;
}

void EventDispatcher::dispatch(const std::string &appName, AppEventType type, const Json::Value &data,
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
		if (const auto app = m_configuration->getApp(appName, false))
		{
			concreteResource = true;
			ownerPrincipalId = app->getOwnerPrincipalId();
			legacyPermission = app->getOwnerPermission();
			if (eventNamespace.empty())
				eventNamespace = app->getNamespace();
		}
	}
	if (removedConcreteResource)
	{
		concreteResource = true;
		ownerPrincipalId = removedOwnerPrincipalId;
		legacyPermission = removedLegacyPermission;
	}

	// Delivery callbacks terminate at the transport layer and never re-enter
	// EventDispatcher; serialize the pass so each subscriber sees ordered, non-concurrent delivery.
	std::lock_guard deliveryGuard(m_deliveryMutex);
	auto seq = m_sequence++;
	auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();

	std::string eventTypeStr = eventTypeToString(type);
	Json::Value eventPayload;
	eventPayload["event_type"] = eventTypeStr;
	eventPayload["app_name"] = appName;
	if (!eventNamespace.empty())
		eventPayload["namespace"] = eventNamespace;
	eventPayload["timestamp"] = now;
	eventPayload["sequence"] = seq;
	eventPayload["data"] = data;

	// Pre-serialize ONCE; per-subscriber toJson() splices subscription_id in by
	// string concat instead of cloning the JSON DOM N times.
	// JSON::dump replaces invalid UTF-8 (binary stdout) with U+FFFD instead of
	// throwing and marking every STDOUT subscriber dead.
	auto basePayloadDump = std::make_shared<std::string>(JSON::dump(eventPayload));

	uint32_t typeBit = static_cast<uint32_t>(type);

	struct PendingDelivery
	{
		std::string subId;
		std::string principalId;
		std::string action;
		DeliveryAuthorizer authorizer;
		DeliveryTokenValidator tokenValidator;
		DeliveryCallback cb;
	};
	std::vector<PendingDelivery> pending;
	{
		std::lock_guard lock(m_mutex);

		auto collectMatching = [&](const std::string &indexKey)
		{
			auto [first, last] = m_appIndex.equal_range(indexKey);
			for (auto it = first; it != last; ++it)
			{
				if (auto subIt = m_subscriptions.find(it->second); subIt != m_subscriptions.end())
				{
					const auto &sub = subIt->second;
					if (!(sub.eventMask & typeBit))
						continue;
					if (!sub.namespaceName.empty() && (eventNamespace.empty() || sub.namespaceName != eventNamespace))
						continue;

					pending.push_back({sub.subId, sub.userName, sub.authorizationAction, sub.authorizer,
									   sub.tokenValidator, sub.deliveryCb});
				}
			}
		};

		collectMatching(appName);
		if (appName != "*")
			collectMatching("*");
	}

	std::vector<std::string> deadSubscriptions;
	for (const auto &p : pending)
	{
		if (p.tokenValidator)
		{
			bool tokenValid = false;
			try
			{
				tokenValid = p.tokenValidator();
			}
			catch (...)
			{
			}
			if (!tokenValid)
			{
				deadSubscriptions.push_back(p.subId);
				continue;
			}
		}

		AuthorizationEngine::Request authorization;
		authorization.principalId = p.principalId;
		authorization.action = p.action;
		authorization.resourceType = "apps";
		authorization.namespaceName = eventNamespace;
		authorization.resourceName = appName;
		authorization.ownerPrincipalId = ownerPrincipalId;
		authorization.legacyPermission = legacyPermission;
		authorization.concreteResource = concreteResource;
		const bool authorized = p.authorizer ? p.authorizer(p.principalId, p.action, eventNamespace, appName,
															ownerPrincipalId, legacyPermission, concreteResource)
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
		std::lock_guard lock(m_mutex);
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

	std::lock_guard lock(m_mutex);

	auto [first, last] = m_connectionIndex.equal_range(connKey);
	std::vector<std::string> subIds;
	for (auto it = first; it != last; ++it)
	{
		subIds.push_back(it->second);
	}
	m_connectionIndex.erase(first, last);

	for (const auto &subId : subIds)
	{
		if (auto subIt = m_subscriptions.find(subId); subIt != m_subscriptions.end())
		{
			auto appName = std::move(subIt->second.appName);

			removeFromIndex(m_appIndex, appName, subId);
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

	std::lock_guard lock(m_mutex);

	auto [first, last] = m_appIndex.equal_range(appName);
	std::vector<std::string> subIds;
	for (auto it = first; it != last; ++it)
	{
		subIds.push_back(it->second);
	}
	m_appIndex.erase(first, last);

	for (const auto &subId : subIds)
	{
		if (auto subIt = m_subscriptions.find(subId); subIt != m_subscriptions.end())
		{
			removeFromIndex(m_connectionIndex, subIt->second.connKey, subId);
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
	std::lock_guard lock(m_mutex);
	const auto hasMatching = [&](const std::string &key)
	{
		auto [first, last] = m_appIndex.equal_range(key);
		for (auto it = first; it != last; ++it)
		{
			if (auto subIt = m_subscriptions.find(it->second);
				subIt != m_subscriptions.end() &&
				(subIt->second.eventMask & static_cast<uint32_t>(AppEventType::STDOUT_OUTPUT)))
				return true;
		}
		return false;
	};
	return hasMatching(appName) || (appName != "*" && hasMatching("*"));
}

void EventDispatcher::flushStdout(const std::string &appName, AppProcess *process, long pos)
{
	const static char fname[] = "EventDispatcher::flushStdout() ";

	if (!process || !hasStdoutSubscriber(appName))
		return;
	try
	{
		// The file is finite and each read advances pos, so a full page is the only continue case.
		constexpr int STDOUT_FLUSH_CHUNK = 1024 * 1024;
		for (;;)
		{
			// Capture chunk start before getOutputMsg() advances pos by reference.
			const long startPos = pos;
			auto output = process->getOutputMsg(&pos, STDOUT_FLUSH_CHUNK);
			const bool lastChunk = (pos - startPos) < STDOUT_FLUSH_CHUNK;
			if (output.empty())
				break;
			Json::Value data;
			data["output"] = output;
			data["position"] = (Json::Int64)startPos;
			data["finished"] = lastChunk;
			dispatch(appName, AppEventType::STDOUT_OUTPUT, data);
			if (lastChunk)
				break;
		}
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "Failed to flush stdout for app <" << appName << ">: " << e.what();
	}
}

void EventDispatcher::removeSubscriptionLocked(const std::string &subId)
{
	auto it = m_subscriptions.find(subId);
	if (it == m_subscriptions.end())
		return;

	const auto &sub = it->second;

	removeFromIndex(m_appIndex, sub.appName, subId);
	removeFromIndex(m_connectionIndex, sub.connKey, subId);

	m_subscriptions.erase(it);
}

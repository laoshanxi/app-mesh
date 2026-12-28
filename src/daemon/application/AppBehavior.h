#pragma once

#include <map>
#include <string>

#include <json/json.h>

/// <summary>
/// Application error handling
/// </summary>
class AppBehavior
{
public:
	/// <summary>
	/// Application error handling behavior
	/// </summary>
	enum Action
	{
		STANDBY = 0,
		RESTART = 1,
		KEEPALIVE = 2,
		REMOVE = 3
	};

public:
	AppBehavior();
	virtual ~AppBehavior() {};

	static std::string action2str(AppBehavior::Action action);
	static AppBehavior::Action str2action(const std::string &actionStr);

protected:
	void behaviorInit(Json::Value config);
	Json::Value behaviorAsJson();

	AppBehavior::Action exitAction(int code);

protected:
	AppBehavior::Action m_exitEvent;
	std::map<int, AppBehavior::Action> m_exitCodeEvent;
};

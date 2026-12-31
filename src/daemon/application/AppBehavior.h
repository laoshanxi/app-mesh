#pragma once

#include <map>
#include <string>

#include <json/json.h>

class AppBehavior
{
public:
	enum Action
	{
		STANDBY = 0,
		RESTART = 1,
		KEEPALIVE = 2,
		REMOVE = 3
	};

	AppBehavior();
	virtual ~AppBehavior() {};

	static std::string action2str(AppBehavior::Action action);
	static AppBehavior::Action str2action(const std::string &actionStr);

protected:
	void behaviorInit(Json::Value config);
	Json::Value behaviorAsJson();
	AppBehavior::Action exitAction(int code);

	// Action for exit codes not mapped in m_exitCodeEvent.
	AppBehavior::Action m_exitEvent;
	// key: exit code, value: action
	std::map<int, AppBehavior::Action> m_exitCodeEvent;
};

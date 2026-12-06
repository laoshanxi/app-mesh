// src/daemon/application/AppBehavior.cpp
#include "AppBehavior.h"
#include "../../common/Utility.h"

AppBehavior::AppBehavior()
    : m_exitEvent(AppBehavior::Action::STANDBY)
{
}

void AppBehavior::behaviorInit(nlohmann::json config)
{
    const static char fname[] = "AppBehavior::behaviorInit() ";

    m_exitEvent = AppBehavior::Action::STANDBY;
    m_exitCodeEvent.clear();
    if (!config.is_null())
    {
        // Nested objects are not covered by the REST-level unknown-field check;
        // reject unknown behavior keys here so a typo like behavior.cron fails
        // loudly instead of being silently dropped.
        for (const auto &item : config.items())
        {
            if (item.key() != JSON_KEY_APP_behavior_exit && item.key() != JSON_KEY_APP_behavior_exit_code_actions)
                throw std::invalid_argument("unknown behavior field(s): " + item.key() +
                                            "; see the Application schema in the REST API documentation");
        }
        auto exit = GET_JSON_STR_VALUE(config, JSON_KEY_APP_behavior_exit);
        if (exit.length())
        {
            m_exitEvent = str2action(exit);
        }
        if (HAS_JSON_FIELD(config, JSON_KEY_APP_behavior_exit_code_actions))
        {
            auto jsonObj = config[JSON_KEY_APP_behavior_exit_code_actions];
            for (auto &event : jsonObj.items())
            {
                if (Utility::isNumber(event.key()))
                {
                    m_exitCodeEvent[std::atoi(event.key().c_str())] = str2action(event.value().get<std::string>());
                }
                else
                {
                    LOG_WAR << fname << "Invalid behavior exit code <" << event.key() << ">, expected a numeric exit code";
                    throw std::invalid_argument("invalid exit_code_actions code");
                }
            }
        }
    }
}

nlohmann::json AppBehavior::behaviorAsJson()
{
    nlohmann::json result;
    result[JSON_KEY_APP_behavior_exit] = std::string(action2str(m_exitEvent));
    if (m_exitCodeEvent.size())
    {
        nlohmann::json controls;
        for (const auto &control : m_exitCodeEvent)
        {
            controls[std::to_string(control.first)] = std::string(action2str(control.second));
        }
        result[JSON_KEY_APP_behavior_exit_code_actions] = std::move(controls);
    }
    return result;
}

AppBehavior::Action AppBehavior::str2action(const std::string &action2str)
{
    const static char fname[] = "AppBehavior::str2action() ";

    if (Utility::strTolower(action2str) == JSON_KEY_APP_behavior_standby)
    {
        return AppBehavior::Action::STANDBY;
    }
    else if (Utility::strTolower(action2str) == JSON_KEY_APP_behavior_restart)
    {
        return AppBehavior::Action::RESTART;
    }
    else if (Utility::strTolower(action2str) == JSON_KEY_APP_behavior_keepalive)
    {
        return AppBehavior::Action::KEEPALIVE;
    }
    else if (Utility::strTolower(action2str) == JSON_KEY_APP_behavior_remove)
    {
        return AppBehavior::Action::REMOVE;
    }
    LOG_WAR << fname << "Invalid behavior action <" << action2str << ">";
    throw std::invalid_argument("invalid behavior action <" + action2str +
                                ">: expected standby, restart, keepalive, or remove");
}

std::string AppBehavior::action2str(AppBehavior::Action action)
{
    switch (action)
    {
    case Action::STANDBY:
        return JSON_KEY_APP_behavior_standby;
    case Action::RESTART:
        return JSON_KEY_APP_behavior_restart;
    case Action::KEEPALIVE:
        return JSON_KEY_APP_behavior_keepalive;
    case Action::REMOVE:
        return JSON_KEY_APP_behavior_remove;
    default:
        return JSON_KEY_APP_behavior_standby;
    }
}

AppBehavior::Action AppBehavior::exitAction(int code)
{
    if (m_exitCodeEvent.count(code))
    {
        return m_exitCodeEvent[code];
    }
    return m_exitEvent;
}

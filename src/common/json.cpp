// src/common/json.cpp
#include <string>

#include "Utility.h"
#include "json.h"

// Optional string field: absent or null yields empty; a non-string field throws
std::string JSON::optionalString(const nlohmann::json &obj, const char *field)
{
    if (!obj.contains(field) || obj.at(field).is_null())
        return std::string();
    if (!obj.at(field).is_string())
        throw std::invalid_argument(std::string(field) + " must be a string");
    return obj.at(field).get<std::string>();
}

// Reject members outside `allowed`, naming `context` in the error text
void JSON::rejectUnknownFields(const nlohmann::json &obj, const std::set<std::string> &allowed, const char *context)
{
    for (const auto &entry : obj.items())
        if (allowed.count(entry.key()) == 0)
            throw std::invalid_argument(std::string("unknown ") + context + " field: " + entry.key());
}

// Dump JSON to UTF-8 string with fallback on invalid UTF-8
std::string JSON::dump(const nlohmann::json &j, int indent, bool sanitizeUTF8)
{
    try
    {
        if (sanitizeUTF8)
        {
            return j.dump(indent, ' ', false, nlohmann::json::error_handler_t::replace);
        }
        else
        {
            return j.dump(indent);
        }
    }
    catch (const nlohmann::json::exception &e)
    {
        LOG_ERR << "JSON dump failed: " << e.what() << " (id: " << e.id << ")";

        // If caller didn't ask for sanitization try again with replacement
        if (!sanitizeUTF8)
        {
            try
            {
                LOG_WAR << "Retrying JSON dump with UTF-8 sanitization";
                return j.dump(indent, ' ', false, nlohmann::json::error_handler_t::replace);
            }
            catch (...)
            {
                LOG_ERR << "Fallback also failed, returning empty JSON";
                return "{}";
            }
        }
        throw;
    }
}

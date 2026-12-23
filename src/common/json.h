// src/common/json.h
#pragma once

#include <nlohmann/json.hpp>
#include <set>
#include <stdexcept>
#include <string>

class JSON
{
public:
    // Dump JSON to UTF-8 string with optional sanitization
    static std::string dump(const nlohmann::json &j, int indent = -1, bool sanitizeUTF8 = false);

    // Optional string field: absent or null yields empty; a non-string field throws
    static std::string optionalString(const nlohmann::json &obj, const char *field);

    // Reject members outside `allowed`, naming `context` in the error text
    static void rejectUnknownFields(const nlohmann::json &obj, const std::set<std::string> &allowed,
                                    const char *context);

    // String array with shared validation messages ("<field> must be an array",
    // "must not be empty", "entries must be non-empty strings"); the target
    // container decides order and deduplication.
    template <typename Container>
    static Container readStringArray(const nlohmann::json &value, const char *field, bool requireNonEmpty = false)
    {
        if (!value.is_array())
            throw std::invalid_argument(std::string(field) + " must be an array");
        if (requireNonEmpty && value.empty())
            throw std::invalid_argument(std::string(field) + " must not be empty");
        Container result;
        for (const auto &entry : value)
        {
            if (!entry.is_string() || entry.get<std::string>().empty())
                throw std::invalid_argument(std::string(field) + " entries must be non-empty strings");
            result.insert(result.end(), entry.get<std::string>());
        }
        return result;
    }

    // Serialize a string container as a JSON array, preserving its iteration order
    template <typename Container>
    static nlohmann::json toJsonArray(const Container &values)
    {
        nlohmann::json array = nlohmann::json::array();
        for (const auto &value : values)
            array.push_back(value);
        return array;
    }
};

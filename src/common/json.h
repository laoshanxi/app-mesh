#pragma once

#include <cstddef>
#include <set>
#include <stdexcept>
#include <string>

#include <json/json.h>

class JSON
{
public:
	// Dump JSON to a valid UTF-8 string; invalid sequences become U+FFFD
	static std::string dump(const Json::Value &j, int indent = -1);

	// Strict parse: rejects malformed JSON, invalid UTF-8 and number overflow
	// with std::invalid_argument (mapped to HTTP 400 by the request layer)
	static Json::Value parse(const std::string &text);
	static Json::Value parse(const char *data, std::size_t size);

	// Non-throwing parse: returns a null value on failure, error text in *error
	static Json::Value parse(const std::string &text, std::string *error);

	// RFC 7386 merge-patch: null deletes a member, objects merge recursively
	static void mergePatch(Json::Value &target, const Json::Value &patch);

	// Optional string field: absent or null yields empty; a non-string field throws
	static std::string optionalString(const Json::Value &obj, const char *field);

	// Reject members outside `allowed`, naming `context` in the error text
	static void rejectUnknownFields(const Json::Value &obj, const std::set<std::string> &allowed, const char *context);

	template <typename Container>
	static Container readStringArray(const Json::Value &value, const char *field, bool requireNonEmpty = false)
	{
		if (!value.isArray())
			throw std::invalid_argument(std::string(field) + " must be an array");
		if (requireNonEmpty && value.empty())
			throw std::invalid_argument(std::string(field) + " must not be empty");
		Container result;
		for (const auto &entry : value)
		{
			if (!entry.isString() || entry.asString().empty())
				throw std::invalid_argument(std::string(field) + " entries must be non-empty strings");
			result.insert(result.end(), entry.asString());
		}
		return result;
	}

	template <typename Container>
	static Json::Value toJsonArray(const Container &values)
	{
		Json::Value array(Json::arrayValue);
		for (const auto &value : values)
			array.append(value);
		return array;
	}
};

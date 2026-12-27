// src/daemon/rest/event/Data.cpp
#include <cstring>

#include <json/json.h>
#include <msgpack.hpp>

#include "../../../common/Utility.h"
#include "../../Configuration.h"
#include "Data.h"

Response::Response() : http_status(0) {}

Response::~Response() {}

namespace
{
	// msgpack packs into any stream with write(const char *, size_t).
	struct StringWriteStream
	{
		std::string &out;
		void write(const char *data, std::size_t len) { out.append(data, len); }
	};
}

std::string Response::serialize() const
{
	std::string out;
	StringWriteStream stream{out};
	serializeTo(stream);
	return out;
}

namespace
{
/// Shared msgpack frame decode: logs and returns false on any failure, leaving
/// `out` untouched.
template <typename T>
bool msgpackUnpack(const char *data, std::size_t dataSize, T &out, const char *fname, const char *kind)
{
	try
	{
		msgpack::unpacked result;
		msgpack::unpack(result, data, dataSize);
		msgpack::object obj = result.get();
		obj.convert(out);
		return true;
	}
	catch (const std::exception &e)
	{
		LOG_ERR << fname << "Failed to deserialize " << kind << " message with size <" << dataSize << ">: " << e.what();
	}
	return false;
}
} // namespace

bool Response::deserialize(const std::uint8_t *data, std::size_t dataSize)
{
	return msgpackUnpack(reinterpret_cast<const char *>(data), dataSize, *this, "Response::deserialize() ",
						 "response");
}

void Response::applyCorsHeaders(const std::string &origin)
{
	if (!Configuration::instance()->corsAllowsOrigin(origin))
		return;

	headers[web::http::header_names::access_control_allow_origin] = origin;
	headers[web::http::header_names::access_control_allow_methods] = "GET, POST, PUT, PATCH, DELETE, OPTIONS";
	headers[web::http::header_names::access_control_allow_headers] = "Authorization, Content-Type, X-Nonce, X-File-Path, X-AppMesh-Namespace";
	headers[web::http::header_names::vary] = "Origin";
}

void Response::applySecurityHeaders()
{
	headers[web::http::header_names::x_content_type_options] = "nosniff";
	headers[web::http::header_names::strict_transport_security] = "max-age=31536000; includeSubDomains";
}

std::string Request::serialize() const
{
	std::string out;
	StringWriteStream stream{out};
	msgpack::pack(stream, *this);
	return out;
}

bool Request::deserialize(const std::string &data)
{
	return msgpackUnpack(data.data(), data.size(), *this, "Request::deserialize() ", "request");
}

std::string Request::peekStringField(const std::string &data, std::string_view key)
{
	try
	{
		msgpack::unpacked result;
		msgpack::unpack(result, data.data(), data.size());
		const auto obj = result.get();
		if (obj.type != msgpack::type::MAP)
			return {};
		for (std::uint32_t i = 0; i < obj.via.map.size; ++i)
		{
			const auto &entry = obj.via.map.ptr[i];
			if (entry.key.type != msgpack::type::STR || entry.val.type != msgpack::type::STR)
				continue;
			if (entry.key.via.str.size == key.size() &&
				std::memcmp(entry.key.via.str.ptr, key.data(), key.size()) == 0)
				return std::string(entry.val.via.str.ptr, entry.val.via.str.size);
		}
	}
	catch (...)
	{
	}
	return {};
}

#include "DockerHandler.h"

#include <atomic>
#include <set>

#include "../../DaemonContext.h"

#include "../../../common/RestClient.h"
#include "../../../common/Utility.h"
#include "../../../common/json.h"
#include "../../process/DockerApiProcess.h"
#include "../RestParams.h"
#include "../http/HttpRequest.h"

namespace
{
#if defined(_WIN32)
	bool dockerReady(const std::shared_ptr<HttpRequest> &message)
	{
		message->reply(web::http::status_codes::ServiceUnavailable,
					   Utility::text2json("Docker applications are not supported on Windows"));
		return false;
	}
#else
	std::string requireImageRef(const std::string &raw)
	{
		const auto ref = Utility::stdStringTrim(raw);
		if (ref.empty() || ref.size() > 512)
			throw std::invalid_argument("image reference must be a non-empty string up to 512 characters");
		if (ref.front() == '/' || ref.find('\\') != std::string::npos)
			throw std::invalid_argument("image reference contains an invalid path segment");
		for (size_t pos = 0; pos <= ref.size();)
		{
			const auto slash = ref.find('/', pos);
			const auto segment = ref.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos);
			if (segment == "..")
				throw std::invalid_argument("image reference contains an invalid path segment");
			if (slash == std::string::npos)
				break;
			pos = slash + 1;
		}
		for (const unsigned char ch : ref)
			if (ch <= 0x20 || ch == 0x7f)
				throw std::invalid_argument("image reference contains whitespace or control characters");
		return ref;
	}

	// Each pull pins a REST worker for the whole pull duration; extra pulls are refused.
	constexpr int MAX_CONCURRENT_IMAGE_PULLS = 3;
	std::atomic<int> imagePullsInFlight{0};

	struct ImagePullSlot
	{
		ImagePullSlot() { ++imagePullsInFlight; }
		~ImagePullSlot() { --imagePullsInFlight; }
	};

	void replyAgentResult(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<HttpResponse> &response)
	{
		Json::Value body;
		bool parsed = false;
		try
		{
			body = JSON::parse(response->text);
			parsed = true;
		}
		catch (const std::exception &)
		{
			parsed = false;
		}
		long status = response->statusCode;
		if (status < 100 || status > 599)
			status = 502;
		if (status == 200 && !parsed)
			status = 502;
		if (parsed && body.isObject() && body.isMember("ok") && body["ok"].isBool() && !body["ok"].asBool())
			status = 502;
		if (parsed)
			message->reply(static_cast<web::http::status_code>(status), body);
		else
			message->reply(static_cast<web::http::status_code>(status),
						   Utility::text2json(response->text.empty() ? "Docker service error" : response->text));
	}

	bool dockerReady(const std::shared_ptr<HttpRequest> &message)
	{
		const auto reason = dockerUnavailableReason();
		if (reason.empty())
			return true;
		message->reply(web::http::status_codes::ServiceUnavailable, Utility::text2json(reason));
		return false;
	}
#endif
}

DockerHandler::DockerHandler(DaemonContext &context) : RestBase(context) {}

void DockerHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::GET, REST_PATH_DOCKER_IMAGES, PERMISSION_KEY_docker_image_view,
					std::bind(&DockerHandler::apiImagesList, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_DOCKER_IMAGE_INSPECT, PERMISSION_KEY_docker_image_view,
					std::bind(&DockerHandler::apiImageInspect, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_DOCKER_IMAGE_PULL, PERMISSION_KEY_docker_image_pull,
					std::bind(&DockerHandler::apiImagePull, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_DOCKER_IMAGES, PERMISSION_KEY_docker_image_delete,
					std::bind(&DockerHandler::apiImageRemove, this, _1, _2));
}

void DockerHandler::apiImagesList(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	if (!dockerReady(message))
		return;
#if !defined(_WIN32)
	auto response = DockerApiProcess::requestDockerAgent(web::http::methods::GET, "/image/list", {}, nullptr, 30);
	replyAgentResult(message, response);
#endif
}

void DockerHandler::apiImageInspect(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	if (!dockerReady(message))
		return;
#if !defined(_WIN32)
	const auto ref = requireImageRef(RestParams(*message).string("ref"));
	auto response =
		DockerApiProcess::requestDockerAgent(web::http::methods::GET, "/image/inspect", {{"ref", ref}}, nullptr, 30);
	replyAgentResult(message, response);
#endif
}

void DockerHandler::apiImagePull(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	if (!dockerReady(message))
		return;
#if !defined(_WIN32)
	const auto request = message->extractJsonObject();
	static const std::set<std::string> allowed{"image", "registry", "timeout_seconds"};
	for (const auto &key : request.getMemberNames())
		if (allowed.count(key) == 0)
			throw std::invalid_argument("unknown image pull field: " + key);
	const auto image = requireImageRef(GET_JSON_STR_VALUE(request, "image"));
	long timeoutSeconds = 300;
	if (request.isMember("timeout_seconds"))
	{
		if (!request["timeout_seconds"].isIntegral())
			throw std::invalid_argument("timeout_seconds must be an integer");
		timeoutSeconds = request["timeout_seconds"].asInt64();
		if (timeoutSeconds < 1 || timeoutSeconds > 3600)
			throw std::invalid_argument("timeout_seconds must be within 1-3600");
	}

	Json::Value payload(Json::objectValue);
	payload["ref"] = image;
	payload["timeoutSeconds"] = static_cast<Json::Int64>(timeoutSeconds);
	if (request.isMember("registry"))
	{
		if (!request["registry"].isObject())
			throw std::invalid_argument("registry must be an object");
		const auto &registry = request["registry"];
		static const std::set<std::string> registryKeys{"server", "username", "password"};
		for (const auto &key : registry.getMemberNames())
			if (registryKeys.count(key) == 0)
				throw std::invalid_argument("unknown registry field: " + key);
		for (const auto &key : registryKeys)
		{
			const auto value = GET_JSON_STR_VALUE(registry, key.c_str());
			if (value.size() > 1024 || value.find_first_of("\r\n") != std::string::npos)
				throw std::invalid_argument("invalid registry field: " + key);
		}
		const auto username = GET_JSON_STR_VALUE(registry, "username");
		const auto password = GET_JSON_STR_VALUE(registry, "password");
		if (password.empty() != username.empty())
			throw std::invalid_argument("registry username and password must be provided together");
		if (!username.empty())
		{
			Json::Value auth(Json::objectValue);
			auth["server"] = GET_JSON_STR_VALUE(registry, "server");
			auth["username"] = username;
			auth["password"] = password;
			payload["auth"] = std::move(auth);
		}
	}

	ImagePullSlot slot;
	if (imagePullsInFlight > MAX_CONCURRENT_IMAGE_PULLS)
	{
		message->reply(web::http::status_codes::TooManyRequests,
					   Utility::text2json("too many concurrent image pulls; retry when one finishes"));
		return;
	}

	auto response =
		DockerApiProcess::requestDockerAgent(web::http::methods::POST, "/image/ensure", {}, &payload, timeoutSeconds + 15);
	replyAgentResult(message, response);
#endif
}

void DockerHandler::apiImageRemove(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	if (!dockerReady(message))
		return;
#if !defined(_WIN32)
	const auto ref = requireImageRef(RestParams(*message).string("ref"));
	std::map<std::string, std::string> query{{"ref", ref}};
	const auto force = Utility::strTolower(Utility::stdStringTrim(RestParams(*message).string("force")));
	if (force == "1" || force == "true")
		query["force"] = "1";
	auto response = DockerApiProcess::requestDockerAgent(web::http::methods::DEL, "/image", query, nullptr, 30);
	replyAgentResult(message, response);
#endif
}

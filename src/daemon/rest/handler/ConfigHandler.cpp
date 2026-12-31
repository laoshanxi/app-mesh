#include "ConfigHandler.h"

#include "../../DaemonContext.h"

#include "../../../common/Utility.h"
#include "../../Configuration.h"
#include "../../Label.h"
#include "../http/HttpRequest.h"

namespace
{
	// Config unknown-key walk: every incoming object key must exist in the current
	// configuration view at the same depth; Labels are free-form.
	void collectUnknownConfigKeys(const Json::Value &incoming, const Json::Value &schema, const std::string &prefix,
								  std::string &unknown)
	{
		if (!incoming.isObject())
			return;
		for (const auto &key : incoming.getMemberNames())
		{
			if (!schema.isObject() || !schema.isMember(key))
			{
				if (!unknown.empty())
					unknown += " ";
				unknown += prefix + key;
				continue;
			}
			if (key == JSON_KEY_Labels)
				continue;
			collectUnknownConfigKeys(incoming[key], schema[key], prefix + key + ".", unknown);
		}
	}
}

ConfigHandler::ConfigHandler(DaemonContext &context) : RestBase(context) {}

void ConfigHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::GET, REST_PATH_CONFIG_VIEW, PERMISSION_KEY_config_view,
					std::bind(&ConfigHandler::apiBasicConfigView, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_CONFIG_SET, PERMISSION_KEY_config_set,
					std::bind(&ConfigHandler::apiBasicConfigSet, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_LABEL_VIEW_ALL, PERMISSION_KEY_label_view,
					std::bind(&ConfigHandler::apiLabelsView, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_LABEL_ADD, PERMISSION_KEY_label_set,
					std::bind(&ConfigHandler::apiLabelAdd, this, _1, _2), "Invalid label key");
	router.addRoute(web::http::methods::DEL, REST_PATH_LABEL_DELETE, PERMISSION_KEY_label_delete,
					std::bind(&ConfigHandler::apiLabelDelete, this, _1, _2), "Invalid label key");
}

void ConfigHandler::apiBasicConfigView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "ConfigHandler::apiBasicConfigView() ";
	LOG_DBG << fname << "Viewing configuration";

	auto config = m_context.configuration()->AsJson();
	message->reply(web::http::status_codes::OK, config);
}

void ConfigHandler::apiBasicConfigSet(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "ConfigHandler::apiBasicConfigSet() ";

	auto json = message->extractJsonObject();
	// Reject keys the configuration view does not carry, at any depth; typos were
	// silently dropped. Labels stay free-form; read-only keys (Version) are accepted.
	{
		const auto current = m_context.configuration()->AsJson();
		std::string unknown;
		collectUnknownConfigKeys(json, current, "", unknown);
		if (!unknown.empty())
			throw std::invalid_argument("unknown configuration field(s): " + unknown);
		const Json::Value ssl = json.get(JSON_KEY_REST, Json::Value()).get(JSON_KEY_SSL, Json::Value());
		if (ssl.isObject())
		{
			for (const auto &key : Configuration::startupOnlySslKeys())
			{
				if (!ssl.isMember(key))
					continue;
				const auto &requested = ssl[key];
				const auto &existing = current[JSON_KEY_REST][JSON_KEY_SSL][key];
				const bool same =
					key == JSON_KEY_SSLEnabled
						? (requested.isBool() && requested.asBool() == m_context.configuration()->getSslEnabled())
						: requested == existing;
				if (!same)
					throw std::invalid_argument("REST.SSL." + key +
												" is startup-only: set it in config.yaml and restart the daemon");
			}
		}
		const Json::Value rest = json.get(JSON_KEY_REST, Json::Value());
		if (rest.isMember(JSON_KEY_AnonymousRoles) &&
			rest[JSON_KEY_AnonymousRoles] != current[JSON_KEY_REST][JSON_KEY_AnonymousRoles])
			throw std::invalid_argument("REST.AnonymousRoles is startup-only: set it in config.yaml and restart the daemon");
		// Guards the file API jail; a runtime change would let config-set holders widen it (e.g. to /).
		if (rest.isMember(JSON_KEY_FileAllowedBaseDir) &&
			rest[JSON_KEY_FileAllowedBaseDir] != current[JSON_KEY_REST][JSON_KEY_FileAllowedBaseDir])
			throw std::invalid_argument("REST.FileAllowedBaseDir is startup-only: set it in config.yaml and restart the daemon");
	}
	m_context.configuration()->hotUpdateAndSave(json);

	LOG_INF << fname << "Configuration updated";
	message->reply(web::http::status_codes::OK, m_context.configuration()->AsJson());
}

void ConfigHandler::apiLabelsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, m_context.configuration()->getLabel()->AsJson());
}

void ConfigHandler::apiLabelAdd(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "ConfigHandler::apiLabelAdd() ";
	const auto &labelKey = params.at("key");

	if (auto it = message->m_query.find(HTTP_QUERY_KEY_label_value); it != message->m_query.end())
	{
		const auto &value = it->second;

		m_context.configuration()->getLabel()->addLabel(labelKey, value);
		m_context.configuration()->saveConfigToDisk();

		LOG_INF << fname << "Added label <" << labelKey << ":" << value << ">";
		message->reply(web::http::status_codes::OK, Utility::text2json("Add label success"));
	}
	else
	{
		LOG_WAR << fname << "Attempted to add label without value";
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("query value required"));
	}
}

void ConfigHandler::apiLabelDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "ConfigHandler::apiLabelDelete() ";
	const auto &labelKey = params.at("key");

	m_context.configuration()->getLabel()->delLabel(labelKey);
	m_context.configuration()->saveConfigToDisk();

	LOG_INF << fname << "Deleted label <" << labelKey << ">";
	message->reply(web::http::status_codes::OK, Utility::text2json("Label delete success"));
}

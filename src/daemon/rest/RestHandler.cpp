// src/daemon/rest/RestHandler.cpp
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <set>

#include <boost/algorithm/string_regex.hpp>

#include "../../common/DurationParse.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "../../common/os/linux.h"
#include "../Configuration.h"
#include "../Label.h"
#include "../ResourceCollection.h"
#include "../application/Application.h"
#include "../process/DockerApiProcess.h"
#include "../security/AuthReplicationTokens.h"
#include "../security/AuthorizationEngine.h"
#include "../security/HMACVerifier.h"
#include "../security/InternalCapability.h"
#include "../security/SecretProtector.h"
#include "../security/Security.h"
#include "../security/TenancyStore.h"
#include "../security/VaultClient.h"
#include "EventDispatcher.h"
#include "HttpRequest.h"
#include "PrometheusRest.h"
#include "ReplyContext.h"
#include "RestHandler.h"
#include "SseSink.h"
#include "FileUpload.h"

// Content-type constants
constexpr auto CONTENT_TYPE_HTML = "text/html; charset=utf-8";
constexpr auto CONTENT_TYPE_YAML = "application/x-yaml";
constexpr auto CONTENT_TYPE_SVG = "image/svg+xml";
constexpr auto CONTENT_TYPE_PNG = "image/png";

namespace
{

	// Shared path gate for both file endpoints; the jail and the daemon-tree
	// exclusion live in Utility::validateFilePath so every transport applies them.
	bool rejectFilePath(const std::shared_ptr<HttpRequest> &message, const std::string &file)
	{
		if (!Utility::validateFilePath(file, Configuration::instance()->getFileAllowedBaseDir()))
		{
			message->reply(web::http::status_codes::Forbidden, Utility::text2json(Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())));
			return true;
		}
		return false;
	}

	// Shared X-File-Path prologue of the file endpoints: replies (400/403) and
	// returns empty when the header is missing or the path fails the jail.
	std::optional<std::string> requiredFilePath(const std::shared_ptr<HttpRequest> &message)
	{
		if (0 == message->m_headers.count(HTTP_HEADER_KEY_file_path))
		{
			message->reply(web::http::status_codes::BadRequest, Utility::text2json("header 'X-File-Path' not found"));
			return std::nullopt;
		}
		const auto file = Utility::decodeHeaderFilePath(message->m_headers.find(HTTP_HEADER_KEY_file_path)->second);
		if (!FileUploadInfo::isPathLengthValid(file))
		{
			message->reply(web::http::status_codes::BadRequest, Utility::text2json("File path or filename is too long"));
			return std::nullopt;
		}
		if (rejectFilePath(message, file))
			return std::nullopt;
		return file;
	}

	// Keep immutable ownership and mutable presentation separate. This field is
	// added only to API responses; persistence and authorization continue to use
	// owner_principal_id exclusively.
	void addOwnerDisplayName(Json::Value &application)
	{
		if (!application.isObject())
			return;
		const auto ownerPrincipalId = GET_JSON_STR_VALUE(application, JSON_KEY_APP_owner_principal_id);
		if (ownerPrincipalId.empty())
			return;
		if (ownerPrincipalId == AuthorizationStore::systemPrincipalId())
		{
			application[JSON_KEY_APP_owner_display_name] = "system";
			return;
		}

		try
		{
			const auto principal = Security::instance()->principal(ownerPrincipalId)->asJson();
			const auto displayName = GET_JSON_STR_VALUE(principal, "display_name");
			if (!displayName.empty())
				application[JSON_KEY_APP_owner_display_name] = displayName;
		}
		catch (const std::exception &)
		{
			// Presentation data must not make an otherwise valid App response fail.
			// Clients fall back to the stable owner_principal_id.
		}
	}

	void addOwnerDisplayNames(Json::Value &applications)
	{
		if (!applications.isArray())
			return;
		for (auto &application : applications)
			addOwnerDisplayName(application);
	}

	// Workflow identifiers and secret_env keys share the schema's safe patterns.
	bool validWorkflowSecretIdentifier(const std::string &value)
	{
		return !value.empty() && value.size() <= 128 &&
			   std::all_of(value.begin(), value.end(),
						   [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
	}

	bool validWorkflowSecretKey(const std::string &value)
	{
		if (value.empty() || value.size() > 255)
			return false;
		if (!(std::isalpha(static_cast<unsigned char>(value[0])) || value[0] == '_'))
			return false;
		return std::all_of(value.begin(), value.end(),
						   [](unsigned char c) { return std::isalnum(c) || c == '_'; });
	}

	// Broker call bounds.
	constexpr std::size_t MAX_WORKFLOW_SECRET_ENTRIES = 128;
	constexpr std::size_t MAX_WORKFLOW_SECRET_VALUE_SIZE = 1024 * 1024;
	constexpr std::size_t MAX_WORKFLOW_SECRET_TOTAL_SIZE = 4 * 1024 * 1024;

	// Accepted application JSON keys; anything else is rejected instead of silently
	// dropped. Read-only view keys are ignored so get-modify-put round trips work.
	const std::set<std::string> &applicationInputKeys()
	{
		static const std::set<std::string> keys = {
			// writable definition
			JSON_KEY_APP_name,
			JSON_KEY_APP_namespace,
			"namespace_uid",
			JSON_KEY_APP_command,
			JSON_KEY_APP_docker_image,
			JSON_KEY_APP_docker_ports,
			JSON_KEY_APP_docker_volumes,
			JSON_KEY_APP_docker_network,
			JSON_KEY_APP_description,
			JSON_KEY_APP_working_dir,
			JSON_KEY_APP_health_check_cmd,
			JSON_KEY_APP_env,
			JSON_KEY_APP_secret_env,
			JSON_KEY_APP_metadata,
			JSON_KEY_APP_stdin,
			JSON_KEY_APP_behavior,
			JSON_KEY_APP_permission,
			JSON_KEY_APP_enabled,
			JSON_KEY_APP_system,
			JSON_KEY_APP_startup_phase,
			JSON_KEY_APP_depends_on,
			JSON_KEY_APP_shell,
			JSON_KEY_APP_session_login,
			JSON_KEY_APP_owner_principal_id,
			JSON_KEY_APP_owner, // legacy: rejected with its own message in FromJson
			JSON_KEY_APP_from_recover,
			JSON_KEY_APP_execution_user,
			JSON_KEY_APP_daily_limitation,
			JSON_KEY_APP_resource_limit,
			JSON_KEY_APP_stdout_backup_count,
			JSON_KEY_APP_stop_grace_period,
			JSON_KEY_APP_cron_schedule,
			JSON_KEY_APP_interval,
			JSON_KEY_APP_start_time,
			JSON_KEY_APP_end_time,
			// read-only echoes from the application view
			JSON_KEY_APP_owner_display_name,
			JSON_KEY_APP_pid,
			JSON_KEY_APP_pid_user,
			JSON_KEY_APP_return_code,
			JSON_KEY_APP_memory,
			JSON_KEY_APP_cpu,
			JSON_KEY_APP_fd,
			JSON_KEY_APP_pstree,
			JSON_KEY_APP_container_id,
			JSON_KEY_APP_health,
			JSON_KEY_APP_starts,
			JSON_KEY_APP_register_time,
			JSON_KEY_APP_last_start,
			JSON_KEY_APP_last_exit,
			JSON_KEY_APP_next_start_time,
			JSON_KEY_APP_last_error,
			JSON_KEY_APP_stdout_dispatched_bytes,
			"register_time_TEXT",
			"start_time_TEXT",
			"end_time_TEXT",
			"last_start_time_TEXT",
			"last_exit_time_TEXT",
			"next_start_time_TEXT",
			JSON_KEY_APP_waiting_for,
			JSON_KEY_APP_sandbox_mode,
			JSON_KEY_APP_sandbox_workdir,
			JSON_KEY_APP_task_id,
			JSON_KEY_APP_task_status,
			JSON_KEY_APP_stdout_file_count,
			"subscription_id",
		};
		return keys;
	}

	// Unknown keys of jsonApp, comma-joined; empty when all are known. A key matching a
	// known field once pluralized (docker_port → docker_ports) carries a "did you mean" hint.
	std::string unknownApplicationFields(const Json::Value &jsonApp)
	{
		const auto &known = applicationInputKeys();
		std::string unknown;
		for (const auto &key : jsonApp.getMemberNames())
		{
			if (known.count(key) != 0)
				continue;
			if (!unknown.empty())
				unknown += ", ";
			unknown += key;
			if (known.count(key + "s") != 0)
				unknown += " (did you mean \"" + key + "s\"?)";
		}
		return unknown;
	}

	bool isBuiltinNamespace(const std::string &name) { return name == "default" || name == "system"; }

	void requireNamespaceExists(const std::string &namespaceName)
	{
		if (!isValidNamespaceName(namespaceName))
			throw std::invalid_argument("invalid namespace name: " + namespaceName);
		if (!isBuiltinNamespace(namespaceName) && !TenancyStore::instance().namespaceExists(namespaceName))
			throw NotFoundException("namespace not found");
	}

	bool principalHasPermission(const std::string &principalId, const std::string &permission)
	{
		try
		{
			return Security::instance()->permissions(principalId).count(permission) != 0;
		}
		catch (const std::exception &)
		{
			return false;
		}
	}

	void requireSystemNamespaceAdmin(const std::string &principalId, const std::string &namespaceName,
									 const char *operation)
	{
		if (namespaceName != "system")
			return;
		if (principalHasPermission(principalId, PERMISSION_KEY_policy_set) ||
			principalHasPermission(principalId, PERMISSION_KEY_namespace_set))
			return;
		throw AuthorizationException(std::string("system namespace ") + operation +
									  " requires policy-set or namespace-set permission");
	}

	void requireSystemNamespaceReadAccess(const std::string &principalId, const std::string &namespaceName)
	{
		if (namespaceName != "system")
			return;
		if (principalHasPermission(principalId, PERMISSION_KEY_app_manage_all))
			return;
		throw AuthorizationException("system namespace access requires app-manage-all permission");
	}

	// The workflow engine keeps its legacy default-namespace Task RPC for clients
	// that do not send a namespace header.
	std::shared_ptr<Application> findTaskTargetApp(const std::string &appName, const std::string &namespaceName)
	{
		auto config = Configuration::instance();
		if (appName == WORKFLOW_APP_NAME && namespaceName == "default")
			return config->getApp(std::string(WORKFLOW_APP_NAME));
		return config->getAppInNamespace(appName, namespaceName);
	}

	// Route segment hardening shared by isUnsafeRouteValue and
	// requireSafeRouteSegment: empty, "." / "..", path separators, URL delimiters
	// and control characters.
	bool hasUnsafeRouteChars(const std::string &value)
	{
		if (value.empty() || value == "." || value == ".." || value.find('/') != std::string::npos ||
			value.find('\\') != std::string::npos || value.find('?') != std::string::npos ||
			value.find('#') != std::string::npos || value.find('%') != std::string::npos)
			return true;
		for (const unsigned char c : value)
			if (c < 0x20 || c == 0x7f)
				return true;
		return false;
	}

	bool isUnsafeRouteValue(const std::string &value) { return hasUnsafeRouteChars(value); }

	std::string decodeRouteSegment(const std::string &raw, const char *errorMessage)
	{
		std::string decoded;
		try
		{
			decoded = Utility::decodeURIComponent(raw);
		}
		catch (const std::exception &)
		{
			throw std::invalid_argument(errorMessage);
		}
		if (isUnsafeRouteValue(decoded))
			throw std::invalid_argument(errorMessage);
		return decoded;
	}

	// Exact route match groups, each percent-decoded once; throws 400 when the path does not match.
	std::vector<std::string> matchRouteGroups(const std::string &rawPath, const std::string &pattern,
											  const char *errorMessage)
	{
		boost::regex expression(pattern);
		boost::smatch what;
		if (!boost::regex_match(rawPath, what, expression))
			throw std::invalid_argument(errorMessage);
		std::vector<std::string> groups;
		for (std::size_t i = 1; i < what.size(); ++i)
			groups.push_back(decodeRouteSegment(what[i].str(), errorMessage));
		return groups;
	}

	bool isSyntheticSubject(const std::string &name)
	{
		return Utility::startWith(name, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX) || Utility::startWith(name, "internal:");
	}

	void validatePrincipalSubject(const std::string &kind, const std::string &name)
	{
		if (isSyntheticSubject(name))
			return;
		std::shared_ptr<AuthorizationPrincipal> principal;
		try
		{
			principal = Security::instance()->principal(name);
		}
		catch (const NotFoundException &)
		{
			throw ConflictException("subject principal does not exist: " + name);
		}
		if (!principal || !principal->active())
			throw ConflictException("subject principal is not active: " + name);
		if (kind == "service" && principal->kind() != Principal::Kind::Service)
			throw std::invalid_argument("service subject must reference a service principal: " + name);
	}

	void validateBindingSubjects(const Json::Value &subjects)
	{
		if (!subjects.isArray() || subjects.empty())
			throw std::invalid_argument("binding requires a non-empty subjects array");
		for (const auto &subject : subjects)
		{
			if (!subject.isObject())
				throw std::invalid_argument("binding subject must be an object");
			const auto kind = Utility::stdStringTrim(JSON::optionalString(subject, "kind"));
			const auto name = Utility::stdStringTrim(JSON::optionalString(subject, "name"));
			if (kind != "principal" && kind != "group" && kind != "service")
				throw std::invalid_argument("unknown binding subject kind: " + kind);
			if (name.empty())
				throw std::invalid_argument("binding subject name must not be empty");
			if (kind == "group")
			{
				try
				{
					TenancyStore::instance().groupJson(name);
				}
				catch (const NotFoundException &)
				{
					throw ConflictException("group does not exist: " + name);
				}
			}
			else
			{
				validatePrincipalSubject(kind, name);
			}
		}
	}

	void validateGroupMembers(const Json::Value &members)
	{
		if (!members.isArray())
			throw std::invalid_argument("members must be an array");
		for (const auto &member : members)
		{
			if (!member.isString() || member.asString().empty())
				throw std::invalid_argument("members entries must be non-empty strings");
			validatePrincipalSubject("principal", member.asString());
		}
	}

	
	bool hasNamespaceAdminBinding(const std::string &principalId, const std::string &namespaceName)
	{
		return TenancyStore::instance().hasNamespaceAdminBinding(principalId, namespaceName);
	}

	void requireSafeRouteSegment(const std::string &value, const char *label)
	{
		// Stricter than isUnsafeRouteValue: also rejects a ".." substring anywhere
		// in the segment (e.g. "a..b"), not just the exact "." / ".." segments.
		if (value.find("..") != std::string::npos || hasUnsafeRouteChars(value))
			throw std::invalid_argument(std::string("invalid ") + label);
	}

	// Rewrite a namespace app sub-resource request to its legacy path and pin the
	// namespace, so the legacy handler runs unchanged.
	void delegateNamespaceAppRequest(const std::shared_ptr<HttpRequest> &message, const char *namespaceRoute,
									 const std::string &legacySuffix)
	{
		const auto groups = matchRouteGroups(message->m_relative_uri, namespaceRoute, "Invalid request path");
		const auto namespaceName = groups.at(0);
		const auto appName = groups.at(1);
		requireSafeRouteSegment(namespaceName, "namespace name");
		requireSafeRouteSegment(appName, "application name");
		message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName) + legacySuffix;
		message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
		message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	}

	bool validResourceNamePattern(const std::string &name)
	{
		return !name.empty() && name.find_first_of("*?[](){}|^$+\\") == std::string::npos;
	}

	const std::set<std::string> &knownPolicyActions()
	{
		static const std::set<std::string> actions = []()
		{
			const auto &list = AuthorizationEngine::actionsForResource("apps");
			return std::set<std::string>(list.begin(), list.end());
		}();
		return actions;
	}

	Json::Value validatePolicyRules(const Json::Value &rules)
	{
		if (!rules.isArray() || rules.empty())
			throw std::invalid_argument("role rules must be a non-empty array");
		Json::Value normalized(Json::arrayValue);
		for (const auto &rule : rules)
		{
			if (!rule.isObject())
				throw std::invalid_argument("role rule must be an object");
			JSON::rejectUnknownFields(rule, {"resources", "actions", "resourceNames"}, "rule");
			if (!rule.isMember("resources") || !rule["resources"].isArray() || rule["resources"].empty())
				throw std::invalid_argument("role rule requires a non-empty resources array");
			if (!rule.isMember("actions") || !rule["actions"].isArray() || rule["actions"].empty())
				throw std::invalid_argument("role rule requires a non-empty actions array");
			Json::Value resources(Json::arrayValue);
			Json::Value actions(Json::arrayValue);
			std::set<std::string> resourceSet;
			std::set<std::string> seen;
			for (const auto &resource : rule["resources"])
			{
				if (!resource.isString() || resource.asString() != "apps")
					throw std::invalid_argument("unknown resource type in role rule");
				if (seen.insert(resource.asString()).second)
					resources.append(resource.asString());
				resourceSet.insert(resource.asString());
			}
			seen.clear();
			for (const auto &action : rule["actions"])
			{
				if (!action.isString() || knownPolicyActions().count(action.asString()) == 0)
					throw std::invalid_argument("unknown action in role rule");
				const auto name = action.asString();
				if ((name == "output" || name == "subscribe" || name == "run" || name == "task" ||
					 name == "control" || name == "delete") &&
					resourceSet.count("apps") == 0)
					throw std::invalid_argument("action is not valid for the role resources: " + name);
				if (seen.insert(name).second)
					actions.append(name);
			}
			Json::Value item(Json::objectValue);
			item["resources"] = std::move(resources);
			item["actions"] = std::move(actions);
			if (rule.isMember("resourceNames") && !rule["resourceNames"].isNull())
			{
				if (!rule["resourceNames"].isArray())
					throw std::invalid_argument("resourceNames must be an array");
				Json::Value names(Json::arrayValue);
				std::set<std::string> seenNames;
				for (const auto &name : rule["resourceNames"])
				{
					if (!name.isString() || !validResourceNamePattern(name.asString()))
						throw std::invalid_argument("resourceNames must be exact names without wildcards or regex");
					if (seenNames.insert(name.asString()).second)
						names.append(name.asString());
				}
				if (names.empty())
					throw std::invalid_argument("resourceNames must not be empty");
				item["resourceNames"] = std::move(names);
			}
			normalized.append(std::move(item));
		}
		return normalized;
	}

	void requireEngineDecision(const std::string &principalId, const std::string &action,
							   const std::string &resourceType, const std::string &namespaceName,
							   const std::string &resourceName = "", const std::string &ownerPrincipalId = "",
							   int legacyPermission = 11, bool concreteResource = true)
	{
		AuthorizationEngine::Request request;
		request.principalId = principalId;
		request.action = action;
		request.resourceType = resourceType;
		request.namespaceName = namespaceName;
		request.resourceName = resourceName;
		request.ownerPrincipalId = ownerPrincipalId;
		request.legacyPermission = legacyPermission;
		request.concreteResource = concreteResource;
		if (!AuthorizationEngine::instance().decide(request).allow)
		{
			throw AuthorizationException(Utility::stringFormat("Principal <%s> is not allowed to <%s> %s in namespace <%s>",
															   principalId.c_str(), action.c_str(), resourceType.c_str(),
															   namespaceName.c_str()));
		}
	}

	// The principal PATCH body's writable keys. Identity claims (display_name/email)
	// come from the verified token only, so a body key outside this set is a typo
	// and must fail loudly instead of silently doing nothing.
	std::string unknownPrincipalFields(const Json::Value &definition)
	{
		static const std::set<std::string> keys{"status", "execution_user", "roles", "sandbox",
												"kind", "issuer", "subject"};
		std::string unknown;
		for (const auto &key : definition.getMemberNames())
		{
			if (keys.count(key) != 0)
				continue;
			if (!unknown.empty())
				unknown += ", ";
			unknown += key;
		}
		return unknown;
	}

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

	// Packaged workflow roles (authorization.yaml) admitted by the run_task gate.
	constexpr auto WORKFLOW_RUNNER_ROLE = "appmesh-workflow-runner";

	// Whether the caller holds a workflow role: the packaged runner role or the
	// workflow-admin permission. Store lookups throw for an unprovisioned
	// principal; such a caller simply falls back to the owner/EDIT gate.
	bool hasWorkflowTaskRole(const std::string &principalId)
	{
		try
		{
			if (const auto principal = Security::instance()->principal(principalId);
				principal && principal->roles().count(WORKFLOW_RUNNER_ROLE) != 0)
				return true;
			return Security::instance()->permissions(principalId).count(PERMISSION_KEY_workflow_admin) != 0;
		}
		catch (const std::exception &)
		{
			return false;
		}
	}

	// Sync-run held request: HttpRequestAutoCleanup's client-disconnect abort and
	// post-reply app cleanup, plus the task RPC's explicit 408 at the requested
	// timeout. The run's own completion reply must not beat the timeout past it:
	// a container teardown (stop/kill/delete/log archive) trails the timeout kill
	// by seconds, and today's completion then answers a success-shaped 200-empty
	// long after the caller asked to wait.
	constexpr std::int64_t SYNC_RUN_REPLY_GRACE_MS = 1500;
	// TimerHandler must stay public: the timer registry binds this object through
	// its enable_shared_from_this base, which private inheritance would break.
	class HttpRequestSyncRun final : public HttpRequestAutoCleanup, public TimerHandler
	{
	public:
		HttpRequestSyncRun(const std::shared_ptr<HttpRequest> &message, const std::shared_ptr<Application> &appObj)
			: HttpRequestAutoCleanup(message, appObj), m_timerResponseId(INVALID_TIMER_ID), m_httpRequestReplyFlag(false)
		{
		}

		~HttpRequestSyncRun() override
		{
			// Same leak guard as HttpRequestWithTimeout: the gate makes this a no-op once any reply went out.
			HttpRequest::reply(web::http::status_codes::ServiceUnavailable);
		}

		void initTimeout(int timeoutSeconds)
		{
			if (timeoutSeconds <= 0)
				return;
			// The grace period lets the engine's own timeout kill land first and reply
			// with the real exit code (process exit is sub-millisecond); only teardowns
			// that keep trailing past it fall through to the 408.
			registerTimer(m_timerResponseId, 1000L * timeoutSeconds + SYNC_RUN_REPLY_GRACE_MS, 0, "HttpRequestSyncRun",
						  std::bind(&HttpRequestSyncRun::onTimerResponse, this));
		}

		// A rejected start owns no run: cancel the timeout and suppress the
		// destructor's bare 503, so handleRest answers the rethrown failure once
		// with its real status and reason.
		void abandonFailedStart()
		{
			cancelTimer(m_timerResponseId);
			m_httpRequestReplyFlag.store(true);
		}

	private:
		bool onTimerResponse()
		{
			HttpRequest::reply(web::http::status_codes::RequestTimeout,
							   Utility::text2json("run timed out: the application did not finish within the requested timeout"));
			return false;
		}

		bool reply(const std::string &requestUri, const std::string &uuid, const std::vector<std::uint8_t> &body,
				   const std::map<std::string, std::string> &headers, const web::http::status_code &status,
				   const std::string &bodyType) const override
		{
			// Same pattern as HttpRequestWithTimeout: cancel the timeout from the reply path (mutable
			// member keeps the id non-const; the const_cast covers the non-const cancelTimer method).
			const_cast<HttpRequestSyncRun *>(this)->cancelTimer(m_timerResponseId);
			if (!m_httpRequestReplyFlag.exchange(true))
				return HttpRequest::reply(requestUri, uuid, body, headers, status, bodyType);
			return false;
		}

		mutable std::atomic_long m_timerResponseId;
		mutable std::atomic<bool> m_httpRequestReplyFlag;
	};
}


RestHandler::RestHandler() : m_metrics(std::make_shared<PrometheusRest>())
{
	// Static content handlers
	bindRestMethod(web::http::methods::GET, "/swagger/", std::bind(&RestHandler::apiSwagger, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, "/openapi.yaml",
				   std::bind(&RestHandler::apiOpenApi, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, "/index.html", std::bind(&RestHandler::apiIndex, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, "/", std::bind(&RestHandler::apiIndex, this, std::placeholders::_1));

	// 1. Authentication
	bindRestMethod(web::http::methods::GET, REST_PATH_AUTH_CONFIG,
				   std::bind(&RestHandler::apiAuthConfig, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_LOGO, std::bind(&RestHandler::apiLogo, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_FAVICON,
				   std::bind(&RestHandler::apiFavicon, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_OAUTH_CALLBACK,
				   std::bind(&RestHandler::apiOauthCallback, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_PROTECTED_RESOURCE_METADATA,
				   std::bind(&RestHandler::apiProtectedResourceMetadata, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_INTERNAL_WORKFLOW_CAPABILITY,
				   std::bind(&RestHandler::apiWorkflowCapability, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_INTERNAL_WORKFLOW_CLEANUP_ORPHANS,
				   std::bind(&RestHandler::apiWorkflowCleanupOrphans, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_INTERNAL_WORKFLOW_REGISTRY,
				   std::bind(&RestHandler::apiWorkflowRegistry, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_INTERNAL_WORKFLOW_SECRET,
				   std::bind(&RestHandler::apiWorkflowSecret, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_INTERNAL_AGENT_CONTAINER_EVENT,
				   std::bind(&RestHandler::apiAgentContainerEvent, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_ENROLL_FIRST_ADMIN,
				   std::bind(&RestHandler::apiEnrollFirstAdmin, this, std::placeholders::_1));

	// 2. View Application
	bindRestMethod(web::http::methods::GET, REST_PATH_APP_VIEW,
				   std::bind(&RestHandler::apiAppView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_APP_OUT_VIEW,
				   std::bind(&RestHandler::apiAppOutputView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_APP_ALL_VIEW,
				   std::bind(&RestHandler::apiAppsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_APP_HEALTH,
				   std::bind(&RestHandler::apiHealth, this, std::placeholders::_1));

	// 3. Cloud Application
	bindRestMethod(web::http::methods::GET, REST_PATH_CLOUD_RESOURCES_VIEW,
				   std::bind(&RestHandler::apiCloudResourceView, this, std::placeholders::_1));

	// 4. Manage Application
	bindRestMethod(web::http::methods::PUT, REST_PATH_APP_ADD,
				   std::bind(&RestHandler::apiAppAdd, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_ENABLE,
				   std::bind(&RestHandler::apiAppEnable, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_DISABLE,
				   std::bind(&RestHandler::apiAppDisable, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_APP_DELETE,
				   std::bind(&RestHandler::apiAppDelete, this, std::placeholders::_1));

	// 5. Operate Application
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_RUN,
				   std::bind(&RestHandler::apiRun, this, std::placeholders::_1));
	// The /task regex is a strict full match, but keep the longer paths bound
	// first so the dispatch table reads most-specific-first.
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_TASK_STREAM,
				   std::bind(&RestHandler::apiSendTaskStream, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_TASK_PARTIAL,
				   std::bind(&RestHandler::apiSendTaskPartial, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_INPUT,
				   std::bind(&RestHandler::apiAppInput, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_TASK,
				   std::bind(&RestHandler::apiSendTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_APP_TASK,
				   std::bind(&RestHandler::apiDeleteTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_APP_TASK,
				   std::bind(&RestHandler::apiFetchTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_APP_TASK,
				   std::bind(&RestHandler::apiReplyTask, this, std::placeholders::_1));

	// 6. File Management
	bindRestMethod(web::http::methods::GET, REST_PATH_FILE_DOWNLOAD,
				   std::bind(&RestHandler::apiFileDownload, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_FILE_UPLOAD,
				   std::bind(&RestHandler::apiFileUpload, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_FILE_DELETE,
				   std::bind(&RestHandler::apiFileDelete, this, std::placeholders::_1));

	// 7. Label Management
	bindRestMethod(web::http::methods::GET, REST_PATH_LABEL_VIEW_ALL,
				   std::bind(&RestHandler::apiLabelsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_LABEL_ADD,
				   std::bind(&RestHandler::apiLabelAdd, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_LABEL_DELETE,
				   std::bind(&RestHandler::apiLabelDelete, this, std::placeholders::_1));

	// 8. Config
	bindRestMethod(web::http::methods::GET, REST_PATH_CONFIG_VIEW,
				   std::bind(&RestHandler::apiBasicConfigView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_CONFIG_SET,
				   std::bind(&RestHandler::apiBasicConfigSet, this, std::placeholders::_1));

	// 9. Security
	bindRestMethod(web::http::methods::GET, REST_PATH_PRINCIPAL_SELF,
				   std::bind(&RestHandler::apiPrincipalSelf, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_PRINCIPALS,
				   std::bind(&RestHandler::apiPrincipalsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PATCH, REST_PATH_PRINCIPAL,
				   std::bind(&RestHandler::apiPrincipalUpdate, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_PRINCIPAL,
				   std::bind(&RestHandler::apiPrincipalDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_ROLE_VIEW_ALL,
				   std::bind(&RestHandler::apiRolesView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_AUTH_REPLICATION_POLICY,
				   std::bind(&RestHandler::apiAuthReplicationPolicy, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_AUTH_REPLICATION_STATUS,
				   std::bind(&RestHandler::apiAuthReplicationStatus, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_SEC_ROLE_UPDATE,
				   std::bind(&RestHandler::apiRoleUpdate, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_SEC_ROLE_DELETE,
				   std::bind(&RestHandler::apiRoleDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_PRINCIPAL_PERMISSIONS,
				   std::bind(&RestHandler::apiPrincipalPermissionsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_API_KEYS,
				   std::bind(&RestHandler::apiApiKeysView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_SEC_API_KEYS,
				   std::bind(&RestHandler::apiApiKeyIssue, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_SEC_API_KEY,
				   std::bind(&RestHandler::apiApiKeyDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_PERM_VIEW_ALL,
				   std::bind(&RestHandler::apiPermissionsView, this, std::placeholders::_1));

	// 10. metrics
	bindRestMethod(web::http::methods::GET, METRIC_PATH,
				   std::bind(&RestHandler::apiRestMetrics, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_PROMETHEUS_METRICS,
				   std::bind(&RestHandler::apiRestMetrics, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_RESOURCE_VIEW,
				   std::bind(&RestHandler::apiResourceView, this, std::placeholders::_1));

	// 11. Subscribe
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_SUBSCRIBE,
				   std::bind(&RestHandler::apiAppSubscribe, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_APP_SUBSCRIBE_ALL,
				   std::bind(&RestHandler::apiAppSubscribe, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_APP_SUBSCRIBE,
				   std::bind(&RestHandler::apiAppUnsubscribe, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_APP_SUBSCRIBE_ALL,
				   std::bind(&RestHandler::apiAppUnsubscribe, this, std::placeholders::_1));

	// 12. Multi-tenancy
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACES,
				   std::bind(&RestHandler::apiNamespacesView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACES,
				   std::bind(&RestHandler::apiNamespaceCreate, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE,
				   std::bind(&RestHandler::apiNamespaceView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE,
				   std::bind(&RestHandler::apiNamespaceDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APPS,
				   std::bind(&RestHandler::apiNamespaceAppsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APP,
				   std::bind(&RestHandler::apiNamespaceAppView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_APP,
				   std::bind(&RestHandler::apiNamespaceAppAdd, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_APP,
				   std::bind(&RestHandler::apiNamespaceAppDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APPS,
				   std::bind(&RestHandler::apiNamespaceAppsAdd, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_RUN,
				   std::bind(&RestHandler::apiNamespaceAppRun, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APP_OUTPUT,
				   std::bind(&RestHandler::apiNamespaceAppOutputView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_ENABLE,
				   std::bind(&RestHandler::apiNamespaceAppEnable, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_DISABLE,
				   std::bind(&RestHandler::apiNamespaceAppDisable, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_NAMESPACE_APP_TASK,
				   std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_APP_TASK,
				   std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_APP_TASK,
				   std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_APP_TASK,
				   std::bind(&RestHandler::apiNamespaceAppTask, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_ROLES,
				   std::bind(&RestHandler::apiNamespaceRolesView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_ROLE,
				   std::bind(&RestHandler::apiNamespaceRoleView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_ROLE,
				   std::bind(&RestHandler::apiNamespaceRolePut, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_ROLE,
				   std::bind(&RestHandler::apiNamespaceRoleDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_BINDINGS,
				   std::bind(&RestHandler::apiNamespaceBindingsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_BINDINGS_EFFECTIVE,
				   std::bind(&RestHandler::apiNamespaceBindingsEffective, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_NAMESPACE_BINDING,
				   std::bind(&RestHandler::apiNamespaceBindingView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_NAMESPACE_BINDING,
				   std::bind(&RestHandler::apiNamespaceBindingPut, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_NAMESPACE_BINDING,
				   std::bind(&RestHandler::apiNamespaceBindingDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_GROUPS,
				   std::bind(&RestHandler::apiGroupsView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_GROUP,
				   std::bind(&RestHandler::apiGroupView, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::PUT, REST_PATH_SEC_GROUP,
				   std::bind(&RestHandler::apiGroupPut, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::DEL, REST_PATH_SEC_GROUP,
				   std::bind(&RestHandler::apiGroupDelete, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::GET, REST_PATH_SEC_POLICY,
				   std::bind(&RestHandler::apiPolicyExport, this, std::placeholders::_1));
	bindRestMethod(web::http::methods::POST, REST_PATH_SEC_POLICY_APPLY,
				   std::bind(&RestHandler::apiPolicyApply, this, std::placeholders::_1));
}

RestHandler::~RestHandler()
{
	const static char fname[] = "RestHandler::~RestHandler() ";
	LOG_INF << fname << "RestHandler destroyed";
}

RestHandler *RestHandler::instance()
{
	static RestHandler inst;
	return &inst;
}

std::string RestHandler::normalizedHttpRoute(
	const std::string &path,
	const std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> *preferredFunctions) const
{
	typedef std::map<std::string, std::function<void(const std::shared_ptr<HttpRequest> &)>> RestFunctions;
	// Same precedence as handleRest: the exact key outranks the regex pass so the
	// metric label of a literal route sharing a prefix with a pattern stays its own.
	auto findPattern = [&](const RestFunctions &functions) -> std::string
	{
		for (const auto &entry : functions)
		{
			if (path == entry.first)
				return entry.first;
		}
		for (const auto &entry : functions)
		{
			if (boost::regex_match(path, m_restRegexCache.at(entry.first)))
				return entry.first;
		}
		return {};
	};

	std::string pattern;
	if (preferredFunctions)
		pattern = findPattern(*preferredFunctions);
	else
	{
		for (const auto *functions :
			 {&m_restGetFunctions, &m_restPutFunctions, &m_restPostFunctions, &m_restPatchFunctions, &m_restDelFunctions})
		{
			pattern = findPattern(*functions);
			if (!pattern.empty())
				break;
		}
	}
	if (pattern.empty())
		return "unmatched";

	const std::string capture = "([^/\\*]+)";
	std::string normalized = pattern;
	std::size_t position = 0;
	while ((position = normalized.find(capture, position)) != std::string::npos)
	{
		normalized.replace(position, capture.size(), ":param");
		position += 6;
	}
	// Anchors are regex syntax, not route text; keep them out of the metric label.
	if (!normalized.empty() && normalized.front() == '^')
		normalized.erase(normalized.begin());
	if (!normalized.empty() && normalized.back() == '$')
		normalized.pop_back();
	return normalized;
}

void RestHandler::observeHttpRequest(const std::shared_ptr<HttpRequest> &message)
{
	const auto queryPosition = message->m_relative_uri.find('?');
	auto path = message->m_relative_uri.substr(0, queryPosition);
	for (auto pos = path.find("//"); pos != std::string::npos; pos = path.find("//", pos))
		path.erase(pos, 1);
	if (path == METRIC_PATH || path == METRIC_APP_PATH)
		return;

	const auto *routes = &m_restGetFunctions;
	bool matchRoute = true;
	std::string method = "OTHER";
	if (message->m_method == web::http::methods::GET || message->m_method == web::http::methods::HEAD)
	{
		routes = &m_restGetFunctions;
		method = message->m_method;
	}
	else if (message->m_method == web::http::methods::PUT)
	{
		routes = &m_restPutFunctions;
		method = message->m_method;
	}
	else if (message->m_method == web::http::methods::POST)
	{
		routes = &m_restPostFunctions;
		method = message->m_method;
	}
	else if (message->m_method == web::http::methods::PATCH)
	{
		routes = &m_restPatchFunctions;
		method = message->m_method;
	}
	else if (message->m_method == web::http::methods::DEL)
	{
		routes = &m_restDelFunctions;
		method = message->m_method;
	}
	else if (message->m_method == web::http::methods::OPTIONS)
	{
		routes = nullptr;
		method = message->m_method;
	}
	else
	{
		matchRoute = false;
	}

	auto route = matchRoute ? normalizedHttpRoute(path, routes) : std::string("unmatched");
	const auto started = std::chrono::steady_clock::now();
	const auto metrics = m_metrics;
	m_metrics->httpRequestStarted(method, route);
	message->setReplyMetricCallback(
		[metrics, method, route = std::move(route), started](int status)
		{
			const auto duration = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
			metrics->httpRequestFinished(method, route, status, duration);
		});
}

std::shared_ptr<CounterMetric> RestHandler::createPromCounter(const std::string &metricName, const std::string &metricHelp,
															  const std::map<std::string, std::string> &labels)
{
	return m_metrics->createPromCounter(metricName, metricHelp, labels);
}

std::shared_ptr<GaugeMetric> RestHandler::createPromGauge(const std::string &metricName, const std::string &metricHelp,
														  const std::map<std::string, std::string> &labels)
{
	return m_metrics->createPromGauge(metricName, metricHelp, labels);
}

uint64_t RestHandler::prometheusScrapeGeneration() const { return m_metrics->scrapeGeneration(); }

void RestHandler::refreshPrometheusProcessMetrics(void *processSnapshot)
{
	m_metrics->refreshProcessMetrics(processSnapshot);
}

// Static content serving utilities
const std::string &RestHandler::getOpenApiContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "openapi.yaml").string());
	return content;
}

const std::string &RestHandler::getLogoContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "logo.svg").string());
	return content;
}

const std::string &RestHandler::getFaviconContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "favicon.png").string());
	return content;
}

const std::string &RestHandler::getIndexHtmlContent()
{
	static const std::string content =
		Utility::readFileCpp((fs::path(Utility::getHomeDir()) / "script" / "index.html").string());
	return content;
}

// Static content handlers
void RestHandler::apiOpenApi(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiOpenApi() ";
	LOG_DBG << fname << "Serving OpenAPI specification";

	std::string content = getOpenApiContent();
	message->reply(web::http::status_codes::OK, content, CONTENT_TYPE_YAML);
}

// Branding asset for the authentication-service login page: frontend.logoURL
// in dex.yaml is issuer-path relative, and public entries proxy it here, so
// the asset follows whatever host and port the browser used. Public like the
// login page itself.
void RestHandler::apiLogo(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiLogo() ";
	LOG_DBG << fname << "Serving logo";

	std::string content = getLogoContent();
	message->reply(web::http::status_codes::OK, content, CONTENT_TYPE_SVG);
}

void RestHandler::apiFavicon(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiFavicon() ";
	LOG_DBG << fname << "Serving favicon";

	std::string content = getFaviconContent();
	message->reply(web::http::status_codes::OK, content, CONTENT_TYPE_PNG);
}

// Static relay page for the browser OAuth callback. Byte-identical copy in the
// Go agent (auth_relay.go); change both together.
constexpr auto OAUTH_CALLBACK_RELAY_HTML = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<title>App Mesh sign-in</title>
</head>
<body>
<p id="message">Completing the sign-in.</p>
<script>
(function () {
  "use strict";
  var fail = function () {
    document.getElementById("message").textContent =
      "The sign-in link is not valid. Start the sign-in again from the App Mesh page.";
  };
  var query = new URLSearchParams(window.location.search);
  var state = query.get("state");
  var code = query.get("code");
  if (!state || !code) {
    fail();
    return;
  }
  var decoded = state.replace(/-/g, "+").replace(/_/g, "/");
  while (decoded.length % 4 !== 0) {
    decoded += "=";
  }
  var payload;
  try {
    payload = JSON.parse(atob(decoded));
  } catch (error) {
    fail();
    return;
  }
  var target;
  try {
    target = new URL(payload && typeof payload.o === "string" ? payload.o : "");
  } catch (error) {
    target = null;
  }
  if (!target || (target.protocol !== "https:" && target.protocol !== "http:") || !target.host) {
    fail();
    return;
  }
  window.location.replace(target.origin + "/oauth/callback" + window.location.search);
})();
</script>
</body>
</html>)HTML";

// The relay page runs one pinned inline script; the daemon-wide
// "default-src 'none'" CSP would block it, so this response overrides the
// policy with the script's SHA-256 hash (base64 of the exact bytes between
// <script> and </script>, leading and trailing newlines included). Byte-identical
// copy in the Go agent (auth_relay.go); the hash must match on both sides.
constexpr auto OAUTH_CALLBACK_RELAY_CSP =
	"default-src 'none'; script-src 'sha256-WJHBkicVdWDq2OxtXiYCx4BCaK7EV2KyjwBP8/UzM6Q='; frame-ancestors 'none'";

// The browser lands on <browser_entry-origin>/oauth/callback after the
// authorization-code flow. The static page hands the unchanged query string to
// the web UI origin carried in the state parameter, and only to the fixed
// /oauth/callback path on that origin. PKCE keeps a relayed code useless to any
// other origin. Public like the login page itself.
void RestHandler::apiOauthCallback(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiOauthCallback() ";
	LOG_DBG << fname << "Serving the OAuth callback relay page";

	std::string content(OAUTH_CALLBACK_RELAY_HTML);
	std::map<std::string, std::string> headers;
	headers[web::http::header_names::content_security_policy] = OAUTH_CALLBACK_RELAY_CSP;
	message->reply(web::http::status_codes::OK, content, headers, CONTENT_TYPE_HTML);
}

void RestHandler::apiSwagger(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiSwagger() ";
	LOG_DBG << fname << "Redirecting to Swagger UI";

	auto host = message->m_headers.get(web::http::header_names::host);

	// The openapi URL must use the scheme this daemon actually serves.
	const std::string scheme = Configuration::instance()->getSslEnabled() ? "https" : "http";
	std::string swaggerUrl = "https://petstore.swagger.io/?url=" + scheme + "://" + host + "/openapi.yaml";
	std::map<std::string, std::string> headers;
	headers[web::http::header_names::location] = std::move(swaggerUrl);

	std::string emptyBody;
	message->reply(web::http::status_codes::TemporaryRedirect, emptyBody, headers, CONTENT_TYPE_HTML);
}

void RestHandler::apiIndex(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiIndex() ";
	LOG_DBG << fname << "Serving index.html";

	std::string content = getIndexHtmlContent();
	std::map<std::string, std::string> headers;
	// The page is a static installed file (no reflection, operators may customize
	// it), so inline style/script is allowed here only; everything else stays denied.
	headers[web::http::header_names::content_security_policy] =
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'";
	message->reply(web::http::status_codes::OK, content, headers, CONTENT_TYPE_HTML);
}

void RestHandler::checkAppAccessPermission(const std::shared_ptr<HttpRequest> &message,
										   const std::shared_ptr<Application> &app, const std::string &action,
										   const std::string &authenticatedPrincipal)
{
	const auto tokenUser = authenticatedPrincipal.empty() ? permissionCheck(message, "") : authenticatedPrincipal;
	if (!app)
		throw NotFoundException("Application not found");
	const auto &appName = app->getName();
	AuthorizationEngine::Request request;
	request.principalId = tokenUser;
	request.action = action;
	request.resourceType = "apps";
	request.namespaceName = app->getNamespace();
	request.resourceName = appName;
	request.ownerPrincipalId = app->getOwnerPrincipalId();
	request.legacyPermission = app->getOwnerPermission();
	if (!AuthorizationEngine::instance().decide(request).allow)
	{
		throw AuthorizationException(Utility::stringFormat("Principal <%s> is not allowed to <%s> app <%s>",
														   tokenUser.c_str(), action.c_str(), appName.c_str()));
	}
	const bool readAction = AuthorizationEngine::isLegacyReadAction(action);
	if (!readAction && appName == SEPARATE_AGENT_APP_NAME)
	{
		throw std::invalid_argument("REST service application is not allowed to <EDIT>");
	}
}

long RestHandler::getHttpQueryValue(const HttpRequest &message, const std::string &key, long defaultValue, long min,
									long max)
{
	long rt = defaultValue;
	if (auto it = message.m_query.find(key); it != message.m_query.end())
	{
		rt = DurationParse::parse(it->second);
		// Negative is never valid for these params; fall back to default so it can't wrap
		// into size_t or drive negative offsets/overflowing timers downstream.
		if (rt < 0)
			rt = defaultValue;
		else if (min < max && (rt < min || rt > max))
			rt = defaultValue;
	}
	return rt;
}

long RestHandler::getHttpQueryPosition(const HttpRequest &message, const std::string &key, long defaultValue, long min,
									   long max)
{
	// Positions and indices are plain integers (byte offsets, nanosecond log
	// cursors), not durations: the duration parser rejects values beyond int
	// range, which a cursor legitimately exceeds.
	long rt = defaultValue;
	if (auto it = message.m_query.find(key); it != message.m_query.end())
	{
		try
		{
			rt = std::stoll(it->second);
		}
		catch (const std::exception &)
		{
			rt = defaultValue;
		}
		if (rt < 0)
			rt = defaultValue;
		else if (min < max && (rt < min || rt > max))
			rt = defaultValue;
	}
	return rt;
}

std::string RestHandler::getHttpQueryString(const HttpRequest &message, const std::string &key)
{
	const static char fname[] = "RestHandler::getHttpQueryString() ";

	std::string rt;
	if (auto it = message.m_query.find(key); it != message.m_query.end())
	{
		rt = it->second;
	}
	LOG_DBG << fname << "Query parameter <" << key << "> = <" << rt << ">";
	return rt;
}

bool RestHandler::isSyncRunRequest(const HttpRequest &message)
{
	// Key presence is not enough: ?sync=0 explicitly means async. Every face
	// parses the query into the same map (parseRawQuery / frame serialization),
	// so a plain value comparison keeps REST, TCP and WebSocket identical.
	const auto it = message.m_query.find("sync");
	return it != message.m_query.end() && it->second == "1";
}

std::string RestHandler::regexSearch(const std::string &value, const char *expr, const char *clientError)
{
	const static char fname[] = "RestHandler::regexSearch() ";

	std::string result;
	boost::regex expression(expr);
	boost::smatch what;
	if (boost::regex_match(value, what, expression) && what.size() > 1)
	{
		// NOTE: start from position 1, skip the REST patch prefix
		for (size_t i = 1; i < what.size(); ++i)
		{
			if (what[i].matched)
			{
				result = Utility::stdStringTrim(what[i].str());
				if (result.length())
				{
					if (isUnsafeRouteValue(result))
					{
						LOG_WAR << fname << "Unsafe decoded route value from path <" << value << "> for regex expression: <"
								<< expr << ">";
						throw std::invalid_argument(clientError);
					}
					return result;
				}
				LOG_WAR << fname << "Found empty data from path <" << value << "> for regex expression: <" << expr << ">";
				throw std::invalid_argument("No data found from path for regex search");
			}
		}
	}
	// The regex details stay in the log; the client sees a neutral message.
	LOG_WAR << fname << "Failed to parse data from path <" << value << "> for regex expression: <" << expr << ">";
	throw std::invalid_argument(clientError);
}

void RestHandler::apiAppEnable(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application control");
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_ENABLE);
	auto config = Configuration::instance();
	const auto app = config->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "control", principalId);
	// A run instance is a one-shot execution: enable/disable is a registration
	// concept and would silently do nothing here.
	if (app->isOneShot())
		throw ConflictException(Utility::stringFormat(
			"application <%s> is a one-shot run instance; enable/disable only applies to registered applications",
			appName.c_str()));
	bool stale = false;
	{
		const auto mutation = config->lockAppMutation();
		if (!config->isCurrentApp(appName, app))
			stale = true;
		else
			config->enableApp(appName);
	}
	if (stale)
	{
		message->reply(web::http::status_codes::Conflict);
		return;
	}
	// Invoke the scheduler pass immediately like registration does, so the first
	// start (and its failure's last_error) is settled before this response — the
	// caller sees the same state an add would report, not a fixed success text.
	app->execute(nullptr, false);
	auto result = app->AsJson(true);
	addOwnerDisplayName(result);
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiAppDisable(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application control");
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_DISABLE);
	auto config = Configuration::instance();
	const auto app = config->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "control", principalId);
	// A run instance is a one-shot execution: enable/disable is a registration
	// concept and would silently do nothing here.
	if (app->isOneShot())
		throw ConflictException(Utility::stringFormat(
			"application <%s> is a one-shot run instance; enable/disable only applies to registered applications",
			appName.c_str()));
	// Termination runs outside the mutation lock; a slow Docker backend
	// cannot stall other management.
	if (!config->disableApp(appName, app.get()))
	{
		message->reply(web::http::status_codes::Conflict);
		return;
	}
	message->reply(web::http::status_codes::OK, Utility::text2json(std::string("Disable <") + appName + "> success."));
}

void RestHandler::apiAppDelete(const std::shared_ptr<HttpRequest> &message)
{
	// Authenticate before the existence lookup so an anonymous caller cannot tell 404 from 401.
	const auto tokenUser = permissionCheck(message, "");
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_DELETE);
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(tokenUser, namespaceName, "application delete");

	auto config = Configuration::instance();
	auto app = config->getAppInNamespace(appName, namespaceName, false);
	if (!app)
	{
		throw NotFoundException("No such application");
	}
	else
	{
		if (app->isSystemProtected())
			throw AuthorizationException("system applications cannot be removed through the application API");
		// Deleting a dependency would silently release its dependents (a missing
		// dependency counts as satisfied); refuse and name them instead.
		std::string dependents;
		for (const auto &other : config->getApps())
		{
			if (other && other->getName() != appName && other->getNamespace() == app->getNamespace())
			{
				for (const auto &dependency : other->dependsOn())
				{
					if (dependency == appName)
					{
						if (!dependents.empty())
							dependents += ", ";
						dependents += other->getName();
						break;
					}
				}
			}
		}
		if (!dependents.empty())
		{
			throw std::invalid_argument("application <" + appName + "> is a depends_on target of: " + dependents +
										"; remove or update those applications first");
		}

		checkAppAccessPermission(message, app, "delete", tokenUser);
		// The map update inside removeApp is atomic and the expected pointer
		// makes the snapshot race-safe; a replacement with the same name is not
		// removed. Destruction runs outside the mutation lock, so a slow Docker
		// backend cannot stall other application management.
		if (!config->removeApp(appName, app.get()))
		{
			message->reply(web::http::status_codes::Conflict);
			return;
		}
		// Cascade deletes base run instances; the base's delete permission governs it.
		// -1 means instances re-registered faster than the resweep could drain them.
		LOG_INF << "RestHandler::apiAppDelete() Principal <" << tokenUser << "> cascading run instances of <" << appName
				<< ">";
		const auto removedInstances = config->removeRunInstances(appName);
		if (removedInstances < 0)
		{
			message->reply(web::http::status_codes::Conflict,
						   Utility::text2json(Utility::stringFormat("Application <%s> removed, but its run instances kept "
																	"re-registering; retry the delete",
																	appName.c_str())));
			return;
		}
		// Last, after the run instances stopped: the workspaces named after the definition.
		app->removeDefinitionWorkspaces();
		message->reply(web::http::status_codes::OK,
					   Utility::text2json(Utility::stringFormat("Application <%s> removed.", appName.c_str())));
	}
}

void RestHandler::apiFileDownload(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiFileDownload() ";

	permissionCheck(message, PERMISSION_KEY_file_download);
	const auto filePath = requiredFilePath(message);
	if (!filePath)
		return;
	const auto &file = *filePath;

	// Directory (any existing non-regular file) answers 400 first: isFileExist()
	// excludes directories, so testing it first would drop directories into 404.
	std::error_code statEc;
	if (std::filesystem::exists(file, statEc) && !std::filesystem::is_regular_file(file, statEc))
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("Path is not a regular file"));
		return;
	}
	if (!Utility::isFileExist(file))
	{
		message->reply(web::http::status_codes::NotFound, Utility::text2json("file not found"));
		return;
	}

	LOG_DBG << fname << "Downloading file <" << file << ">";

	auto headers = Utility::fileAttributeHeaders(file);
	auto body = HttpRequest::emptyJsonMessage();
	if (message->m_headers.count(HTTP_HEADER_KEY_X_Recv_File_Socket) &&
		message->m_headers.find(HTTP_HEADER_KEY_X_Recv_File_Socket)->second == "true")
	{
		LOG_DBG << fname << "Download file from socket";
		headers[HTTP_HEADER_KEY_X_Recv_File_Socket] = Utility::encode64(file);
		body = Utility::text2json("Please recieve file from socket");
		message->reply(web::http::status_codes::OK, body, headers);
		return;
	}

	// A forwarded request has no socket to stream on: the file content is the
	// response body (bounded; larger files need a streaming surface).
	if (0 == message->m_headers.count(HTTP_HEADER_KEY_APPMESH_FORWARDED))
	{
		message->reply(web::http::status_codes::OK, body, headers);
		return;
	}
	// Open-then-verify: the fd pins the inode that passed the jail check, so the
	// body can only come from the validated file, never a swapped symlink component.
	std::string resolvedPath;
	bool jailRejected = false;
	const int fd = Utility::openFileWithinJail(file, false, Configuration::instance()->getFileAllowedBaseDir(), resolvedPath,
											   &jailRejected);
	if (fd < 0)
	{
		if (jailRejected)
		{
			LOG_ERR << fname << "Resolved file path is not allowed | FilePath=" << file;
			message->reply(web::http::status_codes::Forbidden, Utility::text2json(Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())));
			return;
		}
		message->reply(web::http::status_codes::InternalError, Utility::text2json("failed to read file"));
		return;
	}
	std::vector<std::uint8_t> content;
	{
		// attach(), not the fd ctor, whose good()==false the read check below would misread as failure.
		FdFileStream input;
		input.attach(fd); // owns the descriptor
		char buf[64 * 1024];
		for (;;)
		{
			const auto n = input.read(buf, sizeof(buf));
			if (n <= 0)
				break;
			content.insert(content.end(), buf, buf + n);
			if (content.size() > MAX_HTTP_BODY_SIZE)
			{
				message->reply(web::http::status_codes::RequestEntityTooLarge,
							   Utility::text2json("file is too large for the buffered download surface"));
				return;
			}
		}
		if (!input.good())
		{
			message->reply(web::http::status_codes::InternalError, Utility::text2json("failed to read file"));
			return;
		}
	}
	message->reply(message->m_relative_uri, message->m_uuid, content, headers, web::http::status_codes::OK,
				   web::http::mime_types::application_octetstream);
}

void RestHandler::apiFileUpload(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiFileUpload() ";
	permissionCheck(message, PERMISSION_KEY_file_upload);
	const auto filePath = requiredFilePath(message);
	if (!filePath)
		return;
	const auto &file = *filePath;

	// Reject before any byte lands: an invalid mode must not yield a committed
	// upload whose permissions were silently skipped.
	const auto fileMode = message->m_headers.get(HTTP_HEADER_KEY_file_mode);
	if (!fileMode.empty() && !Utility::parseFilePermission(fileMode))
	{
		message->reply(web::http::status_codes::BadRequest,
					   Utility::text2json("Invalid X-File-Mode: use decimal permission bits 0-511 (493 for 0755); "
										  "octal text such as 755 is rejected"));
		return;
	}

	std::error_code pathEc;
	// Same leaf rule as the drogon face: a symlink leaf answers a misleading 409 or silently swaps the link.
	if (std::filesystem::is_symlink(file, pathEc))
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("Symlinks not allowed"));
		return;
	}
	if (std::filesystem::is_directory(file, pathEc))
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("destination is a directory"));
		return;
	}

	const auto overwrite = message->m_headers.count(HTTP_HEADER_KEY_file_overwrite) != 0 &&
						   message->m_headers.find(HTTP_HEADER_KEY_file_overwrite)->second == "true";
	if (!overwrite && Utility::isFileExist(file))
	{
		message->reply(web::http::status_codes::Conflict, Utility::text2json("file already exist"));
		return;
	}

	LOG_DBG << fname << "Uploading file <" << file << ">";

	std::map<std::string, std::string> headers;
	auto body = HttpRequest::emptyJsonMessage();
	if (message->m_headers.count(HTTP_HEADER_KEY_X_Send_File_Socket) &&
		message->m_headers.find(HTTP_HEADER_KEY_X_Send_File_Socket)->second == "true")
	{
		LOG_DBG << fname << "Upload file from socket";
		headers[HTTP_HEADER_KEY_X_Send_File_Socket] = Utility::encode64(file);
		if (message->m_headers.get("X-File-Upload-Ack") == "true")
			headers["X-File-Upload-Ack"] = "true";
		body = Utility::text2json("Please send file from socket");
		message->reply(web::http::status_codes::OK, body, headers);
	}
	else if (message->m_body && !message->m_body->empty())
	{
		// The payload rides in the request body (a forwarded or envelope upload);
		// the socket arm above is the agent/TCP-SDK streaming path.
		if (message->m_body->size() > MAX_UPLOAD_SIZE)
			throw std::invalid_argument("upload exceeds the size limit");
		const auto tempPath = FileUploadInfo::makeTempPath(file);
		if (!FileUploadInfo::isPathLengthValid(tempPath))
		{
			message->reply(web::http::status_codes::BadRequest, Utility::text2json("File path or filename is too long"));
			return;
		}
		FileUploadInfo upload(file, tempPath, message->m_headers, overwrite,
							  Configuration::instance()->getFileAllowedBaseDir());
		if (upload.m_rejected)
		{
			// The fd check saw the resolved temp location leave the jail: a
			// component was swapped between validation and open.
			LOG_ERR << fname << "Resolved upload path is not allowed | FilePath=" << file;
			message->reply(web::http::status_codes::Forbidden, Utility::text2json(Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())));
			return;
		}
		if (!upload.m_file.is_open())
			throw std::runtime_error("failed to create the upload file");
		upload.m_file.write(reinterpret_cast<const char *>(message->m_body->data()),
							static_cast<std::streamsize>(message->m_body->size()));
		const auto commitResult = upload.commit();
		if (!upload.m_file.good() || commitResult == FileUploadInfo::CommitResult::Failed)
			throw std::runtime_error("failed to write the upload file");
		if (commitResult == FileUploadInfo::CommitResult::AlreadyExists)
		{
			// A concurrent upload won the non-overwrite race after the precheck.
			message->reply(web::http::status_codes::Conflict, Utility::text2json("file already exist"));
			return;
		}
		Utility::applyFilePermission(file, message->m_headers, upload.fd());
		LOG_INF << fname << "File uploaded successfully: " << file << " (" << message->m_body->size() << " bytes)";
		Json::Value respJson;
		respJson["status"] = "success";
		respJson["file"] = std::filesystem::path(file).filename().string();
		respJson["size"] = static_cast<Json::UInt64>(message->m_body->size());
		message->reply(web::http::status_codes::OK, respJson);
		return;
	}
	else
	{
		message->reply(web::http::status_codes::OK, body, headers);
	}
	// Attribute headers ride the committed fd on every face; no path-based apply remains.
}

void RestHandler::apiFileDelete(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiFileDelete() ";
	permissionCheck(message, PERMISSION_KEY_file_delete);
	const auto filePath = requiredFilePath(message);
	if (!filePath)
		return;
	const auto &file = *filePath;

	// Pin-then-verify delete: unlinkat targets the dirfd-pinned parent re-verified
	// against the jail, so a symlink swap cannot steer the delete outside the jail.
	std::string resolvedPath;
	switch (Utility::unlinkFileWithinJail(file, Configuration::instance()->getFileAllowedBaseDir(), resolvedPath))
	{
	case Utility::JailUnlinkStatus::Removed:
		break;
	case Utility::JailUnlinkStatus::Rejected:
		message->reply(web::http::status_codes::Forbidden, Utility::text2json(Utility::filePathNotAllowedMessage(Configuration::instance()->getFileAllowedBaseDir())));
		return;
	case Utility::JailUnlinkStatus::NotFound:
		// Missing leaf or a (never-deletable) directory; a symlink leaf lands in Rejected.
		message->reply(web::http::status_codes::NotFound, Utility::text2json("file not found"));
		return;
	case Utility::JailUnlinkStatus::Failed:
	default:
		message->reply(web::http::status_codes::InternalError, Utility::text2json("failed to remove the file"));
		return;
	}
	LOG_INF << fname << "File deleted: " << (resolvedPath.empty() ? file : resolvedPath);
	message->reply(web::http::status_codes::OK, Utility::text2json("success"));
}

void RestHandler::apiLabelsView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_label_view);
	message->reply(web::http::status_codes::OK, Configuration::instance()->getLabel()->AsJson());
}

void RestHandler::apiLabelAdd(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiLabelAdd() ";
	const auto tokenUser = permissionCheck(message, PERMISSION_KEY_label_set);

	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto labelKey = regexSearch(path, REST_PATH_LABEL_ADD, "Invalid label key");

	if (auto it = message->m_query.find(HTTP_QUERY_KEY_label_value); it != message->m_query.end())
	{
		const auto &value = it->second;

		Configuration::instance()->getLabel()->addLabel(labelKey, value);
		Configuration::instance()->saveConfigToDisk();

		LOG_INF << fname << "User <" << tokenUser << "> added label <" << labelKey << ":" << value << ">";
		message->reply(web::http::status_codes::OK, Utility::text2json("Add label success"));
	}
	else
	{
		LOG_WAR << fname << "User <" << tokenUser << "> attempted to add label without value";
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("query value required"));
	}
}

void RestHandler::apiLabelDelete(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiLabelDelete() ";
	const auto tokenUser = permissionCheck(message, PERMISSION_KEY_label_delete);

	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto labelKey = regexSearch(path, REST_PATH_LABEL_DELETE, "Invalid label key");

	Configuration::instance()->getLabel()->delLabel(labelKey);
	Configuration::instance()->saveConfigToDisk();

	LOG_INF << fname << "User <" << tokenUser << "> deleted label <" << labelKey << ">";
	message->reply(web::http::status_codes::OK, Utility::text2json("Label delete success"));
}

void RestHandler::apiPrincipalPermissionsView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto permissions = Security::instance()->permissions(principalId);
	auto json = Json::Value(Json::arrayValue);
	for (auto &perm : permissions)
	{
		json.append(std::string(perm));
	}
	message->reply(web::http::status_codes::OK, json);
}

void RestHandler::apiBasicConfigView(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiBasicConfigView() ";
	const auto tokenUser = permissionCheck(message, PERMISSION_KEY_config_view);
	LOG_DBG << fname << "User <" << tokenUser << "> viewing configuration";

	auto config = Configuration::instance()->AsJson();
	message->reply(web::http::status_codes::OK, config);
}

void RestHandler::apiBasicConfigSet(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiBasicConfigSet() ";
	const auto tokenUser = permissionCheck(message, PERMISSION_KEY_config_set);

	auto json = message->extractJsonObject();
	// Reject keys the configuration view does not carry, at any depth; typos were
	// silently dropped. Labels stay free-form; read-only keys (Version) are accepted.
	{
		const auto current = Configuration::instance()->AsJson();
		std::string unknown;
		collectUnknownConfigKeys(json, current, "", unknown);
		if (!unknown.empty())
			throw std::invalid_argument("unknown configuration field(s): " + unknown);
		// A hot update never rebinds a listener; an unchanged value is the
		// idempotent no-op of posting the GET document back.
		if (json.get(JSON_KEY_REST, Json::Value()).get(JSON_KEY_SSL, Json::Value()).isMember(JSON_KEY_SSLEnabled))
		{
			const auto &requested = json[JSON_KEY_REST][JSON_KEY_SSL][JSON_KEY_SSLEnabled];
			if (!(requested.isBool() && requested.asBool() == Configuration::instance()->getSslEnabled()))
				throw std::invalid_argument(
					"REST.SSL.SSLEnabled is startup-only: set it in config.yaml and restart the daemon");
		}
	}
	Configuration::instance()->hotUpdateAndSave(json);

	LOG_INF << fname << "User <" << tokenUser << "> updated configuration";
	message->reply(web::http::status_codes::OK, Configuration::instance()->AsJson());
}

void RestHandler::apiAuthConfig(const std::shared_ptr<HttpRequest> &message)
{
	message->reply(web::http::status_codes::OK, Security::instance()->authConfig());
}

void RestHandler::apiProtectedResourceMetadata(const std::shared_ptr<HttpRequest> &message)
{
	message->reply(web::http::status_codes::OK, Security::instance()->protectedResourceMetadata());
}

void RestHandler::apiWorkflowCapability(const std::shared_ptr<HttpRequest> &message)
{
	// This route is intentionally absent from OpenAPI. The peer address comes
	// from the accepted socket, not from request headers/body.
	if (!message->isManagedPrivateTransport())
		throw AuthorizationException("workflow capabilities are available only over local loopback transports");
	// A forwarded hop is never local, even when the gateway proxies it as loopback.
	if (message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARDED))
		throw AuthorizationException("workflow capabilities reject forwarded requests");

	const auto workflowProcess = Configuration::instance()->getApp(WORKFLOW_APP_NAME, false);
	if (!workflowProcess || !workflowProcess->isSystemProtected())
		throw AuthorizationException("managed Workflow system application is unavailable");
	// A bad or superseded proof is an authentication failure (401), not an
	// authorization denial (403).
	const auto processUuid =
		workflowProcess->currentProcessUuidForProof(message->m_uuid, message->m_headers.get(HMAC_HTTP_HEADER));
	if (processUuid.empty())
		throw std::domain_error("workflow process proof is invalid or superseded");

	const auto request = message->extractJsonObject();
	const auto audience = GET_JSON_STR_VALUE(request, "audience");
	const auto ttlSeconds = request.isMember("expires_in") ? request["expires_in"].asInt64() : 300;
	if (ttlSeconds < 60 || ttlSeconds > 300)
		throw std::invalid_argument("workflow capability expires_in must be between 60 and 300 seconds");
	if (!request.isMember("operations") || !request["operations"].isArray())
		throw std::invalid_argument("workflow capability operations must be an array");

	std::set<std::string> operations;
	for (const auto &entry : request["operations"])
	{
		if (!entry.isString() || entry.asString().empty())
			throw std::invalid_argument("workflow capability operation must be a non-empty string");
		operations.insert(entry.asString());
	}
	if (operations.empty())
		throw std::invalid_argument("workflow capability requires at least one operation");

	InternalCapability::Audience capabilityAudience;
	std::string workflowId;
	std::string runId;
	std::string ownerPrincipalId;
	std::set<std::string> allowedOperations;
	if (audience == InternalCapability::audienceName(InternalCapability::Audience::WorkflowControl))
	{
		capabilityAudience = InternalCapability::Audience::WorkflowControl;
		workflowId = "__control__";
		runId = processUuid;
		ownerPrincipalId = WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX + processUuid;
		allowedOperations = {PERMISSION_KEY_view_app,    PERMISSION_KEY_view_all_app, PERMISSION_KEY_app_subscribe,
							 PERMISSION_KEY_workflow_secret};
	}
	else if (audience == InternalCapability::audienceName(InternalCapability::Audience::WorkflowRun))
	{
		capabilityAudience = InternalCapability::Audience::WorkflowRun;
		workflowId = GET_JSON_STR_VALUE(request, "workflow_id");
		runId = GET_JSON_STR_VALUE(request, "run_id");
		auto validIdentifier = [](const std::string &value)
		{
			return !value.empty() && value.size() <= 128 &&
				   std::all_of(value.begin(), value.end(),
							   [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
		};
		if (!validIdentifier(workflowId) || !validIdentifier(runId))
			throw std::invalid_argument("workflow_id and run_id must be safe identifiers");

		const auto workflow = Configuration::instance()->getApp(WORKFLOW_DEFINITION_PREFIX + workflowId, false);
		if (!workflow)
			throw NotFoundException("registered workflow was not found");
		const auto definition = workflow->AsJson(false);
		if (!definition.isMember(JSON_KEY_APP_metadata) || !definition[JSON_KEY_APP_metadata].isObject() ||
			GET_JSON_STR_VALUE(definition[JSON_KEY_APP_metadata], "type") != "workflow")
			throw AuthorizationException("capability target is not an Engine-managed workflow definition");
		ownerPrincipalId = workflow->getOwnerPrincipalId();
		if (ownerPrincipalId.empty())
			throw AuthorizationException("registered workflow has no owner Principal");
		allowedOperations = {
			PERMISSION_KEY_run_app_async, PERMISSION_KEY_view_app, PERMISSION_KEY_view_app_output,
			PERMISSION_KEY_app_delete,    PERMISSION_KEY_run_task, PERMISSION_KEY_app_subscribe,
			PERMISSION_KEY_label_view,
		};
		const auto currentPermissions = Security::instance()->permissions(ownerPrincipalId);
		// Name every missing operation so the caller can grant them all at once.
		std::string missing;
		for (const auto &operation : operations)
			if (currentPermissions.count(operation) == 0)
				missing += (missing.empty() ? "" : ", ") + operation;
		if (!missing.empty())
			throw AuthorizationException("workflow owner is missing permission(s): " + missing);
	}
	else
	{
		throw std::invalid_argument("workflow capability audience is invalid");
	}

	for (const auto &operation : operations)
		if (allowedOperations.count(operation) == 0)
			throw AuthorizationException("operation is outside the workflow capability allow-list: " + operation);

	const auto capability = InternalCapability::instance().issue(capabilityAudience, workflowId, runId, ownerPrincipalId,
																 processUuid, operations, ttlSeconds);
	const auto expiresAt =
		std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count() +
		ttlSeconds;
	Json::Value response;
	response["capability"] = capability;
	response["expires_at"] = expiresAt;
	response["owner_principal_id"] = ownerPrincipalId;
	response[JSON_KEY_process_uuid] = processUuid;
	message->reply(web::http::status_codes::OK, response);
}

void RestHandler::apiWorkflowCleanupOrphans(const std::shared_ptr<HttpRequest> &message)
{
	// This is a private startup reconciliation operation, not an app-delete
	// permission. Forwarded and non-loopback requests are denied.
	if (!message->isManagedPrivateTransport())
		throw AuthorizationException("workflow orphan cleanup is available only over local loopback transports");
	// A forwarded hop is never local, even when the gateway proxies it as loopback.
	if (message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARDED))
		throw AuthorizationException("workflow orphan cleanup rejects forwarded requests");

	const auto workflowProcess = Configuration::instance()->getApp(WORKFLOW_APP_NAME, false);
	if (!workflowProcess || !workflowProcess->isSystemProtected())
		throw AuthorizationException("managed Workflow system application is unavailable");
	const auto processUuid =
		workflowProcess->currentProcessUuidForProof(message->m_uuid, message->m_headers.get(HMAC_HTTP_HEADER));
	if (processUuid.empty())
		throw std::domain_error("workflow process proof is invalid or superseded");

	constexpr const char *stepPrefix = WORKFLOW_STEP_PREFIX;
	const auto prefixLength = std::char_traits<char>::length(stepPrefix);
	auto validIdentifier = [](const std::string &value)
	{
		return !value.empty() && value.size() <= 128 &&
			   std::all_of(value.begin(), value.end(),
						   [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
	};

	std::size_t removed = 0;
	auto config = Configuration::instance();
	for (const auto &app : config->getApps())
	{
		if (!app || app->isSystemProtected())
			continue;
		const auto &name = app->getName();
		if (name.size() <= prefixLength || name.compare(0, prefixLength, stepPrefix) != 0)
			continue;

		const auto definition = app->AsJson(false);
		if (!definition.isMember(JSON_KEY_APP_metadata) || !definition[JSON_KEY_APP_metadata].isObject())
			continue;
		const auto &metadata = definition[JSON_KEY_APP_metadata];
		if (!metadata.isMember("type") || !metadata["type"].isString() || metadata["type"].asString() != "workflow-step" ||
			!metadata.isMember("workflow_id") || !metadata["workflow_id"].isString() || !metadata.isMember("run_id") ||
			!metadata["run_id"].isString() || !metadata.isMember(JSON_KEY_process_uuid) || !metadata[JSON_KEY_process_uuid].isString())
			continue;
		const auto workflowId = metadata["workflow_id"].asString();
		const auto runId = metadata["run_id"].asString();
		const auto creatorProcessUuid = metadata[JSON_KEY_process_uuid].asString();
		if (!validIdentifier(workflowId) || !validIdentifier(runId) || creatorProcessUuid.empty() ||
			creatorProcessUuid == processUuid)
			continue;

		// removeApp's expected pointer makes the snapshot race-safe. A replacement
		// with the same name is not removed. Destruction runs inside removeApp
		// but outside the mutation lock, so a slow Docker backend cannot stall
		// other application management.
		if (config->removeApp(name, app.get()))
			++removed;
	}

	Json::Value response;
	response["removed"] = (Json::UInt64)removed;
	message->reply(web::http::status_codes::OK, response);
}

void RestHandler::apiWorkflowRegistry(const std::shared_ptr<HttpRequest> &message)
{
	// This private endpoint is the control capability's only registry view. It
	// deliberately does not expose arbitrary applications or bypass their owner
	// permissions through the synthetic Workflow controller principal.
	const auto principalId = permissionCheck(message, PERMISSION_KEY_view_all_app);
	if (!Utility::startWith(principalId, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX))
	{
		throw AuthorizationException("workflow registry is available only to the managed Workflow controller");
	}

	Json::Value result = Json::Value(Json::arrayValue);
	for (const auto &app : Configuration::instance()->getApps())
	{
		if (!app || !Utility::startWith(app->getName(), WORKFLOW_DEFINITION_PREFIX))
			continue;
		auto definition = app->AsJson(true);
		if (!definition.isMember(JSON_KEY_APP_metadata) || !definition[JSON_KEY_APP_metadata].isObject())
			continue;
		const auto &metadata = definition[JSON_KEY_APP_metadata];
		if (!metadata.isMember("type") || !metadata["type"].isString() || metadata["type"].asString() != "workflow")
			continue;
		addOwnerDisplayName(definition);
		result.append(definition);
	}
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiWorkflowSecret(const std::shared_ptr<HttpRequest> &message)
{
	// Only the Workflow controller may call this broker; it never starts an application.
	const auto principalId = permissionCheck(message, PERMISSION_KEY_workflow_secret);
	if (!Utility::startWith(principalId, WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX))
		throw AuthorizationException("workflow secret broker is available only to the managed Workflow controller");

	const auto request = message->extractJsonObject();
	const auto op = GET_JSON_STR_VALUE(request, "op");
	if (op != "protect" && op != "unprotect")
		throw std::invalid_argument("workflow secret op must be protect or unprotect");
	const auto workflow = GET_JSON_STR_VALUE(request, "workflow");
	if (!validWorkflowSecretIdentifier(workflow))
		throw std::invalid_argument("workflow must be a safe identifier");
	if (!request.isMember("secrets") || !request["secrets"].isArray())
		throw std::invalid_argument("workflow secret request must carry a secrets array");
	const auto &entries = request["secrets"];
	if (entries.empty() || entries.size() > MAX_WORKFLOW_SECRET_ENTRIES)
		throw std::invalid_argument("workflow secret request must carry between 1 and 128 values");

	Json::Value response;
	response["secrets"] = Json::Value(Json::arrayValue);
	std::size_t totalSize = 0;
	for (const auto &entry : entries)
	{
		if (!entry.isObject() || !entry.isMember("key") || !entry.isMember("value") || !entry["key"].isString() ||
			!entry["value"].isString())
			throw std::invalid_argument("workflow secret entries must be {key, value} strings");
		const auto key = entry["key"].asString();
		if (!validWorkflowSecretKey(key))
			throw std::invalid_argument(
				Utility::stringFormat("workflow secret key <%s> is not a valid environment name", key.c_str()));
		const auto value = entry["value"].asString();
		totalSize += value.size();
		if (value.size() > MAX_WORKFLOW_SECRET_VALUE_SIZE || totalSize > MAX_WORKFLOW_SECRET_TOTAL_SIZE)
			throw std::invalid_argument("workflow secret value is too large");

		const auto context = SecretProtector::workflowSecretContext(workflow, key);
		std::string result;
		if (op == "protect")
		{
			result = SecretProtector::instance().protect(value, context);
		}
		else
		{
			try
			{
				result = SecretProtector::instance().unprotect(value, context);
			}
			catch (const std::invalid_argument &)
			{
				throw std::invalid_argument(Utility::stringFormat(
					"workflow secret <%s> is not valid protected ciphertext for workflow <%s>", key.c_str(),
					workflow.c_str()));
			}
			catch (const std::domain_error &)
			{
				throw std::invalid_argument(Utility::stringFormat(
					"workflow secret <%s> cannot be decrypted for workflow <%s>; it belongs to another workflow "
					"name or the master key changed",
					key.c_str(), workflow.c_str()));
			}
		}
		Json::Value output;
		output["key"] = key;
		output["value"] = result;
		response["secrets"].append(output);
	}
	message->reply(web::http::status_codes::OK, response, {{"Cache-Control", "no-store"}});
}

void RestHandler::apiEnrollFirstAdmin(const std::shared_ptr<HttpRequest> &message)
{
	// The Agent proxies remote clients as loopback peers, so their requests carry
	// x-forwarded-host; enrollment must not be reachable through that hop.
	if (message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARDED) ||
		message->m_headers.contains(HTTP_HEADER_KEY_X_Forwarded_Host) ||
		!HttpRequest::isLoopbackPeer(message->m_remote_address))
		throw AuthorizationException("first-admin enrollment requires a direct loopback client");

	// A WebSocket client presents its bearer only during the upgrade, which pins
	// the verified principal on the session (same dual path as permissionCheck).
	// HTTP/TCP callers still prove identity with the per-request Authorization header.
	std::shared_ptr<AuthorizationPrincipal> enrolled;
	if (!message->transportPrincipalId().empty())
		enrolled = Security::instance()->enrollFirstAdminPinned(message->transportPrincipalId());
	else
		enrolled = Security::instance()->enrollFirstAdmin(getBearerToken(message));
	auto response = enrolled->asJson();
	response["permissions"] = JSON::toJsonArray(Security::instance()->permissions(enrolled->id()));
	message->reply(web::http::status_codes::OK, response);
}

void RestHandler::apiPrincipalSelf(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	auto response = Security::instance()->principal(principalId)->asJson();
	response["permissions"] = JSON::toJsonArray(Security::instance()->permissions(principalId));
	message->reply(web::http::status_codes::OK, response);
}

void RestHandler::apiPrincipalsView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_principal_list);
	message->reply(web::http::status_codes::OK, Security::instance()->principalsJson());
}

void RestHandler::apiPrincipalUpdate(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_principal_update);
	const auto path = Utility::decodeURIComponent(message->m_relative_uri);
	const auto principalId = regexSearch(path, REST_PATH_PRINCIPAL);
	const auto definition = message->extractJsonObject();
	if (const auto unknown = unknownPrincipalFields(definition); !unknown.empty())
		throw std::invalid_argument("unknown principal field(s): " + unknown +
									"; see the PrincipalPolicy schema in the REST API documentation");
	Security::instance()->updatePrincipal(principalId, definition);
	message->reply(web::http::status_codes::OK, Security::instance()->principal(principalId)->asJson());
}

void RestHandler::apiPrincipalDelete(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_principal_delete);
	const auto path = Utility::decodeURIComponent(message->m_relative_uri);
	const auto principalId = regexSearch(path, REST_PATH_PRINCIPAL);
	Security::instance()->deletePrincipal(principalId);
	message->reply(web::http::status_codes::NoContent);
}

void RestHandler::apiRolesView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_role_view);

	message->reply(web::http::status_codes::OK, Security::instance()->rolesJson());
}

void RestHandler::apiApiKeysView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	bool all = false;
	if (message->m_query.count("all") != 0)
	{
		// Listing every principal's keys is the admin view of the policy.
		permissionCheck(message, PERMISSION_KEY_principal_list);
		all = true;
	}
	message->reply(web::http::status_codes::OK, Security::instance()->apiKeysJson(principalId, all));
}

void RestHandler::apiApiKeyIssue(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiApiKeyIssue() ";
	auto principalId = permissionCheck(message, "");
	// An admin may issue a key for another principal; everyone else issues
	// for themselves. The secret is returned exactly once, in this response.
	auto target = principalId;
	const auto &body = *message->m_body;
	if (!body.empty())
	{
		const auto json = message->extractJson();
		const auto requested = json.isObject() ? json.get("principal", "").asString() : "";
		if (!requested.empty() && requested != principalId)
		{
			permissionCheck(message, PERMISSION_KEY_principal_update);
			target = requested;
		}
	}
	const auto issued = Security::instance()->issueApiKey(target);
	LOG_INF << fname << "API key <" << issued["key_id"].asString() << "> issued to <" << target << "> by <" << principalId
			<< ">";
	// The secret is shown exactly once; no intermediary may retain it.
	message->reply(web::http::status_codes::OK, issued, {{"Cache-Control", "no-store"}});
}

void RestHandler::apiApiKeyDelete(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiApiKeyDelete() ";
	const auto principalId = permissionCheck(message, "");
	const auto path = Utility::decodeURIComponent(message->m_relative_uri);
	const auto keyId = regexSearch(path, REST_PATH_SEC_API_KEY);
	const bool manageAll = Security::instance()->permissions(principalId).count(PERMISSION_KEY_principal_update) != 0;
	if (!Security::instance()->deleteApiKey(keyId, principalId, manageAll))
		throw NotFoundException("API key not found");
	LOG_INF << fname << "API key <" << keyId << "> revoked by <" << principalId << ">";
	message->reply(web::http::status_codes::NoContent);
}

void RestHandler::apiAuthReplicationStatus(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().replicationStatusJson());
}

void RestHandler::apiAuthReplicationPolicy(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiAuthReplicationPolicy() ";
	// The token source is a deployment choice: the accept file (default) or a
	// secrets service (Vault). One selector, one seam; absent configuration
	// keeps the local file behavior with no external dependency.
	const auto source = Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_SOURCE);
	const auto vaultAddress = source == "vault" ? Utility::getenvTrimmed(AuthReplication::ENV_VAULT_ADDR) : std::string();
	const auto tokenFile = Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_FILE);
	if (tokenFile.empty() && vaultAddress.empty())
	{
		// Feature off: answer as an unknown route so the endpoint's existence
		// does not depend on the deployment.
		LOG_DBG << fname << "replication policy requested but no replication token source is configured";
		throw NotFoundException("Path not found");
	}
	// Cache freshness stays below the follower pull interval: every legitimate
	// pull re-verifies against Vault, the cached set answers only bursts.
	const auto authorization = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_JWT_Authorization));
	constexpr char scheme[] = HTTP_HEADER_JWT_BearerSpace;
	std::string presented;
	if (authorization.size() > sizeof(scheme) - 1 && authorization.compare(0, sizeof(scheme) - 1, scheme) == 0)
		presented = Utility::stdStringTrim(authorization.substr(sizeof(scheme) - 1));
	std::string matchedLabel;
	if (!vaultAddress.empty())
	{
		// Vault is the single source of truth: issuing and revoking are KV
		// operations through the operator tooling, and a Vault outage fails
		// the pull closed (the follower retries next cycle).
		const auto vaultTokenFile = Utility::getenvTrimmed(AuthReplication::ENV_VAULT_TOKEN_FILE);
		VaultClient::Config config{vaultAddress, vaultTokenFile};
		const auto now = std::chrono::steady_clock::now();
		bool sameSource = false;
		bool mayReadVault = true;
		{
			std::lock_guard<std::mutex> lock(m_vaultTokenCache.mutex);
			sameSource = m_vaultTokenCache.address == vaultAddress && m_vaultTokenCache.tokenFile == vaultTokenFile;
			// Spacing for the set match below; labeled requests pace themselves
			// per label in m_replicationLabelCache and never share this gate.
			mayReadVault = !sameSource || now - m_vaultTokenCache.lastVaultRead >= AuthReplication::LABEL_READ_SPACING;
		}
		const auto requestedLabel = Utility::stdStringTrim(message->m_headers.get("X-Replication-Label"));
		if (!requestedLabel.empty() && AuthReplication::isValidLabel(requestedLabel))
		{
			// Per-label gates: first sight or spacing expiry reads Vault, the
			// backstop bounds how long a cached match keeps answering bursts.
			const auto cached = sameSource ? m_replicationLabelCache.lookup(requestedLabel, now)
										   : AuthReplication::ReplicationLabelCache::Entry{};
			if (!cached.token.empty())
				matchedLabel = AuthReplication::matchToken({{cached.token, requestedLabel}}, presented);
			if ((matchedLabel.empty() || !cached.verifiedRecently) && cached.mayReadVault)
			{
				std::string expectedToken;
				try
				{
					expectedToken = VaultClient::readReplicationToken(config, requestedLabel);
				}
				catch (const std::exception &e)
				{
					LOG_WAR << fname << "replication token source unavailable: " << e.what();
					message->reply(web::http::status_codes::ServiceUnavailable,
									   Utility::text2json("replication token source unavailable"));
					return;
				}
				{
					std::lock_guard<std::mutex> lock(m_vaultTokenCache.mutex);
					if (!sameSource)
					{
						m_vaultTokenCache.address = vaultAddress;
						m_vaultTokenCache.tokenFile = vaultTokenFile;
						m_vaultTokenCache.valid = false;
						m_replicationLabelCache.clear();
					}
				}
				m_replicationLabelCache.store(requestedLabel, expectedToken, now);
				if (!expectedToken.empty())
					matchedLabel = AuthReplication::matchToken({{expectedToken, requestedLabel}}, presented);
			}
		}
		else
		{
			// A Vault list is N+1 requests, so it runs only on a miss or a backstop
			// expiry; only a successful list refreshes, an empty set is a result.
			std::vector<AuthReplication::AcceptedToken> tokens;
			bool verifiedRecently = false;
			{
				std::lock_guard<std::mutex> lock(m_vaultTokenCache.mutex);
				if (sameSource && m_vaultTokenCache.valid)
				{
					tokens = m_vaultTokenCache.tokens;
					verifiedRecently = now - m_vaultTokenCache.lastVaultRead < AuthReplication::LABEL_VERIFY_BACKSTOP;
				}
			}
			matchedLabel = AuthReplication::matchToken(tokens, presented);
			if ((matchedLabel.empty() || !verifiedRecently) && mayReadVault)
			{
				try
				{
					tokens = VaultClient::listReplicationTokens(config);
				}
				catch (const std::exception &e)
				{
					LOG_WAR << fname << "replication token source unavailable: " << e.what();
					message->reply(web::http::status_codes::ServiceUnavailable,
									   Utility::text2json("replication token source unavailable"));
					return;
				}
				std::lock_guard<std::mutex> lock(m_vaultTokenCache.mutex);
				m_vaultTokenCache.address = vaultAddress;
				m_vaultTokenCache.tokenFile = vaultTokenFile;
				m_vaultTokenCache.tokens = tokens;
				m_vaultTokenCache.valid = true;
				m_vaultTokenCache.lastVaultRead = now;
				matchedLabel = AuthReplication::matchToken(tokens, presented);
			}
		}
	}
	else
	{
		std::ifstream tokenStream(tokenFile, std::ios::binary);
		if (!tokenStream)
		{
			LOG_WAR << fname << "replication token file <" << tokenFile << "> is not readable";
			throw NotFoundException("Path not found");
		}
		std::string expected((std::istreambuf_iterator<char>(tokenStream)), std::istreambuf_iterator<char>());
		matchedLabel = AuthReplication::matchToken(expected, presented);
	}
	if (matchedLabel.empty())
	{
		LOG_WAR << fname << "replication policy request rejected: invalid token from <" << message->m_remote_address << ">";
		message->reply(web::http::status_codes::Unauthorized, Utility::text2json("invalid replication token"));
		return;
	}
	LOG_INF << fname << "served the replication policy snapshot to <" << matchedLabel << "> from <"
			<< message->m_remote_address << ">";
	auto snapshot = Security::instance()->replicationPolicySnapshot();
	message->reply(web::http::status_codes::OK, snapshot);
}

void RestHandler::apiRoleUpdate(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiRoleUpdate() ";

	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	const auto tokenUser = permissionCheck(message, PERMISSION_KEY_role_update);
	auto pathRoleName = regexSearch(path, REST_PATH_SEC_ROLE_UPDATE);

	Security::instance()->updateRole(pathRoleName, message->extractJson());

	LOG_INF << fname << "Role <" << pathRoleName << "> updated by <" << tokenUser << ">";
	message->reply(web::http::status_codes::OK, Utility::text2json("Role update success"));
}

void RestHandler::apiRoleDelete(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiRoleDelete() ";

	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	const auto tokenUser = permissionCheck(message, PERMISSION_KEY_role_delete);

	auto pathRoleName = regexSearch(path, REST_PATH_SEC_ROLE_DELETE);

	Security::instance()->deleteRole(pathRoleName);

	LOG_INF << fname << "Role <" << pathRoleName << "> deleted by <" << tokenUser << ">";
	message->reply(web::http::status_codes::OK, Utility::text2json("Role delete success"));
}

void RestHandler::apiPermissionsView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_permission_list);

	auto permissions = Security::instance()->allPermissions();
	auto json = Json::Value(Json::arrayValue);
	for (auto &perm : permissions)
	{
		json.append(std::string(perm));
	}
	message->reply(web::http::status_codes::OK, json);
}

void RestHandler::apiHealth(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(principalId, namespaceName);
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_HEALTH);
	const auto app = Configuration::instance()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "view", principalId);
	auto health = app->health();
	auto body = std::to_string(health);
	message->reply(web::http::status_codes::OK, body);
}

void RestHandler::apiRestMetrics(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiRestMetrics() ";
	LOG_DBG << fname << "Entered";
	// Metrics expose host/runtime internals (host name, PID, fd counts, per-route
	// counters) like the config view, so require the same permission by default;
	// REST.MetricsRequireAuth=false is the trusted-network scraper escape hatch.
	if (Configuration::instance()->metricsRequireAuth())
	{
		const auto tokenUser = permissionCheck(message, PERMISSION_KEY_config_view);
		LOG_DBG << fname << "Metrics scraped by principal <" << tokenUser << ">";
	}

	auto body = m_metrics->collectData();
	message->reply(web::http::status_codes::OK, body, METRIC_CONTENT_TYPE);
}

void RestHandler::apiAppView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(principalId, namespaceName);
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_VIEW);
	const auto app = Configuration::instance()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "view", principalId);
	auto response = app->AsJson(true);
	addOwnerDisplayName(response);
	message->reply(web::http::status_codes::OK, response);
}

std::shared_ptr<Application> RestHandler::parseAndRegRunApp(const std::shared_ptr<HttpRequest> &message, int &runTimeout,
															   const std::string &routePermission)
{
	const static char fname[] = "RestHandler::parseAndRegRunApp() ";

	const auto callerPrincipalId = permissionCheck(message, "");
	const auto requestNamespace = resolveNamespace(message);
	requireSystemNamespaceAdmin(callerPrincipalId, requestNamespace, "application run");
	auto jsonApp = message->extractJsonObject();
	// The body timeout is a run-only knob, not an Application field: peel it off before
	// the unknown-field check; an explicit query timeout below still takes precedence.
	int bodyTimeout = DEFAULT_RUN_APP_TIMEOUT_SECONDS;
	if (jsonApp.isMember(HTTP_QUERY_KEY_timeout))
	{
		const auto &timeoutValue = jsonApp[HTTP_QUERY_KEY_timeout];
		if (!timeoutValue.isInt())
			throw std::invalid_argument(std::string(HTTP_QUERY_KEY_timeout) + " must be an integer number of seconds");
		bodyTimeout = timeoutValue.asInt();
		if (bodyTimeout < 0 || bodyTimeout > MAX_RUN_APP_TIMEOUT_SECONDS)
			throw std::invalid_argument(Utility::stringFormat("%s must be an integer within 0-%d seconds",
															  HTTP_QUERY_KEY_timeout, MAX_RUN_APP_TIMEOUT_SECONDS));
		jsonApp.removeMember(HTTP_QUERY_KEY_timeout);
	}
	if (const auto unknown = unknownApplicationFields(jsonApp); !unknown.empty())
	{
		throw std::invalid_argument("unknown application field(s): " + unknown +
									"; see the Application schema in the REST API documentation");
	}
	// from_recover is a server-internal flag; never trust it from REST input.
	jsonApp.removeMember(JSON_KEY_APP_from_recover);
	if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_namespace))
	{
		if (!jsonApp[JSON_KEY_APP_namespace].isString() ||
			Utility::stdStringTrim(jsonApp[JSON_KEY_APP_namespace].asString()) != requestNamespace)
			throw std::invalid_argument("application namespace must match the request namespace");
	}
	if (GET_JSON_BOOL_VALUE(jsonApp, JSON_KEY_APP_system))
		throw AuthorizationException("system applications cannot be registered through the application API");
	auto clientProvideAppName = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_name);
	std::shared_ptr<Application> fromApp;
	if (clientProvideAppName.length() > 0)
	{
		clientProvideAppName = normalizeAppName(clientProvideAppName);
		jsonApp[JSON_KEY_APP_name] = clientProvideAppName;
		fromApp = Configuration::instance()->getAppInNamespace(clientProvideAppName, requestNamespace, false);
		if (fromApp)
		{
			if (fromApp->isSystemProtected())
				throw AuthorizationException("system applications cannot be used as on-demand run templates");
			// COPY from existing application
			// require apps:run on the template
			checkAppAccessPermission(message, fromApp, "run", callerPrincipalId);
			auto existApp = fromApp->AsJson(false);
			// Client env keys win at spawn, including over inherited secret_env keys.
			std::set<std::string> clientEnvKeys;
			// CASE: copy existing application and run
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_command))
			{
				throw std::invalid_argument(Utility::stringFormat(
					"Should not specify command for an existing application <%s>", clientProvideAppName.c_str()));
			}
			// stdin rewiring rides the same override path as metadata/env; FromJson validates the mode.
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_stdin))
			{
				existApp[JSON_KEY_APP_stdin] = jsonApp[JSON_KEY_APP_stdin];
			}
			// for run an existing app, only support re-define stdin, metadata and env
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_metadata))
			{
				existApp[JSON_KEY_APP_metadata] = jsonApp[JSON_KEY_APP_metadata];
			}
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_env))
			{
				// Overlay client env on the template env; client keys win.
				Json::Value mergedEnv = Json::Value(Json::objectValue);
				if (HAS_JSON_FIELD(existApp, JSON_KEY_APP_env))
				{
					mergedEnv = existApp[JSON_KEY_APP_env];
				}
				const auto &clientEnv = jsonApp[JSON_KEY_APP_env];
				for (const auto &envName : clientEnv.getMemberNames())
				{
					mergedEnv[envName] = clientEnv[envName];
					clientEnvKeys.insert(envName);
				}
				existApp[JSON_KEY_APP_env] = std::move(mergedEnv);
			}
			if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_secret_env))
			{
				// Client provided fresh plaintext secret_env — leave as plaintext, no recover flag.
				existApp[JSON_KEY_APP_secret_env] = jsonApp[JSON_KEY_APP_secret_env];
			}
			else if (HAS_JSON_FIELD(existApp, JSON_KEY_APP_secret_env))
			{
				// Inherited secret_env is protected with a context containing the source app name.
				Json::Value decrypted = Json::Value(Json::objectValue);
				const auto &secretEnvs = existApp[JSON_KEY_APP_secret_env];
				for (const auto &envName : secretEnvs.getMemberNames())
				{
					if (clientEnvKeys.count(envName) != 0)
						continue;
					const std::string context = fromApp->getName() + '\0' + envName;
					decrypted[envName] = SecretProtector::instance().unprotect(secretEnvs[envName].asString(), context);
				}
				existApp[JSON_KEY_APP_secret_env] = std::move(decrypted);
			}
			existApp[JSON_KEY_APP_name] = Configuration::instance()->generateRunAppName(clientProvideAppName);
			// Engine-injected run_base marker: identifies the registration as a run
			// instance of this base for cascade delete and exit GC (name-pattern
			// matching would be ambiguous once base names contain '_').
			existApp[JSON_KEY_APP_run_base] = clientProvideAppName;
			existApp[JSON_KEY_APP_owner_principal_id] = callerPrincipalId;
			// On-demand runs are explicit user actions and bypass the dependency gate.
			existApp.removeMember(JSON_KEY_APP_depends_on);
			jsonApp = std::move(existApp);
		}
		else
		{
			// CASE: new a application and run, client provide command
			if (!HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_command) && !HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_docker_image))
			{
				// A named run without a definition nor a command targets an application
				// missing on this node (a typo or a forward to the wrong node).
				throw NotFoundException(Utility::stringFormat("unknown application <%s>", clientProvideAppName.c_str()));
			}
		}
	}
	else
	{
		// CASE: new a application and run, client did not provide app name
		jsonApp[JSON_KEY_APP_name] = Utility::shortID(); // specify a UUID app name
		if (!HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_command))
		{
			throw std::invalid_argument("Should specify command run application");
		}
	}

	// New direct runs create a transient registration in the request namespace.
	if (!fromApp)
	{
		bool allowed = false;
		AuthorizationEngine::Request request;
		request.principalId = callerPrincipalId;
		request.action = "edit";
		request.resourceType = "apps";
		request.namespaceName = requestNamespace;
		request.resourceName = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_name);
		request.legacyPermission = 0;
		request.legacyGlobalPermission = requestNamespace == "default" ? routePermission : "";
		request.concreteResource = false;
		allowed = AuthorizationEngine::instance().decide(request).allow;
		if (!allowed)
		{
			request.action = "run";
			allowed = AuthorizationEngine::instance().decide(request).allow;
		}
		if (!allowed)
		{
			throw AuthorizationException(Utility::stringFormat(
				"Principal <%s> is not allowed to run applications in namespace <%s>", callerPrincipalId.c_str(),
				requestNamespace.c_str()));
		}
	}

	int timeout = getHttpQueryValue(*message, HTTP_QUERY_KEY_timeout, bodyTimeout, 0, MAX_RUN_APP_TIMEOUT_SECONDS);
	runTimeout = timeout;
	// An explicitly declared lifecycle pins the run instance's post-exit retention;
	// the default keeps the daemon's fixed exit grace instead.
	const bool lifecycleDeclared = message->m_query.count(HTTP_QUERY_KEY_lifecycle) != 0;
	int lifecycle = getHttpQueryValue(*message, HTTP_QUERY_KEY_lifecycle, DEFAULT_RUN_APP_LIFECYCLE_SECONDS, timeout,
									  MAX_RUN_APP_TIMEOUT_SECONDS);
	if (lifecycle == 0)
		throw std::invalid_argument("Zero timeout and lifecycle speficied");

	jsonApp[JSON_KEY_APP_enabled] = (static_cast<int>(STATUS::NOTAVAILABLE));
	jsonApp[JSON_KEY_APP_owner_principal_id] = callerPrincipalId;
	// Run instances inherit their template's namespace; direct runs use the
	// request namespace.
	jsonApp[JSON_KEY_APP_namespace] = fromApp ? fromApp->getNamespace() : requestNamespace;
	// Run instances are caller-owned and ephemeral; never inherit or accept share bits.
	jsonApp[JSON_KEY_APP_permission] = 11;
	jsonApp.removeMember(JSON_KEY_APP_execution_user);
	const auto &executionUser = Security::instance()->principal(callerPrincipalId)->executionUser();
	if (!executionUser.empty())
		jsonApp[JSON_KEY_APP_execution_user] = executionUser;
	auto app = Configuration::instance()->addApp(jsonApp, false);
	if (fromApp)
		LOG_INF << fname << "Run application <" << app->getName() << "> from <" << fromApp->getName() << ">";
	else
		LOG_INF << fname << "Run application <" << app->getName() << ">";

	// The declared lifecycle arms the removal hold; the undeclared default
	// (2.5 days) stays unarmed so the exit grace governs as before.
	if (lifecycleDeclared)
		app->scheduleRemoval(lifecycle);
	app->dump();
	return app;
}

// ?sync=1 selects the blocking variant; any other value (sync=0) or no
// parameter returns the process uuid immediately.
void RestHandler::apiRun(const std::shared_ptr<HttpRequest> &message)
{
	if (isSyncRunRequest(*message))
		apiRunSync(message);
	else
		apiRunAsync(message);
}

void RestHandler::apiRunAsync(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiRunAsync() ";

	int timeout = DEFAULT_RUN_APP_TIMEOUT_SECONDS;
	auto appObj = parseAndRegRunApp(message, timeout, PERMISSION_KEY_run_app_async);

	std::string processUuid;
	try
	{
		processUuid = appObj->runAsync(timeout);
	}
	catch (...)
	{
		// Remove the one-shot app when its start is rejected.
		LOG_WAR << fname << "removing rejected on-demand application <" << appObj->getName() << ">";
		Configuration::instance()->removeApp(appObj->getName(), appObj.get());
		throw;
	}
	auto result = Json::Value(Json::objectValue);
	result[JSON_KEY_APP_name] = appObj->getName();
	result[HTTP_QUERY_KEY_process_uuid] = std::move(processUuid);
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiRunSync(const std::shared_ptr<HttpRequest> &message)
{
	int timeout = DEFAULT_RUN_APP_TIMEOUT_SECONDS;
	auto appObj = parseAndRegRunApp(message, timeout, PERMISSION_KEY_run_app_sync);

	// Use async reply here
	auto asyncRequest = std::make_shared<HttpRequestSyncRun>(message, appObj);
	// If the waiting client drops its connection, stop the one-shot run instead
	// of leaving it for the full lifecycle (no-op on multiplexed transports,
	// whose connection id does not map to one HTTP connection).
	HttpRequestAutoCleanup::holdForDisconnect(asyncRequest);
	asyncRequest->initTimeout(timeout);
	try
	{
		appObj->runSync(timeout, asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandonFailedStart();
		throw;
	}
}

void RestHandler::apiSendTask(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	// Short default so a stuck target can't hold the app's active slot for days; override via ?timeout=.
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application task");
	int timeout = getHttpQueryValue(*message, HTTP_QUERY_KEY_timeout, DEFAULT_RUN_TASK_TIMEOUT_SECONDS, 0,
									MAX_RUN_APP_TIMEOUT_SECONDS);
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_TASK);

	auto app = findTaskTargetApp(appName, namespaceName);
	// Workflow actions enforce per-action owner/admin RBAC inside the Engine
	// capability, so the system workflow App admits the workflow roles at this
	// gate; every other App keeps the owner/EDIT gate.
	if (appName != WORKFLOW_APP_NAME || !hasWorkflowTaskRole(principalId))
		checkAppAccessPermission(message, app, "task", principalId);
	auto asyncRequest = std::make_shared<HttpRequestWithTimeout>(message);
	asyncRequest->initTimer(timeout);
	try
	{
		app->sendTask(asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void RestHandler::apiDeleteTask(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application task");

	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_TASK);

	auto app = findTaskTargetApp(appName, namespaceName);
	checkAppAccessPermission(message, app, "task", principalId);
	bool removed = app->deleteTask();
	message->reply(removed ? web::http::status_codes::OK : web::http::status_codes::AlreadyReported);
}

void RestHandler::apiFetchTask(const std::shared_ptr<HttpRequest> &message)
{
	if (!message->isManagedPrivateTransport() || !message->transportPrincipalId().empty())
		throw AuthorizationException("worker task RPC is available only to a managed local process");
	if (message->m_query.count("process_key") != 0)
		throw std::invalid_argument("process_key query authentication is not supported");
	const std::string processKey = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY));
	if (processKey.empty())
		throw AuthorizationException("managed process proof is required");
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_TASK);
	auto app = Configuration::instance()->getApp(appName);

	// no need setup timer for service side request, process terminate will take care cleanup
	auto asyncRequest = std::make_shared<HttpRequestWithTimeout>(message);
	try
	{
		app->fetchTask(processKey, asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void RestHandler::apiReplyTask(const std::shared_ptr<HttpRequest> &message)
{
	if (!message->isManagedPrivateTransport() || !message->transportPrincipalId().empty())
		throw AuthorizationException("worker task RPC is available only to a managed local process");
	if (message->m_query.count("process_key") != 0)
		throw std::invalid_argument("process_key query authentication is not supported");
	const std::string processKey = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY));
	if (processKey.empty())
		throw AuthorizationException("managed process proof is required");
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_TASK);

	auto app = Configuration::instance()->getApp(appName);
	// no need setup timer for service side request, process terminate will take care cleanup
	auto asyncRequest = std::make_shared<HttpRequestWithTimeout>(message);
	try
	{
		app->replyTask(processKey, asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void RestHandler::apiSendTaskStream(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application task");

	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_TASK_STREAM);

	auto app = findTaskTargetApp(appName, namespaceName);
	checkAppAccessPermission(message, app, "task", principalId);

	// Only the plain-HTTP entry (DrogonAdaptor::handleTaskStream) attaches the
	// sink marker; framed transports cannot receive an SSE response.
	const auto marker = message->m_headers.get(HTTP_HEADER_KEY_X_AppMesh_Sse_Stream);
	auto sink = marker.empty() ? nullptr : SseStreamRegistry::instance()->take(marker);
	if (!sink)
	{
		message->reply(web::http::status_codes::MethodNotAllowed,
					   Utility::text2json("Task streaming requires a plain HTTP connection"));
		return;
	}

	// Short default so a stuck target can't hold the app's active slot for days; override via ?timeout=.
	// A stream request always keeps a bounded park: timeout=0 would skip the
	// timer entirely and let a vanished client pin the active slot forever.
	int timeout = getHttpQueryValue(*message, HTTP_QUERY_KEY_timeout, DEFAULT_RUN_TASK_TIMEOUT_SECONDS, 0,
									MAX_RUN_APP_TIMEOUT_SECONDS);
	if (timeout <= 0)
		timeout = DEFAULT_RUN_TASK_TIMEOUT_SECONDS;
	auto asyncRequest = std::make_shared<HttpRequestTaskStream>(message, std::move(sink), marker);
	asyncRequest->initTimer(timeout);
	try
	{
		app->sendTask(asyncRequest);
	}
	catch (...)
	{
		asyncRequest->abandon();
		throw;
	}
}

void RestHandler::apiSendTaskPartial(const std::shared_ptr<HttpRequest> &message)
{
	if (!message->isManagedPrivateTransport() || !message->transportPrincipalId().empty())
		throw AuthorizationException("worker task RPC is available only to a managed local process");
	if (message->m_query.count("process_key") != 0)
		throw std::invalid_argument("process_key query authentication is not supported");
	const std::string processKey = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY));
	if (processKey.empty())
		throw AuthorizationException("managed process proof is required");
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_TASK_PARTIAL);

	auto app = Configuration::instance()->getApp(appName);
	const std::string payload(message->m_body->begin(), message->m_body->end());
	bool delivered = false;
	app->partialTask(processKey, payload, delivered);
	Json::Value result;
	result["delivered"] = delivered;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiAppInput(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(principalId, namespaceName, "application input");

	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_INPUT);

	auto app = Configuration::instance()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "control", principalId);
	const bool closePipe = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_Input_Close)) == "true";
	const auto processUuid = message->m_query.count(HTTP_QUERY_KEY_process_uuid) != 0
								 ? message->m_query.at(HTTP_QUERY_KEY_process_uuid)
								 : std::string();
	const auto written = app->writeStdin(*message->m_body, closePipe, processUuid);
	Json::Value result;
	result["bytes_written"] = (Json::Int64)written;
	if (closePipe)
		result["closed"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiAppOutputView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(principalId, namespaceName);
	const auto path = (Utility::decodeURIComponent(message->m_relative_uri));
	auto appName = regexSearch(path, REST_PATH_APP_OUT_VIEW);

	const auto app = Configuration::instance()->getAppInNamespace(appName, namespaceName);
	checkAppAccessPermission(message, app, "output", principalId);
	// System app logs are an administrative surface (issuer, ports, internal
	// topology); reading them takes the manage grant viewer roles lack.
	if (app->isSystemProtected())
	{
		AuthorizationEngine::Request request;
		request.principalId = principalId;
		request.action = "edit";
		request.resourceType = "apps";
		request.namespaceName = app->getNamespace();
		request.resourceName = app->getName();
		request.ownerPrincipalId = app->getOwnerPrincipalId();
		request.legacyPermission = app->getOwnerPermission();
		if (!AuthorizationEngine::instance().decide(request).allow)
			throw AuthorizationException(
				Utility::stringFormat("Principal is not allowed to read system application <%s> output", appName.c_str()));
	}
	auto delayRequest = std::make_shared<HttpRequestOutputView>(message, app);
	delayRequest->init();
}

void RestHandler::apiAppsView(const std::shared_ptr<HttpRequest> &message)
{
	// serializeApplication filters the namespace's apps through the authorization
	// engine, so any authenticated caller sees only the apps allowed by policy.
	const auto tokenUser = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceReadAccess(tokenUser, namespaceName);
	auto response = Configuration::instance()->serializeApplication(true, tokenUser, true, namespaceName);
	addOwnerDisplayNames(response);
	message->reply(web::http::status_codes::OK, response);
}

void RestHandler::apiResourceView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_view_host_resource);
	message->reply(web::http::status_codes::OK, ResourceCollection::instance()->AsJson());
}

void RestHandler::apiCloudResourceView(const std::shared_ptr<HttpRequest> &message)
{
	message->verifyHMAC();
	message->reply(web::http::status_codes::OK, ResourceCollection::instance()->AsJson());
}
void RestHandler::apiAgentContainerEvent(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiAgentContainerEvent() ";
	// Absent from OpenAPI: the agent's signed pushes are the only caller.
	if (!message->isManagedPrivateTransport())
		throw AuthorizationException("container events are available only over local loopback transports");

	const auto agentProcess = Configuration::instance()->getApp(SEPARATE_AGENT_APP_NAME, false);
	if (!agentProcess || !agentProcess->isSystemProtected())
		throw AuthorizationException("managed agent system application is unavailable");
	// A bad or superseded proof is an authentication failure (401), not a 403.
	if (agentProcess->currentProcessUuidForProof(message->m_uuid, message->m_headers.get(HMAC_HTTP_HEADER)).empty())
		throw std::domain_error("agent process proof is invalid or superseded");

	const auto event = message->extractJsonObject();
	const auto type = GET_JSON_STR_VALUE(event, "type");
	if (type != "die" && type != "sync")
		throw std::invalid_argument("unknown container event type <" + type + ">");

	// Every accepted push refreshes the liveness marker; die events route to the owning app.
	// The marker has no Windows reader (DockerApiProcess is not built there).
#if !defined(_WIN32)
	DockerApiProcess::noteContainerEventsAlive();
#endif
	if (type == "die")
	{
		const auto appName = GET_JSON_STR_VALUE(event, "app");
		const auto containerId = GET_JSON_STR_VALUE(event, "containerId");
		if (appName.empty() || containerId.empty())
			throw std::invalid_argument("a container die event must carry app and containerId");
		LOG_DBG << fname << "die event for container <" << containerId << "> of application <" << appName << ">";
		if (const auto app = Configuration::instance()->getApp(appName, false))
			app->reportContainerEvent(containerId);
	}
	message->reply(web::http::status_codes::OK);
}

void RestHandler::apiAppAdd(const std::shared_ptr<HttpRequest> &message)
{
	const static char fname[] = "RestHandler::apiAppAdd() ";

	const auto tokenUser = permissionCheck(message, "");
	const auto namespaceName = resolveNamespace(message);
	requireSystemNamespaceAdmin(tokenUser, namespaceName, "application write");
	// The TCP transports (Go agent, SDK) bypass the HTTP body's MAX_HTTP_BODY_SIZE
	// gate, so bound the definition JSON at the registration surface itself.
	if (message->m_body && message->m_body->size() > MAX_APP_DEFINITION_SIZE)
	{
		message->reply(web::http::status_codes::RequestEntityTooLarge,
					   Utility::text2json("application definition exceeds the 4 MB size limit"));
		return;
	}
	auto jsonApp = message->extractJsonObject();
	if (const auto unknown = unknownApplicationFields(jsonApp); !unknown.empty())
	{
		throw std::invalid_argument("unknown application field(s): " + unknown +
									"; see the Application schema in the REST API documentation");
	}
	// from_recover is a server-internal flag; never trust it from REST input.
	jsonApp.removeMember(JSON_KEY_APP_from_recover);
	if (HAS_JSON_FIELD(jsonApp, JSON_KEY_APP_namespace))
	{
		if (!jsonApp[JSON_KEY_APP_namespace].isString() ||
			Utility::stdStringTrim(jsonApp[JSON_KEY_APP_namespace].asString()) != namespaceName)
			throw std::invalid_argument("application namespace must match the request namespace");
	}
	jsonApp[JSON_KEY_APP_namespace] = namespaceName;

	// The body name is authoritative; a URL/body mismatch is a client bug that
	// must not silently register a different application than the one addressed.
	const auto urlName = regexSearch(Utility::decodeURIComponent(message->m_relative_uri), REST_PATH_APP_ADD);
	const auto bodyName = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_name);
	if (bodyName.empty())
		throw std::invalid_argument("application name is required in the request body");
	// regexSearch throws instead of returning empty, so urlName is always populated here.
	if (urlName != bodyName)
		throw std::invalid_argument("application name in the URL and the request body must match");

	auto appName = normalizeAppName(bodyName);
	jsonApp[JSON_KEY_APP_name] = appName;
	LOG_DBG << fname << "Registering application <" << appName << ">";
	auto config = Configuration::instance();
	const auto observed = config->getAppInNamespace(appName, namespaceName, false);
	const bool manageAll = principalHasPermission(tokenUser, PERMISSION_KEY_app_manage_all);
	if (observed)
	{
		checkAppAccessPermission(message, observed, "edit", tokenUser);
	}
	else
	{
		// Legacy app-reg is an allow candidate, never a shortcut around explicit deny.
		AuthorizationEngine::Request request;
		request.principalId = tokenUser;
		request.action = "edit";
		request.resourceType = "apps";
		request.namespaceName = namespaceName;
		request.resourceName = appName;
		request.legacyPermission = 0;
		request.legacyGlobalPermission = namespaceName == "default" ? PERMISSION_KEY_app_reg : "";
		request.concreteResource = false;
		if (!AuthorizationEngine::instance().decide(request).allow)
		{
			throw AuthorizationException(Utility::stringFormat(
				"Principal <%s> is not allowed to create applications in namespace <%s>", tokenUser.c_str(),
				namespaceName.c_str()));
		}
	}

	// Case-variant names collide on case-insensitive filesystems. The conflicting
	// name is logged server-side; the reply stays generic (no name enumeration).
	if (!config->caseInsensitiveNameConflict(appName).empty())
	{
		message->reply(
			web::http::status_codes::Conflict,
			Utility::text2json("application name conflicts with an existing application that differs only by letter case"));
		return;
	}

	auto subscribeEvents = getHttpQueryString(*message, "subscribe_events");
	uint32_t eventMask = 0;
	if (!subscribeEvents.empty())
	{
		eventMask = parseEventMask(subscribeEvents);
		if (eventMask == 0)
		{
			message->reply(web::http::status_codes::BadRequest,
						   Utility::text2json("No valid event types in subscribe_events: " + subscribeEvents));
			return;
		}
	}

	// The registering principal owns the application. A principal holding
	// <app-manage-all> may register it on behalf of another active principal by
	// setting owner_principal_id (administrative takeover or ownership transfer);
	// any other caller is always forced to itself.
	auto ownerPrincipalId = tokenUser;
	const auto requestedOwner = GET_JSON_STR_VALUE(jsonApp, JSON_KEY_APP_owner_principal_id);
	if (!requestedOwner.empty() && manageAll)
	{
		// NotFoundException maps to 404 when the target principal does not exist.
		const auto target = Security::instance()->principal(requestedOwner);
		if (!target->active())
			throw std::invalid_argument("owner_principal_id must reference an active principal: " + requestedOwner);
		ownerPrincipalId = target->id();
		LOG_INF << fname << "Application <" << appName << "> owner set to <" << ownerPrincipalId << "> by <" << tokenUser
				<< ">";
	}
	else if (observed && !observed->getOwnerPrincipalId().empty() && observed->getOwnerPrincipalId() != tokenUser)
	{
		// Editing another owner's application never transfers ownership silently.
		ownerPrincipalId = observed->getOwnerPrincipalId();
	}
	jsonApp[JSON_KEY_APP_owner_principal_id] = ownerPrincipalId;
	if (eventMask != 0)
	{
		requireEngineDecision(tokenUser, "subscribe", "apps", namespaceName, appName, ownerPrincipalId,
							  observed ? observed->getOwnerPermission() : 11, observed != nullptr);
	}
	jsonApp.removeMember(JSON_KEY_APP_execution_user);
	const auto executionUser = Security::instance()->principal(ownerPrincipalId)->executionUser();
	if (!executionUser.empty())
		jsonApp[JSON_KEY_APP_execution_user] = executionUser;
	std::string subId;
	Json::Value result;
	bool stale = false;
	try
	{
		{
			// Keep same-name validation and subscription atomic. addApp performs
			// its own atomic map replacement and runs its slow replacement and
			// start-up work outside the mutation lock.
			const auto mutation = config->lockAppMutation();
			if (!config->isCurrentApp(appName, observed))
				stale = true;
			else if (eventMask != 0)
			{
				ConnectionKey connKey;
				DeliveryCallback deliveryCb;
				if (buildDeliveryCallback(message, connKey, deliveryCb))
					subId = EventDispatcher::instance()->subscribe(appName, eventMask, tokenUser, std::move(deliveryCb),
																   connKey, namespaceName);
			}
		}
		if (stale)
		{
			// Generic reply on purpose: the name may live in another namespace, and
			// the response must not reveal which one.
			message->reply(web::http::status_codes::Conflict,
						   Utility::text2json("application name is already in use"));
			return;
		}
		else
		{
			// addApp re-checks under its own lock; a racer past the check above still gets 409.
			auto app = config->addApp(jsonApp, true, observed, true);
			if (!app)
			{
				if (!subId.empty())
					EventDispatcher::instance()->unsubscribe(subId);
				message->reply(web::http::status_codes::Conflict,
							   Utility::text2json("application name is already in use"));
				return;
			}
			// Use returnRuntimeInfo=true so the response strips encrypted secret_env.
			result = app->AsJson(true);
		}
		if (!subId.empty())
		{
			result["subscription_id"] = subId;
		}
		addOwnerDisplayName(result);
		message->reply(web::http::status_codes::OK, result);
	}
	catch (...)
	{
		if (!subId.empty())
		{
			EventDispatcher::instance()->unsubscribe(subId);
		}
		throw;
	}
}

bool RestHandler::buildDeliveryCallback(const std::shared_ptr<HttpRequest> &message, ConnectionKey &connKey,
										DeliveryCallback &deliveryCb)
{
	auto forwardRoute = message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARDED) &&
								message->m_headers.contains(HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE)
							? message->m_headers.get(HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE)
							: std::string();
	if (message->wsReplyContext() && message->wsReplyContext()->getProtocolType() == WSS::ReplyContext::ProtocolType::Framed)
	{
		auto wsCtx = message->wsReplyContext();
		connKey = ConnectionKey::wss(wsCtx->getNumericId());
		deliveryCb = [wsCtx, forwardRoute = std::move(forwardRoute)](const EventEnvelope &envelope) -> bool
		{
			if (wsCtx->isAborted())
				return false;
			try
			{
				auto resp = std::make_unique<Response>();
				resp->uuid = Utility::shortID();
				resp->request_uri = "/appmesh/event";
				resp->http_status = web::http::status_codes::OK;
				resp->body_msg_type = web::http::mime_types::application_json;
				auto bodyStr = envelope.toJson();
				resp->body = std::vector<std::uint8_t>(bodyStr.begin(), bodyStr.end());
				resp->headers[HTTP_HEADER_KEY_X_Subscription_Id] = envelope.subscriptionId;
				resp->headers[HTTP_HEADER_KEY_X_Event_Type] = envelope.eventType;
				resp->headers[HTTP_HEADER_KEY_X_App_Name] = envelope.appName;
				if (!forwardRoute.empty())
					resp->headers[HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE] = forwardRoute;

				wsCtx->replyWebSocket(resp->serialize(), false, true);
				return true;
			}
			catch (...)
			{
				return false;
			}
		};
		return true;
	}
	return false;
}

void RestHandler::apiAppSubscribe(const std::shared_ptr<HttpRequest> &message)
{
	REST_INFO_PRINT;
	const auto userName = permissionCheck(message, "");
	const auto path = Utility::decodeURIComponent(message->m_relative_uri);

	std::string appName = "*";
	std::string subscriptionNamespace;
	auto config = Configuration::instance();
	std::shared_ptr<Application> observed;
	if (path != REST_PATH_APP_SUBSCRIBE_ALL)
	{
		const auto namespaceName = resolveNamespace(message);
		requireSystemNamespaceReadAccess(userName, namespaceName);
		appName = regexSearch(path, REST_PATH_APP_SUBSCRIBE);
		observed = config->getAppInNamespace(appName, namespaceName);
		checkAppAccessPermission(message, observed, "subscribe", userName);
		subscriptionNamespace = observed->getNamespace();
	}
	else
	{
		const auto header = Utility::stdStringTrim(message->m_headers.get(HTTP_HEADER_KEY_X_AppMesh_Namespace));
		const auto query = message->m_query.count(HTTP_QUERY_KEY_namespace) != 0
							   ? Utility::stdStringTrim(message->m_query.at(HTTP_QUERY_KEY_namespace))
							   : std::string();
		if (!header.empty() || !query.empty())
		{
			subscriptionNamespace = resolveNamespaceValue(header, query);
			requireSystemNamespaceReadAccess(userName, subscriptionNamespace);
		}
		else if (principalHasPermission(userName, PERMISSION_KEY_view_all_app))
		{
			subscriptionNamespace.clear();
		}
		else
		{
			subscriptionNamespace = "default";
		}
		requireEngineDecision(userName, "subscribe", "apps", subscriptionNamespace, "", "", 11, false);
	}

	auto events = getHttpQueryString(*message, "events");
	uint32_t eventMask = parseEventMask(events);
	if (eventMask == 0)
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("No valid event types in: " + events));
		return;
	}

	ConnectionKey connKey;
	DeliveryCallback deliveryCb;
	if (!buildDeliveryCallback(message, connKey, deliveryCb))
	{
		message->reply(web::http::status_codes::MethodNotAllowed,
					   Utility::text2json("Subscribe requires a persistent connection (TCP or WebSocket)"));
		return;
	}

	std::unique_lock<std::recursive_mutex> mutation;
	if (observed)
	{
		mutation = config->lockAppMutation();
		if (!config->isCurrentApp(appName, observed))
		{
			mutation.unlock();
			message->reply(web::http::status_codes::Conflict);
			return;
		}
	}
	auto subId = EventDispatcher::instance()->subscribe(appName, eventMask, userName, std::move(deliveryCb), connKey,
														subscriptionNamespace);
	if (mutation.owns_lock())
		mutation.unlock();

	Json::Value result;
	result["subscription_id"] = subId;
	result["app_name"] = appName;
	Json::Value eventList = Json::Value(Json::arrayValue);
	for (uint32_t bit = 0x01; bit <= static_cast<uint32_t>(AppEventType::APP_REMOVED); bit <<= 1)
	{
		if (eventMask & bit)
			eventList.append(eventTypeToString(static_cast<AppEventType>(bit)));
	}
	result["events"] = eventList;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiAppUnsubscribe(const std::shared_ptr<HttpRequest> &message)
{
	REST_INFO_PRINT;
	const auto userName = permissionCheck(message, "");

	auto subId = getHttpQueryString(*message, "subscription_id");
	if (subId.empty())
	{
		message->reply(web::http::status_codes::BadRequest, Utility::text2json("Missing query parameter: subscription_id"));
		return;
	}

	if (EventDispatcher::instance()->unsubscribe(subId, userName))
	{
		message->reply(web::http::status_codes::OK, Utility::text2json("unsubscribed"));
	}
	else
	{
		message->reply(web::http::status_codes::NotFound,
					   Utility::text2json(std::string("Subscription not found: ") + subId));
	}
}

void RestHandler::apiNamespacesView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespacesJson());
}

void RestHandler::apiNamespaceCreate(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_namespace_set);
	auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body, {"name", "description", "labels"}, "namespace");
	if (!body.isMember("name") || !body["name"].isString() || Utility::stdStringTrim(body["name"].asString()).empty())
		throw std::invalid_argument("namespace name is required");
	const auto name = Utility::stdStringTrim(body["name"].asString());
	if (!isValidNamespaceName(name))
		throw std::invalid_argument("invalid namespace name: " + name);
	if (isBuiltinNamespace(name))
		throw std::invalid_argument("namespace is reserved: " + name);
	if (TenancyStore::instance().namespaceExists(name))
		throw ConflictException("namespace already exists: " + name);
	body["name"] = name;
	TenancyStore::instance().createNamespace(body);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespaceJson(name));
}

void RestHandler::apiNamespaceView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto groups =
		matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE, "Invalid request path");
	const auto &namespaceName = groups.at(0);
	requireNamespaceExists(namespaceName);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().namespaceJson(namespaceName));
}

void RestHandler::apiNamespaceDelete(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_namespace_set);
	const auto groups =
		matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE, "Invalid request path");
	const auto namespaceName = groups.at(0);
	requireNamespaceExists(namespaceName);
	if (isBuiltinNamespace(namespaceName))
		throw ConflictException("built-in namespace cannot be deleted: " + namespaceName);
	const auto forceText = getHttpQueryString(*message, "force");
	const bool force = forceText == "true" || forceText == "1";
	if (force)
		permissionCheck(message, PERMISSION_KEY_policy_set);
	TenancyStore::instance().requireWritable();

	auto config = Configuration::instance();
	if (!force)
	{
		const auto mutation = config->lockAppMutation();
		for (const auto &app : config->getApps())
		{
			if (app && app->getNamespace() == namespaceName)
				throw ConflictException("namespace is not empty: " + namespaceName);
		}
		try
		{
			TenancyStore::instance().deleteNamespace(namespaceName, false);
		}
		catch (const std::invalid_argument &e)
		{
			if (std::string(e.what()).find("not empty") != std::string::npos)
				throw ConflictException(e.what());
			throw;
		}
	}
	else
	{
		const auto mutation = config->lockAppMutation();
		std::vector<Json::Value> definitions;
		for (const auto &app : config->getApps())
			if (app && app->getNamespace() == namespaceName)
			{
				if (app->isSystemProtected())
					throw AuthorizationException("system applications cannot be removed through the application API");
				definitions.push_back(app->AsJson(false));
			}
		const auto restoreApplications = [&config, &definitions]()
		{
			bool restored = true;
			for (auto definition : definitions)
			{
				const auto name = GET_JSON_STR_VALUE(definition, JSON_KEY_APP_name);
				if (config->getApp(name, false))
					continue;
				try
				{
					definition[JSON_KEY_APP_from_recover] = true;
					if (!config->addApp(definition, true))
						restored = false;
				}
				catch (const std::exception &e)
				{
					restored = false;
					LOG_ERR << "RestHandler::apiNamespaceDelete() failed to restore application <" << name
							<< ">: " << e.what();
				}
			}
			return restored;
		};
		try
		{
			for (int pass = 0; pass < 8; ++pass)
			{
				std::vector<std::shared_ptr<Application>> apps;
				for (const auto &app : config->getApps())
					if (app && app->getNamespace() == namespaceName)
						apps.push_back(app);
				if (apps.empty())
					break;
				for (const auto &app : apps)
				{
					if (!config->removeApp(app->getName(), app.get()))
						throw ConflictException("failed to remove an application from the namespace");
					app->removeDefinitionWorkspaces();
				}
			}
			for (const auto &app : config->getApps())
				if (app && app->getNamespace() == namespaceName)
					throw ConflictException("namespace deletion failed because an application appeared during deletion");
		}
		catch (...)
		{
			restoreApplications();
			throw;
		}

		try
		{
			TenancyStore::instance().deleteNamespace(namespaceName, true);
		}
		catch (const std::exception &e)
		{
			const bool restored = restoreApplications();
			LOG_ERR << "RestHandler::apiNamespaceDelete() failed to persist namespace deletion <" << namespaceName
					<< ">: " << e.what() << "; application restoration " << (restored ? "succeeded" : "failed");
			message->reply(web::http::status_codes::InternalError,
						   Utility::text2json(restored ? "namespace deletion could not be persisted; applications were restored"
											   : "namespace deletion could not be persisted; application restoration requires operator attention"));
			return;
		}
	}
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiNamespaceAppsView(const std::shared_ptr<HttpRequest> &message)
{
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_APPS,
										 "Invalid request path");
	const auto namespaceName = groups.at(0);
	message->m_relative_uri = REST_PATH_APP_ALL_VIEW;
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiAppsView(message);
}

void RestHandler::apiNamespaceAppView(const std::shared_ptr<HttpRequest> &message)
{
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_APP,
										 "Invalid request path");
	const auto namespaceName = groups.at(0);
	const auto appName = groups.at(1);
	requireSafeRouteSegment(namespaceName, "namespace name");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiAppView(message);
}

void RestHandler::apiNamespaceAppAdd(const std::shared_ptr<HttpRequest> &message)
{
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_APP,
										 "Invalid request path");
	const auto namespaceName = groups.at(0);
	const auto appName = groups.at(1);
	requireSafeRouteSegment(namespaceName, "namespace name");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiAppAdd(message);
}

void RestHandler::apiNamespaceAppDelete(const std::shared_ptr<HttpRequest> &message)
{
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_APP,
										 "Invalid request path");
	const auto namespaceName = groups.at(0);
	const auto appName = groups.at(1);
	requireSafeRouteSegment(namespaceName, "namespace name");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiAppDelete(message);
}

void RestHandler::apiNamespaceAppsAdd(const std::shared_ptr<HttpRequest> &message)
{
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_APPS,
										 "Invalid request path");
	const auto namespaceName = groups.at(0);
	requireSafeRouteSegment(namespaceName, "namespace name");
	// Collection-style registration: the name lives only in the body. apiAppAdd
	// re-reads the body and enforces the URL/body name match itself.
	const auto appName = GET_JSON_STR_VALUE(message->extractJsonObject(), JSON_KEY_APP_name);
	if (appName.empty())
		throw std::invalid_argument("application name is required in the request body");
	requireSafeRouteSegment(appName, "application name");
	message->m_relative_uri = std::string("/appmesh/apps/") + Utility::encodeURIComponent(appName);
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiAppAdd(message);
}

void RestHandler::apiNamespaceAppRun(const std::shared_ptr<HttpRequest> &message)
{
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_APP_RUN,
										 "Invalid request path");
	const auto namespaceName = groups.at(0);
	requireSafeRouteSegment(namespaceName, "namespace name");
	message->m_relative_uri = REST_PATH_APP_RUN;
	message->m_headers[HTTP_HEADER_KEY_X_AppMesh_Namespace] = namespaceName;
	message->m_query[HTTP_QUERY_KEY_namespace] = namespaceName;
	apiRun(message);
}

void RestHandler::apiNamespaceAppOutputView(const std::shared_ptr<HttpRequest> &message)
{
	delegateNamespaceAppRequest(message, REST_PATH_NAMESPACE_APP_OUTPUT, "/output");
	apiAppOutputView(message);
}

void RestHandler::apiNamespaceAppEnable(const std::shared_ptr<HttpRequest> &message)
{
	delegateNamespaceAppRequest(message, REST_PATH_NAMESPACE_APP_ENABLE, "/enable");
	apiAppEnable(message);
}

void RestHandler::apiNamespaceAppDisable(const std::shared_ptr<HttpRequest> &message)
{
	delegateNamespaceAppRequest(message, REST_PATH_NAMESPACE_APP_DISABLE, "/disable");
	apiAppDisable(message);
}

void RestHandler::apiNamespaceAppTask(const std::shared_ptr<HttpRequest> &message)
{
	delegateNamespaceAppRequest(message, REST_PATH_NAMESPACE_APP_TASK, "/task");
	if (message->m_method == web::http::methods::POST)
		apiSendTask(message);
	else if (message->m_method == web::http::methods::DEL)
		apiDeleteTask(message);
	else if (message->m_method == web::http::methods::GET)
		apiFetchTask(message);
	else
		apiReplyTask(message);
}

void RestHandler::apiNamespaceRolesView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_ROLES,
										 "Invalid request path");
	requireNamespaceExists(groups.at(0));
	message->reply(web::http::status_codes::OK, TenancyStore::instance().rolesJson());
}

void RestHandler::apiNamespaceRoleView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_ROLE,
										 "Invalid request path");
	requireNamespaceExists(groups.at(0));
	const auto &roleName = groups.at(1);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().roleJson(roleName));
}

void RestHandler::apiNamespaceRolePut(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_ROLE,
										 "Invalid request path");
	requireNamespaceExists(groups.at(0));
	const auto &roleName = groups.at(1);
	auto body = message->extractJsonObject();
	if (body.isMember("name") && (!body["name"].isString() || body["name"].asString() != roleName))
		throw std::invalid_argument("role name in the body and the request path must match");
	if (body.isMember("builtin") && body["builtin"].isBool() && body["builtin"].asBool())
		throw std::invalid_argument("built-in role cannot be overridden: " + roleName);
	try
	{
		TenancyStore::instance().putRole(roleName, body);
	}
	catch (const std::invalid_argument &e)
	{
		if (std::string(e.what()).find("built-in role cannot be overridden") != std::string::npos)
			throw ConflictException(e.what());
		throw;
	}
	message->reply(web::http::status_codes::OK, TenancyStore::instance().roleJson(roleName));
}

void RestHandler::apiNamespaceRoleDelete(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_NAMESPACE_ROLE,
										 "Invalid request path");
	requireNamespaceExists(groups.at(0));
	const auto &roleName = groups.at(1);
	try
	{
		TenancyStore::instance().deleteRole(roleName);
	}
	catch (const std::invalid_argument &e)
	{
		const std::string messageText = e.what();
		if (messageText.find("built-in") != std::string::npos || messageText.find("still bound") != std::string::npos)
			throw ConflictException(messageText);
		throw;
	}
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiNamespaceBindingsView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto groups = matchRouteGroups(message->m_relative_uri,
										 REST_PATH_NAMESPACE_BINDINGS, "Invalid request path");
	const auto namespaceName = groups.at(0);
	requireNamespaceExists(namespaceName);
	if (!principalHasPermission(principalId, PERMISSION_KEY_policy_view) &&
		!hasNamespaceAdminBinding(principalId, namespaceName))
		throw AuthorizationException("policy-view permission or the namespace-admin role is required");
	message->reply(web::http::status_codes::OK, TenancyStore::instance().bindingsJson(namespaceName));
}

void RestHandler::apiNamespaceBindingsEffective(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto groups = matchRouteGroups(message->m_relative_uri,
										 REST_PATH_NAMESPACE_BINDINGS_EFFECTIVE, "Invalid request path");
	const auto namespaceName = groups.at(0);
	requireNamespaceExists(namespaceName);
	const auto subject = Utility::stdStringTrim(getHttpQueryString(*message, "subject"));
	if (subject.empty())
		throw std::invalid_argument("subject query parameter is required");
	const bool policyView = principalHasPermission(principalId, PERMISSION_KEY_policy_view) ||
							hasNamespaceAdminBinding(principalId, namespaceName);
	if (!policyView && subject != principalId)
		throw AuthorizationException("policy-view permission or your own subject is required");

	const auto resource = Utility::stdStringTrim(getHttpQueryString(*message, "resource"));
	std::string resourceType = "apps";
	std::string resourceName;
	std::shared_ptr<Application> resourceApp;
	if (!resource.empty())
	{
		const auto slash = resource.find('/');
		if (slash == std::string::npos)
		{
			if (resource != "apps")
				throw std::invalid_argument("resource must be apps or apps/<name>");
			resourceType = "apps";
		}
		else
		{
			resourceType = resource.substr(0, slash);
			resourceName = resource.substr(slash + 1);
			if (resourceType != "apps" || resourceName.empty())
				throw std::invalid_argument("resource must be apps or apps/<name>");
			resourceApp = Configuration::instance()->getAppInNamespace(resourceName, namespaceName, false);
		}
	}

	// The evaluated action defaults to view; effective_actions below keeps
	// reporting every allowed action either way.
	auto action = Utility::stdStringTrim(getHttpQueryString(*message, "action"));
	if (action.empty())
		action = "view";
	const auto &knownActions = AuthorizationEngine::actionsForResource(resourceType);
	if (std::find(knownActions.begin(), knownActions.end(), action) == knownActions.end())
		throw std::invalid_argument("unknown action: " + action);

	AuthorizationEngine::Request request;
	request.principalId = subject;
	request.action = action;
	request.resourceType = resourceType;
	request.namespaceName = namespaceName;
	request.resourceName = resourceName;
	request.concreteResource = resourceType == "apps" && resourceApp != nullptr;
	AuthorizationEngine::SubjectContext groupContext;
	const auto tryBindGroup = [&](const std::string &groupName)
	{
		try
		{
			TenancyStore::instance().groupJson(groupName);
			groupContext.active = true;
			groupContext.groups.insert(groupName);
			request.principalId = "group:" + groupName;
			request.context = &groupContext;
			return true;
		}
		catch (const NotFoundException &)
		{
			return false;
		}
	};
	if (Utility::startWith(subject, "group:"))
	{
		tryBindGroup(subject.substr(6));
	}
	else if (!tryBindGroup(subject))
	{
		request.principalId = subject;
	}
	if (resourceType == "apps" && resourceApp)
	{
		request.ownerPrincipalId = resourceApp->getOwnerPrincipalId();
		request.legacyPermission = resourceApp->getOwnerPermission();
	}
	auto result = AuthorizationEngine::instance().explain(request);
	result["resource_type"] = resourceType;
	if (!resourceName.empty())
		result["resource_name"] = resourceName;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiNamespaceBindingView(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto groups = matchRouteGroups(message->m_relative_uri,
										 REST_PATH_NAMESPACE_BINDING, "Invalid request path");
	const auto namespaceName = groups.at(0);
	const auto &bindingId = groups.at(1);
	requireNamespaceExists(namespaceName);
	if (!principalHasPermission(principalId, PERMISSION_KEY_policy_view) &&
		!hasNamespaceAdminBinding(principalId, namespaceName))
		throw AuthorizationException("policy-view permission or the namespace-admin role is required");
	const auto binding = TenancyStore::instance().bindingJson(bindingId);
	const auto bindingNamespace =
		binding.isMember("namespace") && binding["namespace"].isString() ? binding["namespace"].asString() : std::string();
	if (bindingNamespace != namespaceName && !bindingNamespace.empty())
		throw NotFoundException("binding not found");
	message->reply(web::http::status_codes::OK, binding);
}

void RestHandler::apiNamespaceBindingPut(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto groups = matchRouteGroups(message->m_relative_uri,
										 REST_PATH_NAMESPACE_BINDING, "Invalid request path");
	const auto namespaceName = groups.at(0);
	const auto bindingId = groups.at(1);
	requireNamespaceExists(namespaceName);
	auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body,
							{"id", "namespace", "effect", "role", "rules", "actions", "resources", "resourceNames",
							 "subjects"},
							"binding");
	if (body.isMember("id") && !body["id"].isNull() &&
		(!body["id"].isString() || body["id"].asString() != bindingId))
		throw std::invalid_argument("binding id in the body and the request path must match");
	std::string bindingNamespace = namespaceName;
	if (body.isMember("namespace") && !body["namespace"].isNull())
	{
		if (!body["namespace"].isString())
			throw std::invalid_argument("binding namespace must be a string");
		const auto requested = Utility::stdStringTrim(body["namespace"].asString());
		if (requested.empty())
			bindingNamespace.clear();
		else if (requested != namespaceName)
			throw std::invalid_argument("binding namespace must match the request namespace");
	}
	body["namespace"] = bindingNamespace;
	body["id"] = bindingId;
	const auto effect = Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(body, "effect")));
	if (effect.empty())
		body["effect"] = "allow";
	else if (effect != "allow" && effect != "deny")
		throw std::invalid_argument("binding effect must be allow or deny");
	else
		body["effect"] = effect;

	const bool policySet = principalHasPermission(principalId, PERMISSION_KEY_policy_set);
	if (!policySet)
	{
		if (body["effect"].asString() == "deny")
			throw AuthorizationException("deny bindings require policy-set permission");
		if (bindingNamespace.empty())
			throw AuthorizationException("cluster-wide bindings require policy-set permission");
		try
		{
			const auto existing = TenancyStore::instance().bindingJson(bindingId);
			const auto existingNamespace =
				existing.isMember("namespace") && existing["namespace"].isString() ? existing["namespace"].asString()
																				   : std::string();
			const auto existingEffect =
				existing.isMember("effect") && existing["effect"].isString() ? existing["effect"].asString()
																			  : std::string();
			if (existingEffect == "deny" || existingNamespace.empty() || existingNamespace != namespaceName)
				throw AuthorizationException("modifying this binding requires policy-set permission");
		}
		catch (const NotFoundException &)
		{
		}
		if (!hasNamespaceAdminBinding(principalId, namespaceName))
			throw AuthorizationException("writing bindings requires policy-set permission or the namespace-admin role");
	}
	requireSystemNamespaceAdmin(principalId, bindingNamespace, "binding write");
	if (body.isMember("subjects"))
		validateBindingSubjects(body["subjects"]);
	try
	{
		TenancyStore::instance().putBinding(bindingId, body);
	}
	catch (const std::invalid_argument &e)
	{
		const std::string messageText = e.what();
		if (messageText.find("role does not exist") != std::string::npos ||
			messageText.find("namespace does not exist") != std::string::npos)
			throw ConflictException(messageText);
		throw;
	}
	message->reply(web::http::status_codes::OK, TenancyStore::instance().bindingJson(bindingId));
}

void RestHandler::apiNamespaceBindingDelete(const std::shared_ptr<HttpRequest> &message)
{
	const auto principalId = permissionCheck(message, "");
	const auto groups = matchRouteGroups(message->m_relative_uri,
										 REST_PATH_NAMESPACE_BINDING, "Invalid request path");
	const auto namespaceName = groups.at(0);
	const auto bindingId = groups.at(1);
	requireNamespaceExists(namespaceName);
	const auto binding = TenancyStore::instance().bindingJson(bindingId);
	const auto bindingNamespace =
		binding.isMember("namespace") && binding["namespace"].isString() ? binding["namespace"].asString() : std::string();
	const bool policySet = principalHasPermission(principalId, PERMISSION_KEY_policy_set);
	if (!policySet)
	{
		const auto effect =
			binding.isMember("effect") && binding["effect"].isString() ? binding["effect"].asString() : std::string();
		if (effect == "deny" || bindingNamespace.empty() || bindingNamespace != namespaceName)
			throw AuthorizationException("deleting this binding requires policy-set permission");
		if (!hasNamespaceAdminBinding(principalId, namespaceName))
			throw AuthorizationException("deleting bindings requires policy-set permission or the namespace-admin role");
	}
	else if (bindingNamespace != namespaceName && !bindingNamespace.empty())
	{
		throw NotFoundException("binding not found");
	}
	requireSystemNamespaceAdmin(principalId, bindingNamespace, "binding delete");
	TenancyStore::instance().deleteBinding(bindingId);
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiGroupsView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupsJson());
}

void RestHandler::apiGroupView(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_SEC_GROUP,
										 "Invalid request path");
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupJson(groups.at(0)));
}

void RestHandler::apiGroupPut(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_SEC_GROUP,
										 "Invalid request path");
	const auto &groupName = groups.at(0);
	auto body = message->extractJsonObject();
	if (body.isMember("name") && (!body["name"].isString() || body["name"].asString() != groupName))
		throw std::invalid_argument("group name in the body and the request path must match");
	if (body.isMember("members"))
		validateGroupMembers(body["members"]);
	TenancyStore::instance().putGroup(groupName, body);
	message->reply(web::http::status_codes::OK, TenancyStore::instance().groupJson(groupName));
}

void RestHandler::apiGroupDelete(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto groups = matchRouteGroups(message->m_relative_uri, REST_PATH_SEC_GROUP,
										 "Invalid request path");
	TenancyStore::instance().requireWritable();
	try
	{
		TenancyStore::instance().deleteGroup(groups.at(0));
	}
	catch (const std::invalid_argument &e)
	{
		if (std::string(e.what()).find("still bound") != std::string::npos)
			throw ConflictException(e.what());
		throw;
	}
	Json::Value result;
	result["deleted"] = true;
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiPolicyExport(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_view);
	auto &store = TenancyStore::instance();
	const auto snapshot = store.policySnapshotJson();
	constexpr auto API_VERSION = "appmesh.io/v1";
	Json::Value documents(Json::arrayValue);
	const auto namespaces = snapshot["namespaces"];
	for (const auto &namespaceDef : namespaces)
	{
		const auto name = namespaceDef["name"].asString();
		if (isBuiltinNamespace(name))
			continue;
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Namespace";
		Json::Value metadata(Json::objectValue);
		metadata["name"] = name;
		if (namespaceDef.isMember("labels") && namespaceDef["labels"].isObject() && !namespaceDef["labels"].empty())
			metadata["labels"] = namespaceDef["labels"];
		document["metadata"] = std::move(metadata);
		if (namespaceDef.isMember("description") && namespaceDef["description"].isString() &&
			!namespaceDef["description"].asString().empty())
			document["description"] = namespaceDef["description"].asString();
		documents.append(std::move(document));
	}
	for (const auto &role : snapshot["roles"])
	{
		if (role.isMember("builtin") && role["builtin"].asBool())
			continue;
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Role";
		Json::Value metadata(Json::objectValue);
		metadata["name"] = role["name"].asString();
		document["metadata"] = std::move(metadata);
		document["rules"] = role["rules"];
		documents.append(std::move(document));
	}
	for (const auto &group : snapshot["groups"])
	{
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "Group";
		document["metadata"]["name"] = group["name"];
		document["members"] = group["members"];
		documents.append(std::move(document));
	}
	for (const auto &binding : snapshot["bindings"])
	{
		Json::Value document(Json::objectValue);
		document["apiVersion"] = API_VERSION;
		document["kind"] = "RoleBinding";
		Json::Value metadata(Json::objectValue);
		metadata["name"] = binding["id"].asString();
		const auto bindingNamespace =
			binding.isMember("namespace") && binding["namespace"].isString() ? binding["namespace"].asString() : std::string();
		if (!bindingNamespace.empty())
			metadata["namespace"] = bindingNamespace;
		document["metadata"] = std::move(metadata);
		document["effect"] = binding["effect"];
		if (binding.isMember("resourceNames") && binding["resourceNames"].isArray())
			document["resourceNames"] = binding["resourceNames"];
		document["subjects"] = binding["subjects"];
		if (binding.isMember("role") && binding["role"].isString())
			document["role"] = binding["role"];
		else
		{
			document["resources"] = binding["resources"];
			document["actions"] = binding["actions"];
		}
		documents.append(std::move(document));
	}
	Json::Value result(Json::objectValue);
	result["revision"] = snapshot["revision"];
	result["documents"] = std::move(documents);
	message->reply(web::http::status_codes::OK, result);
}

void RestHandler::apiPolicyApply(const std::shared_ptr<HttpRequest> &message)
{
	permissionCheck(message, PERMISSION_KEY_policy_set);
	const auto body = message->extractJsonObject();
	JSON::rejectUnknownFields(body, {"documents", "dry_run", "revision"}, "policy apply");
	if (!body.isMember("documents") || !body["documents"].isArray())
		throw std::invalid_argument("documents must be an array");
	bool dryRun = false;
	if (body.isMember("dry_run") && !body["dry_run"].isNull())
	{
		if (!body["dry_run"].isBool())
			throw std::invalid_argument("dry_run must be a boolean");
		dryRun = body["dry_run"].asBool();
	}
	std::optional<std::uint64_t> requestedRevision;
	if (body.isMember("revision") && !body["revision"].isNull())
	{
		if ((!body["revision"].isUInt64() && !body["revision"].isInt64()) ||
			(body["revision"].isInt64() && body["revision"].asInt64() < 0))
			throw std::invalid_argument("revision must be a non-negative integer");
		requestedRevision = body["revision"].asUInt64();
	}
	auto &store = TenancyStore::instance();
	const auto snapshot = store.policySnapshotJson();
	const auto snapshotRevision = snapshot["revision"].asUInt64();
	if (requestedRevision && *requestedRevision != snapshotRevision)
		throw ConflictException("policy revision does not match the current revision; re-export and retry");
	if (!dryRun)
		store.requireWritable();

	struct ParsedDocument
	{
		std::string kind;
		std::string name;
		std::string namespaceName;
		std::string action;
		Json::Value document;
		Json::Value definition;
	};
	std::vector<ParsedDocument> parsed;
	constexpr auto API_VERSION = "appmesh.io/v1";
	const auto documents = body["documents"];
	std::set<std::string> seenDocuments;
	for (const auto &document : documents)
	{
		if (!document.isObject())
			throw std::invalid_argument("policy document must be an object");
		if (document.isMember("apiVersion") && !document["apiVersion"].isNull())
		{
			if (!document["apiVersion"].isString() || (document["apiVersion"].asString() != API_VERSION &&
													   !document["apiVersion"].asString().empty()))
				throw std::invalid_argument(std::string("policy document apiVersion must be ") + API_VERSION);
		}
		const auto kind = Utility::stdStringTrim(JSON::optionalString(document, "kind"));
		if (kind != "Namespace" && kind != "Role" && kind != "Group" && kind != "RoleBinding")
			throw std::invalid_argument("unknown policy document kind: " + kind);
		if (!document.isMember("metadata") || !document["metadata"].isObject())
			throw std::invalid_argument("policy document requires metadata");
		const auto &metadata = document["metadata"];
		const auto name = Utility::stdStringTrim(JSON::optionalString(metadata, "name"));
		if (name.empty())
			throw std::invalid_argument("policy document requires metadata.name");
		std::string namespaceName;
		if (kind == "RoleBinding")
		{
			namespaceName = Utility::stdStringTrim(JSON::optionalString(metadata, "namespace"));
			if (namespaceName.empty())
				namespaceName = Utility::stdStringTrim(JSON::optionalString(document, "namespace"));
		}
		// Binding ids are global, so the same id in two namespaces is a duplicate.
		const auto key = kind + '\0' + (kind == "RoleBinding" ? std::string() : namespaceName) + '\0' + name;
		if (!seenDocuments.insert(key).second)
			throw std::invalid_argument("duplicate policy document: " + kind + "/" + name);
		ParsedDocument entry;
		entry.kind = kind;
		entry.name = name;
		entry.namespaceName = namespaceName;
		entry.document = document;
		parsed.push_back(std::move(entry));
	}

	// All dry-run validation and optimistic change detection use this one working copy.
	std::set<std::string> namespaces;
	std::map<std::string, Json::Value> namespaceDefs;
	for (const auto &namespaceDef : snapshot["namespaces"])
	{
		const auto name = namespaceDef["name"].asString();
		namespaces.insert(name);
		namespaceDefs[name] = namespaceDef;
	}
	namespaces.insert("default");
	namespaces.insert("system");
	std::set<std::string> builtinRoles;
	std::set<std::string> allRoleNames;
	std::map<std::string, Json::Value> roleDefs;
	for (const auto &role : snapshot["roles"])
	{
		const auto name = role["name"].asString();
		allRoleNames.insert(name);
		if (role.isMember("builtin") && role["builtin"].asBool())
			builtinRoles.insert(name);
		else
			roleDefs[name] = role["rules"];
	}
	std::map<std::string, Json::Value> bindingDefs;
	for (const auto &binding : snapshot["bindings"])
		bindingDefs[binding["id"].asString()] = binding;
	std::map<std::string, Json::Value> groupDefs;
	for (const auto &group : snapshot["groups"])
		groupDefs[group["name"].asString()] = group;

	const auto normalizeResourceNames = [](const Json::Value &value)
	{
		if (value.isNull())
			return Json::Value(Json::arrayValue);
		if (!value.isArray())
			throw std::invalid_argument("resourceNames must be an array");
		Json::Value names(Json::arrayValue);
		std::set<std::string> seen;
		for (const auto &name : value)
		{
			if (!name.isString() || !validResourceNamePattern(name.asString()))
				throw std::invalid_argument("resourceNames must be exact names without wildcards or regex");
			if (seen.insert(name.asString()).second)
				names.append(name.asString());
		}
		if (names.empty())
			throw std::invalid_argument("resourceNames must not be empty");
		return names;
	};

	// Validate Namespace documents.
	for (auto &entry : parsed)
	{
		if (entry.kind != "Namespace")
			continue;
		if (!isValidNamespaceName(entry.name))
			throw std::invalid_argument("invalid namespace name: " + entry.name);
		if (isBuiltinNamespace(entry.name))
			throw std::invalid_argument("namespace is reserved: " + entry.name);
		const auto &document = entry.document;
		const auto &metadata = document["metadata"];
		Json::Value labels(Json::objectValue);
		const Json::Value *labelSource = nullptr;
		if (document.isMember("labels") && !document["labels"].isNull())
			labelSource = &document["labels"];
		else if (metadata.isMember("labels") && !metadata["labels"].isNull())
			labelSource = &metadata["labels"];
		if (labelSource)
		{
			if (!labelSource->isObject())
				throw std::invalid_argument("namespace labels must be an object");
			for (const auto &key : labelSource->getMemberNames())
			{
				if (key.empty() || !(*labelSource)[key].isString())
					throw std::invalid_argument("namespace labels must map non-empty keys to strings");
				labels[key] = (*labelSource)[key].asString();
			}
		}
		std::string description;
		if (document.isMember("description") && !document["description"].isNull())
			description = JSON::optionalString(document, "description");
		else if (metadata.isMember("description") && !metadata["description"].isNull())
			description = JSON::optionalString(metadata, "description");
		Json::Value definition(Json::objectValue);
		definition["name"] = entry.name;
		definition["description"] = description;
		definition["labels"] = labels;
		if (namespaces.count(entry.name) != 0)
		{
			const auto existing = namespaceDefs.find(entry.name);
			if (existing == namespaceDefs.end() ||
				existing->second.get("description", "").asString() != description ||
				!existing->second.isMember("labels") || existing->second["labels"] != labels)
				throw std::invalid_argument("namespace metadata update is not supported: " + entry.name);
			entry.action = "unchanged";
		}
		else
		{
			entry.action = "create";
			namespaces.insert(entry.name);
		}
		entry.definition = std::move(definition);
	}

	// Validate Role documents.
	for (auto &entry : parsed)
	{
		if (entry.kind != "Role")
			continue;
		if (!isValidRoleName(entry.name))
			throw std::invalid_argument("invalid role name: " + entry.name);
		if (builtinRoles.count(entry.name) != 0)
			throw std::invalid_argument("built-in role cannot be overridden: " + entry.name);
		const auto &document = entry.document;
		if (!document.isMember("rules"))
			throw std::invalid_argument("role document requires rules");
		Json::Value definition(Json::objectValue);
		definition["rules"] = validatePolicyRules(document["rules"]);
		const auto existing = roleDefs.find(entry.name);
		if (existing == roleDefs.end())
			entry.action = "create";
		else
			entry.action = existing->second == definition["rules"] ? "unchanged" : "update";
		roleDefs[entry.name] = definition["rules"];
		allRoleNames.insert(entry.name);
		entry.definition = std::move(definition);
	}

	// Validate Group documents before any binding that references them.
	for (auto &entry : parsed)
	{
		if (entry.kind != "Group")
			continue;
		if (!isValidRoleName(entry.name))
			throw std::invalid_argument("invalid group name: " + entry.name);
		const auto &document = entry.document;
		JSON::rejectUnknownFields(document, {"apiVersion", "kind", "metadata", "members"}, "policy Group");
		if (!document.isMember("members") || !document["members"].isArray())
			throw std::invalid_argument("group document requires a members array");
		validateGroupMembers(document["members"]);
		Json::Value members(Json::arrayValue);
		std::set<std::string> seenMembers;
		for (const auto &member : document["members"])
			if (seenMembers.insert(member.asString()).second)
				members.append(member.asString());
		entry.definition["members"] = std::move(members);
		const auto existing = groupDefs.find(entry.name);
		if (existing == groupDefs.end())
			entry.action = "create";
		else
			entry.action = existing->second["members"] == entry.definition["members"] ? "unchanged" : "update";
		groupDefs[entry.name] = entry.definition;
	}

	// Validate RoleBinding documents.
	for (auto &entry : parsed)
	{
		if (entry.kind != "RoleBinding")
			continue;
		if (!isValidBindingId(entry.name))
			throw std::invalid_argument("invalid binding id: " + entry.name);
		const auto &document = entry.document;
		JSON::rejectUnknownFields(document,
								{"apiVersion", "kind", "metadata", "effect", "role", "roleRef", "resources", "actions",
								 "resourceNames", "subjects", "namespace"},
								"policy RoleBinding");
		if (!entry.namespaceName.empty())
		{
			if (!isValidNamespaceName(entry.namespaceName))
				throw std::invalid_argument("invalid namespace name: " + entry.namespaceName);
			if (namespaces.count(entry.namespaceName) == 0)
				throw std::invalid_argument("binding references unknown namespace: " + entry.namespaceName);
		}
		Json::Value roleRef;
		bool hasRoleRef = false;
		if (document.isMember("roleRef") && !document["roleRef"].isNull())
		{
			if (!document["roleRef"].isObject())
				throw std::invalid_argument("roleRef must be an object");
			roleRef = document["roleRef"];
			hasRoleRef = true;
		}
		auto effect = Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(document, "effect")));
		const auto roleRefEffect = hasRoleRef ? Utility::strTolower(Utility::stdStringTrim(JSON::optionalString(roleRef, "effect")))
											  : std::string();
		if (!effect.empty() && !roleRefEffect.empty() && effect != roleRefEffect)
			throw std::invalid_argument("binding effect and roleRef.effect must match");
		if (effect.empty())
			effect = roleRefEffect;
		if (effect.empty())
			effect = "allow";
		if (effect != "allow" && effect != "deny")
			throw std::invalid_argument("binding effect must be allow or deny");

		auto roleName = Utility::stdStringTrim(JSON::optionalString(document, "role"));
		const auto roleRefName = hasRoleRef ? Utility::stdStringTrim(JSON::optionalString(roleRef, "name")) : std::string();
		if (!roleRefName.empty())
		{
			if (!roleName.empty() && roleName != roleRefName)
				throw std::invalid_argument("binding role and roleRef.name must match");
			roleName = roleRefName;
		}
		const bool hasActions = document.isMember("actions") && !document["actions"].isNull();
		const bool hasResources = document.isMember("resources") && !document["resources"].isNull();
		if (!roleName.empty() && (hasActions || hasResources))
			throw std::invalid_argument("binding must specify either role or inline actions/resources");
		Json::Value definition(Json::objectValue);
		definition["id"] = entry.name;
		definition["namespace"] = entry.namespaceName;
		definition["effect"] = effect;
		if (!roleName.empty())
		{
			if (allRoleNames.count(roleName) == 0)
				throw std::invalid_argument("binding references unknown role: " + roleName);
			definition["role"] = roleName;
			if (document.isMember("resourceNames") && !document["resourceNames"].isNull())
				definition["resourceNames"] = normalizeResourceNames(document["resourceNames"]);
		}
		else
		{
			if (!hasActions || !hasResources)
				throw std::invalid_argument("binding requires role or inline actions and resources");
			Json::Value rule(Json::objectValue);
			rule["resources"] = document["resources"];
			rule["actions"] = document["actions"];
			if (document.isMember("resourceNames") && !document["resourceNames"].isNull())
				rule["resourceNames"] = document["resourceNames"];
			Json::Value rules(Json::arrayValue);
			rules.append(rule);
			const auto normalized = validatePolicyRules(rules)[0];
			definition["resources"] = normalized["resources"];
			definition["actions"] = normalized["actions"];
			if (normalized.isMember("resourceNames"))
				definition["resourceNames"] = normalized["resourceNames"];
		}
		if (!document.isMember("subjects") || !document["subjects"].isArray() || document["subjects"].empty())
			throw std::invalid_argument("binding requires a non-empty subjects array");
		Json::Value subjects(Json::arrayValue);
		std::set<std::string> seenSubjects;
		for (const auto &subject : document["subjects"])
		{
			if (!subject.isObject())
				throw std::invalid_argument("binding subject must be an object");
			JSON::rejectUnknownFields(subject, {"kind", "name"}, "subject");
			const auto kind = Utility::stdStringTrim(JSON::optionalString(subject, "kind"));
			const auto subjectName = Utility::stdStringTrim(JSON::optionalString(subject, "name"));
			if (kind != "principal" && kind != "group" && kind != "service")
				throw std::invalid_argument("unknown binding subject kind: " + kind);
			if (subjectName.empty())
				throw std::invalid_argument("binding subject name must not be empty");
			const auto subjectKey = kind + '\0' + subjectName;
			if (!seenSubjects.insert(subjectKey).second)
				continue;
			Json::Value item(Json::objectValue);
			item["kind"] = kind;
			item["name"] = subjectName;
			subjects.append(std::move(item));
		}
		for (const auto &subject : subjects)
		{
			const auto kind = subject["kind"].asString();
			const auto &name = subject["name"].asString();
			if (kind == "group")
			{
				if (groupDefs.count(name) == 0)
					throw ConflictException("group does not exist: " + name);
			}
			else
			{
				validatePrincipalSubject(kind, name);
			}
		}
		definition["subjects"] = std::move(subjects);
		const auto existing = bindingDefs.find(entry.name);
		if (existing == bindingDefs.end())
			entry.action = "create";
		else
			entry.action = existing->second == definition ? "unchanged" : "update";
		bindingDefs[entry.name] = definition;
		entry.definition = std::move(definition);
	}

	std::size_t appliedCount = 0;
	if (!dryRun)
	{
		std::vector<std::size_t> order(parsed.size());
		for (std::size_t i = 0; i < order.size(); ++i)
			order[i] = i;
		const auto kindRank = [](const std::string &kind)
		{
			if (kind == "Namespace")
				return 0;
			if (kind == "Role")
				return 1;
			if (kind == "Group")
				return 2;
			if (kind == "RoleBinding")
				return 3;
			return 4;
		};
		std::stable_sort(order.begin(), order.end(), [&parsed, &kindRank](std::size_t left, std::size_t right)
						 { return kindRank(parsed[left].kind) < kindRank(parsed[right].kind); });
		std::vector<TenancyStore::PolicyChange> changesToApply;
		changesToApply.reserve(parsed.size());
		for (const auto index : order)
		{
			const auto &entry = parsed[index];
			if (entry.action == "unchanged")
				continue;
			TenancyStore::PolicyChange change;
			change.name = entry.name;
			change.namespaceName = entry.namespaceName;
			change.definition = entry.definition;
			if (entry.kind == "Namespace")
				change.kind = TenancyStore::PolicyChange::Kind::Namespace;
			else if (entry.kind == "Role")
				change.kind = TenancyStore::PolicyChange::Kind::Role;
			else if (entry.kind == "Group")
				change.kind = TenancyStore::PolicyChange::Kind::Group;
			else
				change.kind = TenancyStore::PolicyChange::Kind::RoleBinding;
			changesToApply.push_back(std::move(change));
		}
		if (store.applyPolicyChanges(changesToApply, snapshotRevision))
			appliedCount = changesToApply.size();
	}

	Json::Value changes(Json::arrayValue);
	for (const auto &entry : parsed)
	{
		Json::Value item(Json::objectValue);
		item["kind"] = entry.kind;
		item["name"] = entry.name;
		if (!entry.namespaceName.empty())
			item["namespace"] = entry.namespaceName;
		item["action"] = entry.action;
		changes.append(std::move(item));
	}
	Json::Value result(Json::objectValue);
	result["dry_run"] = dryRun;
	result["applied"] = appliedCount > 0;
	result["applied_count"] = Json::UInt64(appliedCount);
	result["revision"] = Json::UInt64(store.revision());
	result["changes"] = changes;
	result["documents"] = std::move(changes);
	message->reply(web::http::status_codes::OK, result);
}

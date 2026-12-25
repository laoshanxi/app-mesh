// src/daemon/rest/handler/SecurityHandler.cpp
#include "SecurityHandler.h"

#include "../../DaemonContext.h"

#include <fstream>
#include <set>

#include "../../../common/Utility.h"
#include "../../../common/json.h"
#include "../../security/ClusterNodes.h"
#include "../../security/Security.h"
#include "../../security/TenancyStore.h"
#include "../../security/VaultClient.h"
#include "../http/HttpRequest.h"

namespace
{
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
}

SecurityHandler::SecurityHandler(DaemonContext &context) : RestBase(context) {}

void SecurityHandler::registerRoutes(RestRouter &router)
{
	using std::placeholders::_1;
	using std::placeholders::_2;

	router.addRoute(web::http::methods::GET, REST_PATH_AUTH_CONFIG, "",
					std::bind(&SecurityHandler::apiAuthConfig, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_PROTECTED_RESOURCE_METADATA, "",
					std::bind(&SecurityHandler::apiProtectedResourceMetadata, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_ENROLL_FIRST_ADMIN, "",
					std::bind(&SecurityHandler::apiEnrollFirstAdmin, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_PRINCIPAL_SELF, "",
					std::bind(&SecurityHandler::apiPrincipalSelf, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_PRINCIPAL_PERMISSIONS, "",
					std::bind(&SecurityHandler::apiPrincipalPermissionsView, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_PRINCIPALS, PERMISSION_KEY_principal_list,
					std::bind(&SecurityHandler::apiPrincipalsView, this, _1, _2));
	router.addRoute(web::http::methods::PATCH, REST_PATH_PRINCIPAL, PERMISSION_KEY_principal_update,
					std::bind(&SecurityHandler::apiPrincipalUpdate, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_PRINCIPAL, PERMISSION_KEY_principal_delete,
					std::bind(&SecurityHandler::apiPrincipalDelete, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_SEC_ROLE_VIEW_ALL, PERMISSION_KEY_role_view,
					std::bind(&SecurityHandler::apiRolesView, this, _1, _2));
	router.addRoute(web::http::methods::PUT, REST_PATH_SEC_ROLE_UPDATE, PERMISSION_KEY_role_update,
					std::bind(&SecurityHandler::apiRoleUpdate, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_SEC_ROLE_DELETE, PERMISSION_KEY_role_delete,
					std::bind(&SecurityHandler::apiRoleDelete, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_SEC_PERM_VIEW_ALL, PERMISSION_KEY_permission_list,
					std::bind(&SecurityHandler::apiPermissionsView, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_SEC_API_KEYS, "",
					std::bind(&SecurityHandler::apiApiKeysView, this, _1, _2));
	router.addRoute(web::http::methods::POST, REST_PATH_SEC_API_KEYS, "",
					std::bind(&SecurityHandler::apiApiKeyIssue, this, _1, _2));
	router.addRoute(web::http::methods::DEL, REST_PATH_SEC_API_KEY, "",
					std::bind(&SecurityHandler::apiApiKeyDelete, this, _1, _2));

	router.addRoute(web::http::methods::GET, REST_PATH_AUTH_REPLICATION_POLICY, "",
					std::bind(&SecurityHandler::apiAuthReplicationPolicy, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_AUTH_REPLICATION_STATUS, PERMISSION_KEY_policy_view,
					std::bind(&SecurityHandler::apiAuthReplicationStatus, this, _1, _2));
	router.addRoute(web::http::methods::GET, REST_PATH_CLUSTER_NODES, PERMISSION_KEY_host_forward,
					std::bind(&SecurityHandler::apiClusterNodes, this, _1, _2));
}

void SecurityHandler::apiAuthConfig(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, m_context.security()->authConfig());
}

void SecurityHandler::apiProtectedResourceMetadata(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, m_context.security()->protectedResourceMetadata());
}

void SecurityHandler::apiEnrollFirstAdmin(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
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
		enrolled = m_context.security()->enrollFirstAdminPinned(message->transportPrincipalId());
	else
		enrolled = m_context.security()->enrollFirstAdmin(getBearerToken(message));
	auto response = enrolled->asJson();
	response["permissions"] = JSON::toJsonArray(m_context.security()->permissions(enrolled->id()));
	message->reply(web::http::status_codes::OK, response);
}

void SecurityHandler::apiPrincipalSelf(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const auto principalId = permissionCheck(message, "");
	auto response = m_context.security()->principal(principalId)->asJson();
	response["permissions"] = JSON::toJsonArray(m_context.security()->permissions(principalId));
	message->reply(web::http::status_codes::OK, response);
}

void SecurityHandler::apiPrincipalsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, m_context.security()->principalsJson());
}

void SecurityHandler::apiPrincipalUpdate(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const auto &principalId = params.at("principal");
	const auto definition = message->extractJsonObject();
	if (const auto unknown = unknownPrincipalFields(definition); !unknown.empty())
		throw std::invalid_argument("unknown principal field(s): " + unknown +
									"; see the PrincipalPolicy schema in the REST API documentation");
	m_context.security()->updatePrincipal(principalId, definition);
	message->reply(web::http::status_codes::OK, m_context.security()->principal(principalId)->asJson());
}

void SecurityHandler::apiPrincipalDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	m_context.security()->deletePrincipal(params.at("principal"));
	message->reply(web::http::status_codes::NoContent);
}

void SecurityHandler::apiRolesView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, m_context.security()->rolesJson());
}

void SecurityHandler::apiRoleUpdate(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "SecurityHandler::apiRoleUpdate() ";

	const auto &pathRoleName = params.at("role");

	m_context.security()->updateRole(pathRoleName, message->extractJson());

	LOG_INF << fname << "Role <" << pathRoleName << "> updated by <" << message->m_remote_address << ">";
	message->reply(web::http::status_codes::OK, Utility::text2json("Role update success"));
}

void SecurityHandler::apiRoleDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "SecurityHandler::apiRoleDelete() ";

	const auto &pathRoleName = params.at("role");

	m_context.security()->deleteRole(pathRoleName);

	LOG_INF << fname << "Role <" << pathRoleName << "> deleted";
	message->reply(web::http::status_codes::OK, Utility::text2json("Role delete success"));
}

void SecurityHandler::apiPermissionsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	auto permissions = m_context.security()->allPermissions();
	auto json = Json::Value(Json::arrayValue);
	for (auto &perm : permissions)
	{
		json.append(std::string(perm));
	}
	message->reply(web::http::status_codes::OK, json);
}

void SecurityHandler::apiPrincipalPermissionsView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const auto principalId = permissionCheck(message, "");
	const auto permissions = m_context.security()->permissions(principalId);
	auto json = Json::Value(Json::arrayValue);
	for (auto &perm : permissions)
	{
		json.append(std::string(perm));
	}
	message->reply(web::http::status_codes::OK, json);
}

void SecurityHandler::apiApiKeysView(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const auto principalId = permissionCheck(message, "");
	bool all = false;
	if (message->m_query.count("all") != 0)
	{
		// Listing every principal's keys is the admin view of the policy.
		permissionCheck(message, PERMISSION_KEY_principal_list);
		all = true;
	}
	message->reply(web::http::status_codes::OK, m_context.security()->apiKeysJson(principalId, all));
}

void SecurityHandler::apiApiKeyIssue(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "SecurityHandler::apiApiKeyIssue() ";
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
	const auto issued = m_context.security()->issueApiKey(target);
	LOG_INF << fname << "API key <" << issued["key_id"].asString() << "> issued to <" << target << "> by <" << principalId
			<< ">";
	// The secret is shown exactly once; no intermediary may retain it.
	message->reply(web::http::status_codes::OK, issued, {{"Cache-Control", "no-store"}});
}

void SecurityHandler::apiApiKeyDelete(const std::shared_ptr<HttpRequest> &message, const RestPathParams &params)
{
	const static char fname[] = "SecurityHandler::apiApiKeyDelete() ";
	const auto principalId = permissionCheck(message, "");
	const auto &keyId = params.at("key");
	const bool manageAll = m_context.security()->permissions(principalId).count(PERMISSION_KEY_principal_update) != 0;
	if (!m_context.security()->deleteApiKey(keyId, principalId, manageAll))
		throw NotFoundException("API key not found");
	LOG_INF << fname << "API key <" << keyId << "> revoked by <" << principalId << ">";
	message->reply(web::http::status_codes::NoContent);
}

void SecurityHandler::apiAuthReplicationStatus(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, TenancyStore::instance().replicationStatusJson());
}

void SecurityHandler::apiClusterNodes(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	message->reply(web::http::status_codes::OK, ClusterNodes::instance().nodesJson());
}

void SecurityHandler::apiAuthReplicationPolicy(const std::shared_ptr<HttpRequest> &message, const RestPathParams &)
{
	const static char fname[] = "SecurityHandler::apiAuthReplicationPolicy() ";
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
					matchedLabel = AuthReplication::matchToken({{std::move(expectedToken), requestedLabel}}, presented);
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
	ClusterNodes::instance().observeFollower(matchedLabel, message->m_headers.get(HTTP_HEADER_KEY_AppMesh_Node_Host),
											 message->m_headers.get(HTTP_HEADER_KEY_AppMesh_Node_Port),
											 message->m_headers.get(HTTP_HEADER_KEY_AppMesh_Node_Interval));
	auto snapshot = m_context.security()->replicationPolicySnapshot();
	snapshot["ClusterNodes"] = ClusterNodes::instance().ownerNodesJson();
	message->reply(web::http::status_codes::OK, snapshot);
}

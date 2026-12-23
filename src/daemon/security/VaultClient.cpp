#include "VaultClient.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>

#include "../../common/RestClient.h"
#include "../../common/StreamLogger.h"
#include "../../common/Utility.h"
#include "../../common/json.h"

namespace
{
	constexpr int REQUEST_TIMEOUT_SECONDS = 5;
	// A Vault outage must not take the pull loop's thread for a long ride;
	// one short retry smooths a leader election blip.
	constexpr int READ_ATTEMPTS = 2;
	constexpr int64_t DEFAULT_TOKEN_TTL_SECONDS = 300;
	const char *ENV_VAULT_CACERT = "APPMESH_VAULT_CACERT";
	const char *ENV_VAULT_TLS_SKIP_VERIFY = "APPMESH_VAULT_TLS_SKIP_VERIFY";

	struct CachedAppRoleToken
	{
		std::string token;
		std::chrono::steady_clock::time_point expiresAt;
	};

	std::mutex g_appRoleCacheMutex;
	std::unordered_map<std::string, CachedAppRoleToken> g_appRoleCache;

	std::string appRoleCacheKey(const VaultClient::Config &config, const std::string &roleId, const std::string &secretId)
	{
		return config.address + '\0' + roleId + '\0' + secretId;
	}

	/// Vault HTTP failure with the status attached, so a caller can tell one
	/// revoked entry (404) from an outage.
	struct VaultRequestError : std::runtime_error
	{
		VaultRequestError(const std::string &message, int status) : std::runtime_error(message), status(status) {}
		const int status;
	};

	/// https verifies by default (APPMESH_VAULT_CACERT or the system store);
	/// only APPMESH_VAULT_TLS_SKIP_VERIFY opts out. Inert for http addresses.
	ClientSSLConfig vaultTlsConfig(const VaultClient::Config &config)
	{
		ClientSSLConfig ssl;
		ssl.m_verify_server = config.verifyServer;
		const auto skip = Utility::getenvTrimmed(ENV_VAULT_TLS_SKIP_VERIFY);
		if (skip == "1" || skip == "true")
			ssl.m_verify_server = false;
		ssl.m_ca_location = !config.caPath.empty() ? config.caPath
												   : Utility::getenvTrimmed(ENV_VAULT_CACERT);
		return ssl;
	}

	std::pair<std::string, int64_t> loginAppRoleWithLease(const VaultClient::Config &config, const std::string &roleId,
														  const std::string &secretId)
	{
		Json::Value body(Json::objectValue);
		body["role_id"] = roleId;
		body["secret_id"] = secretId;
		// AppRole login takes no X-Vault-Token: issue it directly.
		const auto ssl = vaultTlsConfig(config);
		const auto response = RestClient::request(config.address, web::http::methods::POST, "/v1/auth/approle/login",
												  JSON::dump(body), {}, {}, REQUEST_TIMEOUT_SECONDS, &ssl);
		std::string lastError =
			response ? "HTTP " + std::to_string(response->statusCode) : std::string("transport failure");
		if (response && response->statusCode == 200)
		{
			const auto auth = JSON::parse(response->text)["auth"];
			const auto token = auth["client_token"].asString();
			if (!token.empty())
			{
				const int64_t lease = auth.isMember("lease_duration") && auth["lease_duration"].isIntegral()
										  ? auth["lease_duration"].asInt64()
										  : 0;
				return {token, lease};
			}
			lastError = "login response carries no client token";
		}
		throw std::runtime_error("Vault AppRole login failed: " + lastError);
	}

	struct ResolvedCredential
	{
		std::string token;
		std::string cacheKey; // non-empty when backed by AppRole cache
	};

	ResolvedCredential resolveAccessToken(const VaultClient::Config &config, bool forceRefresh = false)
	{
		std::ifstream in(config.tokenFile, std::ios::binary);
		if (!in)
			throw std::runtime_error("Vault token file <" + config.tokenFile + "> is not readable");
		std::string first, second;
		std::getline(in, first);
		std::getline(in, second);
		first = Utility::stdStringTrim(first);
		second = Utility::stdStringTrim(second);
		if (first.empty())
			throw std::runtime_error("Vault token file <" + config.tokenFile + "> is empty");
		if (second.empty())
			return {std::move(first), {}};

		const auto key = appRoleCacheKey(config, first, second);
		const auto now = std::chrono::steady_clock::now();
		if (!forceRefresh)
		{
			std::lock_guard<std::mutex> lock(g_appRoleCacheMutex);
			if (const auto it = g_appRoleCache.find(key); it != g_appRoleCache.end() && now < it->second.expiresAt)
				return {it->second.token, key};
		}

		const auto [token, lease] = loginAppRoleWithLease(config, first, second);
		int64_t ttlSec = DEFAULT_TOKEN_TTL_SECONDS;
		if (lease > 0)
		{
			const int64_t byRatio = (lease * 3) / 4;
			ttlSec = std::max<int64_t>(1, lease > 30 ? std::min(byRatio, lease - 30) : byRatio);
		}
		{
			std::lock_guard<std::mutex> lock(g_appRoleCacheMutex);
			g_appRoleCache[key] = {token, std::chrono::steady_clock::now() + std::chrono::seconds(ttlSec)};
		}
		return {std::move(token), key};
	}

	void invalidateAppRoleCache(const std::string &cacheKey)
	{
		if (cacheKey.empty())
			return;
		std::lock_guard<std::mutex> lock(g_appRoleCacheMutex);
		g_appRoleCache.erase(cacheKey);
	}

	std::shared_ptr<HttpResponse> vaultRequestWithCredential(const VaultClient::Config &config, ResolvedCredential &cred,
															 const std::string &path,
															 const std::string &method = web::http::methods::GET)
	{
		const auto ssl = vaultTlsConfig(config);
		bool retriedAuth = false;
		while (true)
		{
			std::map<std::string, std::string> headers{{"X-Vault-Token", cred.token}};
			std::string lastError;
			int lastStatus = 0;
			for (int attempt = 0; attempt < READ_ATTEMPTS; ++attempt)
			{
				const auto response =
					RestClient::request(config.address, method, path, "", headers, {}, REQUEST_TIMEOUT_SECONDS, &ssl);
				if (response && response->statusCode >= 200 && response->statusCode < 300)
					return response;
				lastStatus = response ? response->statusCode : 0;
				lastError = response ? "HTTP " + std::to_string(response->statusCode)
									 : std::string("transport failure");
				if (response && response->statusCode == 403)
					break;
				std::this_thread::sleep_for(std::chrono::milliseconds(100));
			}
			if (lastStatus == 403 && !retriedAuth && !cred.cacheKey.empty())
			{
				retriedAuth = true;
				invalidateAppRoleCache(cred.cacheKey);
				cred = resolveAccessToken(config, true);
				continue;
			}
			throw VaultRequestError("Vault request <" + path + "> failed: " + lastError, lastStatus);
		}
	}

	/// The KV path honors the same override the operator tooling uses
	/// (APPMESH_REPLICATION_VAULT_KV_PATH), so a custom prefix deploys
	/// consistently on both sides: the engine reads what the tooling writes.
	std::string kvPath()
	{
		const auto custom = Utility::getenvTrimmed("APPMESH_REPLICATION_VAULT_KV_PATH");
		return custom.empty() ? std::string(VaultClient::KV_PATH) : custom;
	}

	std::string readReplicationTokenWithCredential(const VaultClient::Config &config, ResolvedCredential &cred,
												   const std::string &label)
	{
		try
		{
			const auto response = vaultRequestWithCredential(
				config, cred, std::string("/v1/") + VaultClient::KV_MOUNT + "/data/" + kvPath() + "/" + label);
			const auto root = JSON::parse(response->text);
			// KV v2 wraps values: {"data": {"data": {"token": ...}, ...}}
			return root["data"]["data"]["token"].asString();
		}
		catch (const VaultRequestError &e)
		{
			if (e.status == 404)
				return {};
			throw;
		}
	}
} // namespace

std::vector<AuthReplication::AcceptedToken> VaultClient::listReplicationTokens(const Config &config)
{
	auto cred = resolveAccessToken(config);
	std::shared_ptr<HttpResponse> response;
	try
	{
		response =
			vaultRequestWithCredential(config, cred, std::string("/v1/") + KV_MOUNT + "/metadata/" + kvPath() + "?list=true");
	}
	catch (const VaultRequestError &e)
	{
		// An empty KV store lists as 404: that is "no entries", not an outage.
		if (e.status == 404)
			return {};
		throw;
	}
	const auto root = JSON::parse(response->text);
	const auto &keys = root["data"]["keys"];
	if (!keys.isArray())
		throw std::runtime_error("Vault list response has no key array");
	std::vector<AuthReplication::AcceptedToken> tokens;
	for (const auto &key : keys)
	{
		if (!key.isString() || key.asString().empty())
			continue;
		const auto label = Utility::stdStringTrim(key.asString(), "/");
		const auto entry = readReplicationTokenWithCredential(config, cred, label);
		if (!entry.empty())
			tokens.push_back({entry, label});
	}
	return tokens;
}

std::string VaultClient::loginAppRole(const Config &config, const std::string &roleId, const std::string &secretId)
{
	return loginAppRoleWithLease(config, roleId, secretId).first;
}

std::string VaultClient::readReplicationToken(const Config &config, const std::string &label)
{
	auto cred = resolveAccessToken(config);
	return readReplicationTokenWithCredential(config, cred, label);
}

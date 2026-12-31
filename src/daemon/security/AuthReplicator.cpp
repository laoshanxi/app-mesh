#include "AuthReplicator.h"

#include "AuthReplicationTokens.h"
#include "ClusterNodes.h"
#include "VaultClient.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "../../common/QuitHandler.h"
#include "../../common/RestClient.h"
#include "../../common/TlsConfig.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "../../common/os/filesystem.h"
#include "../Configuration.h"
#include "Security.h"
#include "TenancyStore.h"

namespace
{
	constexpr int DEFAULT_INTERVAL_SECONDS = 30;
	constexpr int MIN_INTERVAL_SECONDS = 5;
	constexpr int MAX_INTERVAL_SECONDS = 3600;
	constexpr int PULL_TIMEOUT_SECONDS = 5;
	const char *REPLICATION_POLICY_PATH = "/appmesh/auth/replication/policy";

	std::string readTokenFile(const std::string &path)
	{
		std::ifstream in(path, std::ios::binary);
		if (!in)
			return {};
		std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
		// Per-follower token file, one token per line; this node presents the FIRST one —
		// in the shared-file (compose) topology that line is the cluster's shared token.
		const auto tokens = AuthReplication::parseTokenFile(content);
		return tokens.empty() ? std::string() : tokens.front().token;
	}

	// Vault-sourced token: one KV read per cache miss, so rotations propagate without a restart
	// while an idle cluster stays quiet. Missing entry or Vault outage fails the pull closed.
	std::string readVaultToken(const std::string &label)
	{
		VaultClient::Config config;
		config.address = Utility::getenvTrimmed(AuthReplication::ENV_VAULT_ADDR);
		config.tokenFile = Utility::getenvTrimmed(AuthReplication::ENV_VAULT_TOKEN_FILE);
		return VaultClient::readReplicationToken(config, label);
	}
}

AuthReplicator &AuthReplicator::instance()
{
	static AuthReplicator replicator;
	return replicator;
}

void AuthReplicator::start()
{
	if (m_worker.joinable())
		return;
	const auto vaultAddress = Utility::getenvTrimmed(AuthReplication::ENV_VAULT_ADDR);
	const bool vaultSource = Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_SOURCE) == "vault" && !vaultAddress.empty();
	m_tokenFile = Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_FILE);
	// The Vault source reads its credential from Vault, not from the accept file: requiring the
	// file here would leave the documented vault-only configuration without any replication at all.
	if (m_tokenFile.empty() && !vaultSource)
		return;
	m_source = Utility::getenvTrimmed(AuthReplication::ENV_FROM);
	if (m_source.empty())
	{
		// Owner side: publish a random token for the followers' read-only volume; no pull runs here,
		// and the Vault source never reads the file, so no unused credential is left on disk.
		if (!vaultSource)
			ensureOwnerTokenFile();
		return;
	}
	// Fail fast so a bad scheme disables replication instead of warning every interval.
	if (!Utility::startWith(m_source, "https://"))
	{
		LOG_ERR << "authorization replication disabled: source <" << m_source
				<< "> must use https:// with server certificate verification; the snapshot carries every API-key secret, plain http would leak it in cleartext";
		return;
	}
	const auto interval = Utility::getenv(AuthReplication::ENV_INTERVAL);
	if (!interval.empty())
	{
		try
		{
			m_intervalSeconds = std::clamp(std::stoi(interval), MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS);
		}
		catch (const std::exception &)
		{
			m_intervalSeconds = DEFAULT_INTERVAL_SECONDS;
		}
	}
	m_caPath = Utility::getenvTrimmed(AuthReplication::ENV_CA);
	if (vaultSource)
		LOG_INF << "authorization replication enabled: from <" << m_source << "> every <" << m_intervalSeconds
				<< ">s, Vault token source <" << vaultAddress << ">";
	else
		LOG_INF << "authorization replication enabled: from <" << m_source << "> every <" << m_intervalSeconds
				<< ">s, token file <" << m_tokenFile << ">";
	m_worker = std::thread(&AuthReplicator::run, this);
}

void AuthReplicator::notifyPolicyMiss()
{
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		m_missPending = true;
	}
	m_wakeup.notify_all();
}

void AuthReplicator::synchronizeBeforeRecovery()
{
	m_source = Utility::getenvTrimmed(AuthReplication::ENV_FROM);
	if (m_source.empty())
		return;
	m_tokenFile = Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_FILE);
	m_caPath = Utility::getenvTrimmed(AuthReplication::ENV_CA);
	pullOnce();
}

AuthReplicator::~AuthReplicator()
{
	{
		std::lock_guard<std::mutex> guard(m_mutex);
		m_stopped = true;
	}
	m_wakeup.notify_all();
	if (m_worker.joinable())
		m_worker.join();
}

void AuthReplicator::run()
{
	const static char fname[] = "AuthReplicator::run() ";
	LOG_INF << fname << "authorization replication worker started";
	bool firstRound = true;
	while (true)
	{
		if (!firstRound)
		{
			std::unique_lock<std::mutex> lock(m_mutex);
			// An interval tick and a policy miss both end this wait early; misses arriving
			// during a pull coalesce into the next round.
			m_wakeup.wait_for(lock, std::chrono::seconds(m_intervalSeconds), [this] { return m_stopped || m_missPending; });
			if (m_stopped)
				break;
			m_missPending = false;
		}
		firstRound = false;
		if (QuitHandler::instance()->shouldExit())
			break;
		pullOnce();
	}
	LOG_INF << fname << "authorization replication worker exited";
}

void AuthReplicator::pullOnce()
{
	const static char fname[] = "AuthReplicator::pullOnce() ";
	try
	{
		std::string token;
		std::string label;
		const auto source = Utility::getenvTrimmed(AuthReplication::ENV_TOKEN_SOURCE);
		std::string vaultAddress;
		if (source == "vault")
			vaultAddress = Utility::getenvTrimmed(AuthReplication::ENV_VAULT_ADDR);
		if (!vaultAddress.empty())
		{
			label = Utility::getenvTrimmed(AuthReplication::ENV_LABEL);
			if (label.empty() || !AuthReplication::isValidLabel(label))
			{
				LOG_WAR << fname
						<< "APPMESH_AUTH_REPLICATION_LABEL is required with the Vault token source and may only use"
						   " letters, digits, '.', '_' or '-'";
				return;
			}
			constexpr auto TOKEN_TTL = std::chrono::minutes(15);
			// Cached: the owner re-verifies every pull, so the TTL only bounds rotation pickup;
			// a rejected pull re-reads via the stale flag.
			const auto now = std::chrono::steady_clock::now();
			if (m_vaultTokenStale || m_vaultToken.empty() || now - m_vaultTokenAt >= TOKEN_TTL)
			{
				try
				{
					m_vaultToken = readVaultToken(label);
					m_vaultTokenAt = now;
					m_vaultTokenStale = false;
				}
				catch (const std::exception &e)
				{
					if (m_vaultToken.empty())
						throw;
					LOG_WAR << fname << "replication token refresh failed, keeping the cached token: " << e.what();
				}
			}
			token = m_vaultToken;
		}
		else
			token = readTokenFile(m_tokenFile);
		if (token.empty())
		{
			LOG_WAR << fname << "replication token is missing or empty";
			return;
		}

		// Defense in depth for the recovery path: no TLS options means no pull, never plaintext.
		if (!Utility::startWith(m_source, "https://"))
		{
			LOG_WAR << fname << "replication source <" << m_source
					<< "> rejected: replication requires https:// with server certificate verification";
			return;
		}
		ClientSSLConfig ssl;
		ssl.m_verify_server = true;
		ssl.m_ca_location = m_caPath;
		if (auto config = Configuration::instance())
		{
			TlsConfig::resolveClientCertificate(config->getSSLClientCertificateFile(),
												config->getSSLClientCertificateKeyFile(), ssl.m_client_cert_location,
												ssl.m_client_key_location);
		}
		std::map<std::string, std::string> headers;
		headers[HTTP_HEADER_JWT_Authorization] = HTTP_HEADER_JWT_BearerSpace + token;
		if (!label.empty())
			headers["X-Replication-Label"] = label;
		const auto localNode = ClusterNodes::instance().localNode();
		if (!localNode.host.empty())
		{
			headers[HTTP_HEADER_KEY_AppMesh_Node_Host] = localNode.host;
			headers[HTTP_HEADER_KEY_AppMesh_Node_Port] = std::to_string(localNode.port);
			headers[HTTP_HEADER_KEY_AppMesh_Node_Interval] = std::to_string(m_intervalSeconds);
		}
		const auto response = RestClient::request(m_source, web::http::methods::GET, REPLICATION_POLICY_PATH, "",
												  std::move(headers), {}, PULL_TIMEOUT_SECONDS, &ssl);
		if (response->statusCode != web::http::status_codes::OK)
		{
			LOG_WAR << fname << "replication pull failed: HTTP <" << response->statusCode << ">";
			// A rejection usually means the token was rotated or revoked in Vault: re-read it
			// on the next pull instead of waiting out the TTL.
			if (response->statusCode == web::http::status_codes::Unauthorized ||
				response->statusCode == web::http::status_codes::Forbidden)
				m_vaultTokenStale = true;
			return;
		}
		std::string parseError;
		auto root = JSON::parse(response->text, &parseError);
		if (!parseError.empty())
		{
			LOG_WAR << fname << "replication response was not valid JSON (HTTP " << response->statusCode
					<< "): " << Utility::stdStringTrim(response->text).substr(0, 160);
			return;
		}
		// Cluster membership rides the snapshot but stays outside the replicated policy
		// document and its content hash.
		Json::Value clusterNodes;
		const bool hasClusterNodes = root.isObject() && root.isMember("ClusterNodes");
		if (hasClusterNodes)
		{
			clusterNodes = root["ClusterNodes"];
			root.removeMember("ClusterNodes");
		}
		if (Security::instance()->applyReplicatedPolicy(root))
			LOG_INF << fname << "authorization and tenancy policy synced atomically from <" << m_source << ">";
		if (hasClusterNodes)
			ClusterNodes::instance().applyOwnerSnapshot(clusterNodes);
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "replication pull failed: " << e.what();
	}
}

void AuthReplicator::ensureOwnerTokenFile()
{
	const static char fname[] = "AuthReplicator::ensureOwnerTokenFile() ";
	const auto path = fs::path(m_tokenFile);
	std::error_code ec;
	fs::create_directories(path.parent_path(), ec);
	if (!ec && !Utility::isFileExist(m_tokenFile))
	{
		// 256-bit shared secret, owner-only mode (like the policy file the token authorizes
		// reading); followers mount the directory read-only inside the cluster network.
		std::array<unsigned char, 32> secret{};
		if (RAND_bytes(secret.data(), static_cast<int>(secret.size())) != 1)
		{
			LOG_ERR << fname << "could not generate the replication token: no CSPRNG entropy";
			return;
		}
		auto token = Utility::toHex(secret.data(), secret.size());
		OPENSSL_cleanse(secret.data(), secret.size());
		const auto tmp = os::createTmpFile(m_tokenFile, token + "\n", 0600);
		std::error_code renameError;
		if (!tmp.empty())
			fs::rename(tmp, m_tokenFile, renameError);
		if (tmp.empty() || renameError)
		{
			if (!tmp.empty())
				Utility::removeFile(tmp);
			LOG_ERR << fname << "could not write the replication token to <" << m_tokenFile << ">";
			return;
		}
		OPENSSL_cleanse(token.data(), token.size());
		LOG_INF << fname << "generated the cluster replication token in <" << m_tokenFile << ">";
	}
	// Tighten a pre-existing token left group/world-readable (best effort).
	fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, ec);
}

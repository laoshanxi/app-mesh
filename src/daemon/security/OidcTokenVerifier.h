#pragma once

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>

#include <jwt-cpp/traits/open-source-parsers-jsoncpp/defaults.h>

#include "../../common/RestClient.h"
#include "Principal.h"

/// Generic OIDC resource server verifier: trusts one issuer (Dex), discovers its JWKS, never calls upstream APIs.
class OidcTokenVerifier
{
public:
	struct Config
	{
		std::string issuer;
		std::string dexAccessUrl;
		/// Browser entry fronting the issuer path advertised for WSS/TCP flows; empty advertises this daemon's listener.
		/// The web UI registers <origin>/oauth/callback on it as its single redirect URI.
		std::string browserEntry;
		bool dexTlsVerify{true};
		std::string dexCaPath;
		/// Whether the deployment issues refresh tokens (offline_access); controls auth config and Dex grant types.
		bool refreshToken{true};
		std::string resourceUrl;
		std::string resourceAudience;
		std::string publicClientId;
		std::set<std::string> scopes;
		std::set<std::string> allowedAlgorithms;
	};

	OidcTokenVerifier();
	void init();
	void prewarm();
	Principal verify(const std::string &token);

	const Config &config() const;
	Json::Value publicConfig() const;
	Json::Value protectedResourceMetadata() const;

private:
	using Verifier = jwt::verifier<jwt::default_clock, jwt::traits::open_source_parsers_jsoncpp>;

	struct CachedKey
	{
		/// Verifier built once per key refresh, shared read-only across worker threads.
		std::shared_ptr<const Verifier> verifier;
		std::chrono::steady_clock::time_point fetchedAt;
	};

	void loadConfig();
	void refreshDiscoveryLocked();
	void refreshKeysLocked();
	std::shared_ptr<const Verifier> buildVerifier(const std::string &pem) const;
	std::shared_ptr<const Verifier> resolveKey(const std::string &kid);
	std::string requestJson(const std::string &absoluteUrl) const;
	std::string transportUrl(const std::string &publishedUrl) const;
	static std::string normalizeIssuer(std::string issuer);
	static std::string jwkToPem(const Json::Value &jwk);

	Config m_config;
	std::string m_jwksUri;
	std::map<std::string, CachedKey> m_keys;
	std::map<std::string, std::chrono::steady_clock::time_point> m_negativeKeys;
	std::chrono::steady_clock::time_point m_discoveryFetchedAt;
	std::chrono::steady_clock::time_point m_keysFetchedAt;
	std::chrono::steady_clock::time_point m_keyRefreshAttemptedAt;
	mutable std::recursive_mutex m_mutex;
	ClientSSLConfig m_dexSslConfig;
};

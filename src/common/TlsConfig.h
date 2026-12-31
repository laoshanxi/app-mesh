#pragma once

#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace trantor
{
	struct TLSPolicy;
}

class TlsConfig
{
public:
	/// Verify the PEM certificate and private key load and match; throws std::runtime_error.
	static void validateKeyPair(const std::string &certPath, const std::string &keyPath);
	/// Resolve a configured CA path to a file OpenSSL can load; a directory is bundled under runtimeDir.
	static std::string resolveCaFile(const std::string &configuredPath, const std::string &runtimeDir);
	/// Resolve the client certificate pair; a half-set pair throws std::invalid_argument.
	static void resolveClientCertificate(const std::string &configuredCertFile, const std::string &configuredKeyFile,
										 std::string &certFile, std::string &keyFile);
	/// OpenSSL hardening pairs: protocol floor and cipher allow-list.
	static std::vector<std::pair<std::string, std::string>> cipherConf();
	/// Listener hardening pairs: cipherConf() plus client-certificate verification when a CA is set ("require" rejects a client without a certificate).
	static std::vector<std::pair<std::string, std::string>> serverConf(const std::string &caFile);
	/// trantor server policy for the TCP listener with cipher hardening and optional client verification.
	static std::shared_ptr<trantor::TLSPolicy> serverPolicy(const std::string &certFile, const std::string &keyFile,
															const std::string &caFile);
	/// trantor outbound client policy; falls back to the system trust store when no CA file is set.
	static std::shared_ptr<trantor::TLSPolicy> clientPolicy(bool verifyPeer, const std::string &hostname,
															const std::string &caFile, const std::string &certFile = {},
															const std::string &keyFile = {});
};

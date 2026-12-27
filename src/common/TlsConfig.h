// src/common/TlsConfig.h
#pragma once

#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace trantor
{
	struct TLSPolicy;
}

/// TLS helpers shared by the daemon listeners and outbound clients.
class TlsConfig
{
public:
	/// Verify the PEM certificate and private key load and match; throws std::runtime_error.
	static void validateKeyPair(const std::string &certPath, const std::string &keyPath);
	/// Resolve a configured CA path to a file OpenSSL can load. A directory of
	/// PEM files is concatenated into a path-hashed bundle under <runtimeDir>.
	static std::string resolveCaFile(const std::string &configuredPath, const std::string &runtimeDir);
	/// Resolve the outbound client certificate pair from config paths. A half-set
	/// pair throws std::invalid_argument.
	static void resolveClientCertificate(const std::string &configuredCertFile,
										 const std::string &configuredKeyFile, std::string &certFile,
										 std::string &keyFile);
	/// OpenSSL hardening pairs: protocol floor and cipher allow-list.
	static std::vector<std::pair<std::string, std::string>> cipherConf();
	/// Listener hardening pairs: cipherConf() plus client-certificate verification
	/// when a CA is configured. "require" rejects a client without a certificate.
	static std::vector<std::pair<std::string, std::string>> serverConf(const std::string &caFile);
	/// trantor server policy for the TCP listener: cipher hardening and client
	/// certificate verification when a CA is configured.
	static std::shared_ptr<trantor::TLSPolicy> serverPolicy(const std::string &certFile, const std::string &keyFile,
														   const std::string &caFile);
	/// trantor outbound client policy. With peer verification on and no CA file,
	/// trantor falls back to the system trust store.
	static std::shared_ptr<trantor::TLSPolicy> clientPolicy(bool verifyPeer, const std::string &hostname,
														   const std::string &caFile, const std::string &certFile = {},
														   const std::string &keyFile = {});
};

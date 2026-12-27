// src/common/TlsConfig.cpp
#include "TlsConfig.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <trantor/net/TLSPolicy.h>

#include "Utility.h"

namespace
{
	namespace fs = std::filesystem;

	struct BioDeleter
	{
		void operator()(BIO *bio) const { BIO_free(bio); }
	};
	struct X509Deleter
	{
		void operator()(X509 *cert) const { X509_free(cert); }
	};
	struct KeyDeleter
	{
		void operator()(EVP_PKEY *key) const { EVP_PKEY_free(key); }
	};

	std::string opensslError()
	{
		const auto code = ERR_get_error();
		if (code == 0)
			return "unknown OpenSSL error";
		char buffer[256] = {0};
		ERR_error_string_n(code, buffer, sizeof(buffer));
		return buffer;
	}

	using X509Ptr = std::unique_ptr<X509, X509Deleter>;
	using KeyPtr = std::unique_ptr<EVP_PKEY, KeyDeleter>;

	X509Ptr loadCertificate(const std::string &pemPath)
	{
		ERR_clear_error();
		std::unique_ptr<BIO, BioDeleter> bio(BIO_new_file(pemPath.c_str(), "r"));
		if (!bio)
			throw std::runtime_error("cannot read certificate <" + pemPath + ">: " + opensslError());
		X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
		if (!cert)
			throw std::runtime_error("cannot parse PEM certificate <" + pemPath + ">: " + opensslError());
		return cert;
	}

	std::string bundleFileName(const std::string &caPath)
	{
		std::error_code ec;
		const auto canonical = fs::weakly_canonical(caPath, ec);
		const std::string key = ec ? caPath : canonical.string();
		uint64_t hash = 1469598103934665603ULL;
		for (const unsigned char c : key)
		{
			hash ^= c;
			hash *= 1099511628211ULL;
		}
		char hex[17] = {0};
		std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(hash));
		return std::string("tls-ca-bundle-") + hex + ".pem";
	}

	std::string resolveCaBundle(const std::string &caPath, const std::string &runtimeDir)
	{
		if (caPath.empty())
			return "";
		std::error_code ec;
		const auto status = fs::status(caPath, ec);
		if (ec || !fs::exists(status))
			throw std::runtime_error("CA path <" + caPath + "> does not exist or is not readable");
		if (!fs::is_directory(status))
		{
			if (!fs::is_regular_file(status))
				throw std::runtime_error("CA path <" + caPath + "> is not a regular file or directory");
			return caPath;
		}

		static std::mutex bundleMutex;
		std::lock_guard<std::mutex> lock(bundleMutex);

		std::vector<fs::path> files;
		fs::directory_iterator it(caPath, ec);
		if (ec)
			throw std::runtime_error("cannot read CA directory <" + caPath + ">: " + ec.message());
		for (const fs::directory_iterator end; it != end; it.increment(ec))
		{
			if (ec)
				throw std::runtime_error("cannot read CA directory <" + caPath + ">: " + ec.message());
			std::error_code entryEc;
			if (it->is_regular_file(entryEc))
				files.push_back(it->path());
		}
		if (ec)
			throw std::runtime_error("cannot read CA directory <" + caPath + ">: " + ec.message());
		std::sort(files.begin(), files.end());

		std::string content;
		for (const auto &file : files)
		{
			std::ifstream in(file, std::ios::binary);
			if (!in)
				throw std::runtime_error("cannot read CA file <" + file.string() + ">");
			std::string pem((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
			if (pem.find("-----BEGIN CERTIFICATE-----") == std::string::npos)
				continue;
			content += pem;
			if (!content.empty() && content.back() != '\n')
				content += '\n';
		}
		if (content.empty())
			throw std::runtime_error("CA directory <" + caPath + "> contains no PEM certificates");

		if (runtimeDir.empty())
			throw std::runtime_error("runtime directory is required to bundle CA directory <" + caPath + ">");
		fs::create_directories(runtimeDir, ec);
		if (ec)
			throw std::runtime_error("cannot create runtime directory <" + runtimeDir + ">: " + ec.message());
		const auto bundle = (fs::path(runtimeDir) / bundleFileName(caPath)).string();
		{
			std::ifstream existing(bundle, std::ios::binary);
			const std::string current((std::istreambuf_iterator<char>(existing)), std::istreambuf_iterator<char>());
			if (existing && current == content)
				return bundle;
		}
		Utility::writeFileAtomic(bundle, content, 0600, "TLS CA bundle");
		return bundle;
	}
}

void TlsConfig::validateKeyPair(const std::string &certPath, const std::string &keyPath)
{
	const auto cert = loadCertificate(certPath);
	ERR_clear_error();
	std::unique_ptr<BIO, BioDeleter> keyBio(BIO_new_file(keyPath.c_str(), "r"));
	if (!keyBio)
		throw std::runtime_error("cannot read private key <" + keyPath + ">: " + opensslError());
	KeyPtr key(PEM_read_bio_PrivateKey(keyBio.get(), nullptr, nullptr, nullptr));
	if (!key)
		throw std::runtime_error("cannot parse PEM private key <" + keyPath + ">: " + opensslError());
	if (X509_check_private_key(cert.get(), key.get()) != 1)
		throw std::runtime_error("certificate <" + certPath + "> does not match private key <" + keyPath + ">");
}

std::string TlsConfig::resolveCaFile(const std::string &configuredPath, const std::string &runtimeDir)
{
	return resolveCaBundle(Utility::resolveReadablePath(configuredPath), runtimeDir);
}

void TlsConfig::resolveClientCertificate(const std::string &configuredCertFile,
										 const std::string &configuredKeyFile, std::string &certFile,
										 std::string &keyFile)
{
	certFile.clear();
	keyFile.clear();
	if (configuredCertFile.empty() != configuredKeyFile.empty())
		throw std::invalid_argument(
			"SSLClientCertificateFile and SSLClientCertificateKeyFile must be set together");
	if (!configuredCertFile.empty())
	{
		certFile = Utility::resolveReadablePath(configuredCertFile);
		keyFile = Utility::resolveReadablePath(configuredKeyFile);
	}
}

std::vector<std::pair<std::string, std::string>> TlsConfig::cipherConf()
{
	return {{"MinProtocol", "TLSv1.2"},
			{"CipherString", "HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5"},
			{"Ciphersuites", "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"}};
}

std::vector<std::pair<std::string, std::string>> TlsConfig::serverConf(const std::string &caFile)
{
	auto sslConf = cipherConf();
	if (!caFile.empty())
	{
		sslConf.emplace_back("VerifyCAFile", caFile);
		sslConf.emplace_back("VerifyMode", "require");
	}
	return sslConf;
}

std::shared_ptr<trantor::TLSPolicy> TlsConfig::serverPolicy(const std::string &certFile, const std::string &keyFile,
															const std::string &caFile)
{
	auto policy = trantor::TLSPolicy::defaultServerPolicy(certFile, keyFile);
	policy->setConfCmds(cipherConf());
	if (!caFile.empty())
		policy->setCaPath(caFile).setValidate(true);
	return policy;
}

std::shared_ptr<trantor::TLSPolicy> TlsConfig::clientPolicy(bool verifyPeer, const std::string &hostname,
															const std::string &caFile, const std::string &certFile,
															const std::string &keyFile)
{
	auto policy = std::make_shared<trantor::TLSPolicy>();
	policy->setValidate(verifyPeer)
		.setUseOldTLS(false)
		.setUseSystemCertStore(verifyPeer && caFile.empty())
		.setHostname(hostname);
	if (verifyPeer && !caFile.empty())
		policy->setCaPath(caFile);
	if (!certFile.empty() && !keyFile.empty())
		policy->setCertPath(certFile).setKeyPath(keyFile);
	return policy;
}

#include "../../src/daemon/Configuration.h"
#include <catch.hpp>
#include <cstdlib>
#include <string>

TEST_CASE("FileAllowedBaseDir defaults to the work tree and honors an explicit value", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	SECTION("unset means the daemon work directory, not the whole filesystem")
	{
		REQUIRE(Configuration::instance()->getFileAllowedBaseDir() == Configuration::instance()->getWorkDir());
	}
	SECTION("an explicit setting passes through unchanged")
	{
		Json::Value rest;
		rest["FileAllowedBaseDir"] = "/srv/exchange";
		Json::Value root;
		root["REST"] = rest;
		Configuration::instance()->hotUpdate(root);
		REQUIRE(Configuration::instance()->getFileAllowedBaseDir() == "/srv/exchange");
	}
	// Leave a default configuration behind for any later test.
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("CorsAllowOrigins defaults to empty and hot-reloads", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	SECTION("default is empty: no origin is echoed, no wildcard is possible")
	{
		REQUIRE(Configuration::instance()->getCorsAllowOrigins().empty());
	}
	SECTION("an explicit allowlist passes through")
	{
		Json::Value origins(Json::arrayValue);
		origins.append("https://ui.example.com");
		Json::Value rest;
		rest["CorsAllowOrigins"] = origins;
		Json::Value root;
		root["REST"] = rest;
		Configuration::instance()->hotUpdate(root);
		const auto allowed = Configuration::instance()->getCorsAllowOrigins();
		REQUIRE(allowed.size() == 1);
		REQUIRE(allowed.count("https://ui.example.com") == 1);
	}
	// Leave a default configuration behind for any later test.
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("AnonymousRoles default to empty and are startup-only", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	SECTION("default keeps authentication mandatory and the config view echoes the key")
	{
		REQUIRE(Configuration::instance()->anonymousRoles().empty());
		REQUIRE(Configuration::instance()->AsJson()["REST"]["AnonymousRoles"].isArray());
	}
	SECTION("the boot configuration parses the role list and skips non-string entries")
	{
		Json::Value roles(Json::arrayValue);
		roles.append("appmesh-viewer");
		roles.append("");
		roles.append(42);
		roles.append("appmesh-admin");
		Json::Value root;
		root["REST"]["AnonymousRoles"] = roles;
		const auto parsed = Configuration::FromJson(root)->anonymousRoles();
		REQUIRE(parsed.size() == 2);
		REQUIRE(parsed.count("appmesh-viewer") == 1);
		REQUIRE(parsed.count("appmesh-admin") == 1);
	}
	SECTION("a hot update keeps the running roles instead of applying the change")
	{
		Json::Value boot;
		boot["REST"]["AnonymousRoles"] = Json::Value(Json::arrayValue);
		boot["REST"]["AnonymousRoles"][0] = "appmesh-viewer";
		Configuration::instance(Configuration::FromJson(boot));

		Json::Value update;
		update["REST"]["AnonymousRoles"] = Json::Value(Json::arrayValue);
		update["REST"]["AnonymousRoles"][0] = "appmesh-admin";
		Configuration::instance()->hotUpdate(update);
		const auto running = Configuration::instance()->anonymousRoles();
		REQUIRE(running.size() == 1);
		REQUIRE(running.count("appmesh-viewer") == 1);
	}
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("AnonymousRoles can be overridden from the environment as a comma list", "[security][config]")
{
	struct EnvGuard
	{
		~EnvGuard() { ::unsetenv("APPMESH_REST_AnonymousRoles"); }
	} guard;
	::setenv("APPMESH_REST_AnonymousRoles", "appmesh-viewer,appmesh-admin", 1);

	Json::Value root;
	root["REST"]["AnonymousRoles"] = Json::Value(Json::arrayValue);
	REQUIRE(Configuration::overrideConfigWithEnv(root));
	const auto roles = Configuration::FromJson(root)->anonymousRoles();
	REQUIRE(roles.size() == 2);
	REQUIRE(roles.count("appmesh-viewer") == 1);
	REQUIRE(roles.count("appmesh-admin") == 1);
}

TEST_CASE("AnonymousRoles environment override requires the array key in the configuration", "[security][config]")
{
	struct EnvGuard
	{
		~EnvGuard() { ::unsetenv("APPMESH_REST_AnonymousRoles"); }
	} guard;
	::setenv("APPMESH_REST_AnonymousRoles", "appmesh-viewer", 1);

	Json::Value root;
	root["REST"]["CorsAllowOrigins"] = Json::Value(Json::arrayValue);
	REQUIRE(Configuration::overrideConfigWithEnv(root));
	REQUIRE(Configuration::FromJson(root)->anonymousRoles().empty());
}

TEST_CASE("TLS verification defaults to on and listener SSL paths are startup-only", "[security][config]")
{
	SECTION("an absent key verifies outgoing server certificates")
	{
		Json::Value root;
		root["REST"] = Json::objectValue;
		REQUIRE(Configuration::FromJson(root)->getSslVerifyServer());
	}
	SECTION("a reload applies VerifyServer and client paths but ignores listener TLS settings")
	{
		Configuration::instance(std::make_shared<Configuration>());
		const auto originalCertFile = Configuration::instance()->getSSLCertificateFile();
		const auto originalKeyFile = Configuration::instance()->getSSLCertificateKeyFile();
		const auto originalCaPath = Configuration::instance()->getSSLCaPath();
		const bool originalEnabled = Configuration::instance()->getSslEnabled();
		const bool originalVerifyClient = Configuration::instance()->getSslVerifyClient();
		Json::Value update;
		auto &ssl = update["REST"]["SSL"];
		ssl["SSLEnabled"] = !originalEnabled;
		ssl["SSLCertificateFile"] = "other.pem";
		ssl["SSLCertificateKeyFile"] = "other-key.pem";
		ssl["SSLCaPath"] = "other-ca.pem";
		ssl["VerifyClient"] = !originalVerifyClient;
		ssl["VerifyServer"] = false;
		ssl["SSLClientCertificateFile"] = "client.pem";
		ssl["SSLClientCertificateKeyFile"] = "client-key.pem";
		Configuration::instance()->hotUpdate(update);
		REQUIRE(Configuration::instance()->getSslEnabled() == originalEnabled);
		REQUIRE(Configuration::instance()->getSSLCertificateFile() == originalCertFile);
		REQUIRE(Configuration::instance()->getSSLCertificateKeyFile() == originalKeyFile);
		REQUIRE(Configuration::instance()->getSSLCaPath() == originalCaPath);
		REQUIRE(Configuration::instance()->getSslVerifyClient() == originalVerifyClient);
		REQUIRE_FALSE(Configuration::instance()->getSslVerifyServer());
		REQUIRE(Configuration::instance()->getSSLClientCertificateFile() == "client.pem");
		REQUIRE(Configuration::instance()->getSSLClientCertificateKeyFile() == "client-key.pem");
		Configuration::instance(std::make_shared<Configuration>());
	}
}

// Metrics endpoints expose host internals (host name, PID, fd counts, per-route counters); an unauthenticated default would leak them to anyone who can reach the port.
TEST_CASE("MetricsRequireAuth defaults to true and hot-reloads", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	SECTION("default requires bearer auth + config-view on both metrics paths")
	{
		REQUIRE(Configuration::instance()->metricsRequireAuth() == true);
	}
	SECTION("the config view echoes the key so PUT /appmesh/config accepts it")
	{
		const auto view = Configuration::instance()->AsJson();
		REQUIRE(view["REST"]["MetricsRequireAuth"].asBool() == true);
	}
	SECTION("a trusted-network scraper disables it through the same hot-update SIGHUP uses")
	{
		Json::Value rest;
		rest["MetricsRequireAuth"] = false;
		Json::Value root;
		root["REST"] = rest;
		Configuration::instance()->hotUpdate(root);
		REQUIRE(Configuration::instance()->metricsRequireAuth() == false);
	}
	// Leave a default configuration behind for any later test.
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("Request hardening defaults to replay enforcement with signatures off", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	REQUIRE(Configuration::instance()->getRequestReplayProtection() == "enforce");
	REQUIRE(Configuration::instance()->getRequestSignature() == "off");
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("Docker HostSecurityPolicy defaults to enforce and accepts explicit opt-outs", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	REQUIRE(Configuration::instance()->getDockerHostSecurityPolicy() == "enforce");
	Json::Value docker;
	docker["HostSecurityPolicy"] = "off";
	Json::Value root;
	root["Docker"] = docker;
	Configuration::instance()->hotUpdate(root);
	REQUIRE(Configuration::instance()->getDockerHostSecurityPolicy() == "off");
	// A typo must not weaken the gate: an invalid value falls back to enforce.
	docker["HostSecurityPolicy"] = "relaxed";
	root["Docker"] = docker;
	Configuration::instance()->hotUpdate(root);
	REQUIRE(Configuration::instance()->getDockerHostSecurityPolicy() == "enforce");
	Configuration::instance(std::make_shared<Configuration>());
}

// A SIGHUP reload with a typo in a hardening mode must keep the running setting; resetting a hardened daemon to the boot default (off) would silently drop the protection the operator configured.
TEST_CASE("Invalid hardening mode values keep the running setting on reload", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	{
		Json::Value rest;
		rest["RequestSignature"] = "enforce";
		rest["RequestReplayProtection"] = "audit";
		Json::Value root;
		root["REST"] = rest;
		Configuration::instance()->hotUpdate(root);
		REQUIRE(Configuration::instance()->getRequestSignature() == "enforce");
		REQUIRE(Configuration::instance()->getRequestReplayProtection() == "audit");
	}
	{
		Json::Value rest;
		rest["RequestSignature"] = "strict";
		rest["RequestReplayProtection"] = "yes";
		Json::Value root;
		root["REST"] = rest;
		Configuration::instance()->hotUpdate(root);
		REQUIRE(Configuration::instance()->getRequestSignature() == "enforce");
		REQUIRE(Configuration::instance()->getRequestReplayProtection() == "audit");
	}
	// A fresh boot has no previous setting: invalid stays at the safe default.
	{
		Json::Value rest;
		rest["RequestSignature"] = "strict";
		Json::Value root;
		root["REST"] = rest;
		const auto boot = Configuration::FromJson(root);
		REQUIRE(boot->getRequestSignature() == "off");
	}
	// Leave a default configuration behind for any later test.
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("RequestReplayWindowSeconds clamps into range instead of falling back", "[security][config]")
{
	const auto windowFrom = [](int value)
	{
		Json::Value rest;
		rest["RequestReplayWindowSeconds"] = value;
		Json::Value root;
		root["REST"] = rest;
		return Configuration::FromJson(root)->getRequestReplayWindowSeconds();
	};
	REQUIRE(windowFrom(5) == 10);
	REQUIRE(windowFrom(99999) == 3600);
	REQUIRE(windowFrom(120) == 120);
	// An absent key keeps the default; only explicit values clamp.
	Json::Value root;
	root["REST"] = Json::Value(Json::objectValue);
	REQUIRE(Configuration::FromJson(root)->getRequestReplayWindowSeconds() == 300);
}

// An older config.yaml without REST.SSL.SSLEnabled must still honor APPMESH_REST_SSL_SSLEnabled instead of silently skipping the override.
TEST_CASE("Environment overrides create a missing scalar leaf", "[security][config]")
{
	struct EnvGuard
	{
		std::string name;
		~EnvGuard() { ::unsetenv(name.c_str()); }
	};
	EnvGuard leaf{"APPMESH_REST_SSL_SSLEnabled"};
	EnvGuard deep{"APPMESH_MISSING_MIDDLE_VALUE"};
	::setenv(leaf.name.c_str(), "false", 1);
	::setenv(deep.name.c_str(), "1", 1);

	Json::Value root;
	root["REST"] = Json::Value(Json::objectValue);
	root["REST"]["RequestSignature"] = "audit";
	// The old config predates the SSLEnabled key but has the SSL section.
	root["REST"]["SSL"]["SSLCertificateFile"] = "cert.pem";
	REQUIRE(Configuration::overrideConfigWithEnv(root));
	REQUIRE(root["REST"]["SSL"]["SSLEnabled"].isBool());
	REQUIRE(root["REST"]["SSL"]["SSLEnabled"].asBool() == false);
	REQUIRE(root["REST"]["SSL"]["SSLCertificateFile"].asString() == "cert.pem");
	// A missing intermediate object is never synthesized, even for a scalar value: only the leaf of an existing branch is created.
	REQUIRE_FALSE(root.isMember("MISSING"));
}

TEST_CASE("Sandbox is enabled in write mode by default and hot-reloads", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	REQUIRE(Configuration::instance()->sandboxEnabled());
	REQUIRE(Configuration::instance()->getSandboxMode() == "write");

	Json::Value sandbox;
	sandbox["Enable"] = false;
	sandbox["Mode"] = "strict";
	Json::Value root;
	root["Sandbox"] = sandbox;
	Configuration::instance()->hotUpdate(root);
	REQUIRE_FALSE(Configuration::instance()->sandboxEnabled());
	REQUIRE(Configuration::instance()->getSandboxMode() == "strict");
	REQUIRE(Configuration::instance()->AsJson()["Sandbox"]["Mode"].asString() == "strict");
	Configuration::instance(std::make_shared<Configuration>());
}

// A typo must neither confine nor free every application.
TEST_CASE("An unknown sandbox mode keeps the running setting", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	Json::Value sandbox;
	sandbox["Mode"] = "strict";
	Json::Value root;
	root["Sandbox"] = sandbox;
	Configuration::instance()->hotUpdate(root);

	sandbox["Mode"] = "enforce";
	Configuration::instance()->hotUpdate(root);
	REQUIRE(Configuration::instance()->getSandboxMode() == "strict");

	// At boot an unknown mode falls back to the safe default (write).
	Json::Value boot;
	boot["Sandbox"]["Enable"] = true;
	boot["Sandbox"]["Mode"] = "enforce";
	Configuration::instance(Configuration::FromJson(boot));
	REQUIRE(Configuration::instance()->sandboxEnabled());
	REQUIRE(Configuration::instance()->getSandboxMode() == "write");
	Configuration::instance(std::make_shared<Configuration>());
}

TEST_CASE("Sandbox settings can be overridden from the environment", "[security][config]")
{
	struct EnvGuard
	{
		~EnvGuard()
		{
			::unsetenv("APPMESH_Sandbox_Enable");
			::unsetenv("APPMESH_Sandbox_Mode");
		}
	} guard;
	::setenv("APPMESH_Sandbox_Enable", "1", 1);
	::setenv("APPMESH_Sandbox_Mode", "strict", 1);

	Json::Value root;
	root["Sandbox"]["Enable"] = false;
	root["Sandbox"]["Mode"] = "off";
	REQUIRE(Configuration::overrideConfigWithEnv(root));
	const auto config = Configuration::FromJson(root);
	REQUIRE(config->sandboxEnabled());
	REQUIRE(config->getSandboxMode() == "strict");
}

// The switch is security-relevant: a malformed value is an error, never "off".
TEST_CASE("A non-boolean Sandbox.Enable is rejected and changes nothing", "[security][config]")
{
	Configuration::instance(std::make_shared<Configuration>());
	Json::Value sandbox;
	sandbox["Enable"] = "true";
	sandbox["Mode"] = "write";
	Json::Value root;
	root["Sandbox"] = sandbox;
	REQUIRE_THROWS_AS(Configuration::instance()->hotUpdate(root), std::invalid_argument);
	REQUIRE(Configuration::instance()->sandboxEnabled());
	REQUIRE(Configuration::instance()->getSandboxMode() == "write");

	Json::Value boot;
	boot["Sandbox"]["Enable"] = 1;
	REQUIRE_THROWS_AS(Configuration::FromJson(boot), std::invalid_argument);
}

TEST_CASE("overrideConfigWithEnv ignores HOME, WORK, CA, and CLI namespaces", "[security][config]")
{
	struct EnvRestore
	{
		std::string name;
		bool hadPrev = false;
		std::string prev;
		explicit EnvRestore(const char *n) : name(n)
		{
			if (const char *v = std::getenv(n))
			{
				hadPrev = true;
				prev = v;
			}
		}
		~EnvRestore()
		{
			if (hadPrev)
				::setenv(name.c_str(), prev.c_str(), 1);
			else
				::unsetenv(name.c_str());
		}
	};
	EnvRestore gHome("APPMESH_HOME");
	EnvRestore gWork("APPMESH_WORK_DIR");
	EnvRestore gCa("APPMESH_CA");
	EnvRestore gCli("APPMESH_CLI_HOME");
	::setenv("APPMESH_HOME", "/opt/appmesh", 1);
	::setenv("APPMESH_WORK_DIR", "/var/lib/appmesh", 1);
	::setenv("APPMESH_CA", "/var/lib/appmesh/ssl/ca.pem", 1);
	::setenv("APPMESH_CLI_HOME", "/tmp/appmesh-cli", 1);

	Json::Value root(Json::objectValue);
	root["BaseConfig"] = Json::Value(Json::objectValue);
	root["REST"] = Json::Value(Json::objectValue);

	// The return value depends on unrelated ambient APPMESH_* variables, so assert only that the four path namespaces never become config sections.
	Configuration::overrideConfigWithEnv(root);
	REQUIRE_FALSE(root.isMember("HOME"));
	REQUIRE_FALSE(root.isMember("WORK"));
	REQUIRE_FALSE(root.isMember("CA"));
	REQUIRE_FALSE(root.isMember("CLI"));
}

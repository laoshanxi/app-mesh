// test/security/access_token_store.cpp
// Opaque access-token files are node-local, hashed at rest, expiring, and
// revocable: an attacker with read access to the directory cannot recover a
// usable token, an expired token fails closed, and removing the file revokes
// the token immediately.
#include "../../src/common/Utility.h"
#include "../../src/daemon/security/AccessTokenStore.h"
#include <catch.hpp>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

namespace
{
	struct TempTokenDir
	{
		std::filesystem::path path;
		TempTokenDir()
		{
			path = std::filesystem::temp_directory_path() /
				   ("appmesh-access-tokens-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
			std::filesystem::create_directories(path);
		}
		~TempTokenDir()
		{
			std::error_code ec;
			std::filesystem::remove_all(path, ec);
		}
	};

	std::int64_t nowSeconds()
	{
		return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
			.count();
	}

	std::string writeTokenFile(const std::filesystem::path &dir, const std::string &token, const std::string &principal,
							   const std::string &hash, std::int64_t expiresAt)
	{
		const std::string rest = token.substr(std::string(AccessTokenStore::PREFIX).size());
		const auto separator = rest.find('_');
		const std::string tokenId = rest.substr(0, separator);
		std::ofstream out(dir / (tokenId + ".token"), std::ios::binary | std::ios::trunc);
		REQUIRE(out);
		out << "token_id=" << tokenId << "\n";
		out << "principal=" << principal << "\n";
		out << "created_at=" << nowSeconds() << "\n";
		out << "expires_at=" << expiresAt << "\n";
		out << "token_sha256=" << hash << "\n";
		return tokenId;
	}
} // namespace

TEST_CASE("AccessTokenStore resolves valid tokens and fails closed on tamper or expiry", "[security][access-token]")
{
	TempTokenDir dir;
	AccessTokenStore store(dir.path.string());
	const std::string tokenId = "0123456789abcdef0123456789abcdef";
	const std::string token = std::string(AccessTokenStore::PREFIX) + tokenId + "_" + std::string(64, 'a');
	const std::string principal = "oidc:" + std::string(64, 'b');

	REQUIRE(AccessTokenStore::isAccessToken(token));
	REQUIRE_FALSE(AccessTokenStore::isAccessToken("eyJhbGciOiJSUzI1NiJ9.payload.signature"));

	writeTokenFile(dir.path, token, principal, Utility::sha256Hex(token), nowSeconds() + 60);
	REQUIRE(store.resolve(token) == principal);

	SECTION("a modified token does not match the stored hash")
	{
		std::string tampered = token;
		tampered.back() = 'b';
		REQUIRE_THROWS_AS(store.resolve(tampered), std::domain_error);
	}

	SECTION("an expired token is rejected")
	{
		const std::string expired = std::string(AccessTokenStore::PREFIX) + tokenId + "_" + std::string(64, 'c');
		writeTokenFile(dir.path, expired, principal, Utility::sha256Hex(expired), nowSeconds() - 1);
		REQUIRE_THROWS_AS(store.resolve(expired), std::domain_error);
	}

	SECTION("revoking removes the file and rejects the token")
	{
		std::filesystem::remove(dir.path / (tokenId + ".token"));
		REQUIRE_THROWS_AS(store.resolve(token), std::domain_error);
	}

	SECTION("path traversal and malformed ids are rejected")
	{
		REQUIRE_THROWS_AS(store.resolve("ampt_../../etc/passwd_x"), std::domain_error);
		REQUIRE_THROWS_AS(store.resolve("ampt_" + tokenId), std::domain_error);
		REQUIRE_THROWS_AS(store.resolve("ampt_" + tokenId + "_"), std::domain_error);
	}

	SECTION("the system principal never accepts an access token")
	{
		const std::string second = std::string(AccessTokenStore::PREFIX) + "fedcba9876543210fedcba9876543210_" + std::string(64, 'd');
		writeTokenFile(dir.path, second, "system:appmesh", Utility::sha256Hex(second), nowSeconds() + 60);
		REQUIRE_THROWS_AS(store.resolve(second), std::domain_error);
	}
}

#define CATCH_CONFIG_MAIN // This tells Catch to provide a main() - only do this in one cpp file
#include "../../src/common/DateTime.h"
#include "../../src/common/RestClient.h"
#include "../../src/common/TlsConfig.h"
#include "../../src/common/UriParser.hpp"
#include "../../src/common/Utility.h"
#include "../../src/common/json.h"
#include "../../src/common/os/proc.h"
#include "../../src/daemon/rest/event/EventTypes.h"
#include <algorithm>
#include <atomic>
#include <boost/algorithm/string_regex.hpp>
#include <catch.hpp>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <trantor/net/TLSPolicy.h>
#if defined(_WIN32)
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

void init()
{
	static bool initialized = false;
	if (!initialized)
	{
		initialized = true;
		Utility::setLogLevel("DEBUG");

		LOG_INF << "Logging process ID:" << os::getpid();
	}
}

TEST_CASE("Utility Test", "[Utility]")
{
	init();

	LOG_INF << "Utility::getExecutablePath():" << Utility::getExecutablePath();
	LOG_INF << "Utility::getBinDir():" << Utility::getBinDir();

	const std::string selfPath = Utility::getExecutablePath();
	const std::string selfDir = Utility::getBinDir();
	REQUIRE(selfPath.length() > selfDir.length());

	SECTION("File function test")
	{
		REQUIRE(Utility::isFileExist(selfPath));
		REQUIRE_FALSE(Utility::isFileExist("/abc"));
	}

	SECTION("Dir function test")
	{
		REQUIRE(Utility::isDirExist(selfDir));
		REQUIRE(Utility::isDirExist("/tmp"));
		auto testDir = "/tmp/test";
		if (Utility::isDirExist(testDir))
		{
			Utility::removeDir(testDir);
		}
		REQUIRE_FALSE(Utility::isFileExist(testDir));
		REQUIRE(Utility::createDirectory(testDir));
		REQUIRE(Utility::removeDir(testDir));
		REQUIRE_FALSE(Utility::isDirExist(testDir));
		REQUIRE_FALSE(Utility::isDirExist("/abc"));
	}

	SECTION("file API path gate")
	{
		const std::string home = Utility::getHomeDir();
		const std::string work = Utility::getWorkDir();
		// The caller owns the exchange directories' creation; validation has no side effects.
		const std::string scratch = work + "/share";
		const std::string workspaces = work + "/workspaces";
		REQUIRE(Utility::createDirectory(scratch));
		REQUIRE(Utility::createDirectory(workspaces));
		// The daemon's own tree is refused even with no jail, and even when the jail points inside it.
		REQUIRE_FALSE(Utility::validateFilePath(selfPath, "", ""));
		REQUIRE_FALSE(Utility::validateFilePath(home, "", ""));
		REQUIRE_FALSE(Utility::validateFilePath(home + "/ssl/server-key.pem", "", ""));
		REQUIRE_FALSE(Utility::validateFilePath(selfPath, home, ""));
		// work/share is the shared exchange root; workspaces/ opens only the caller's own hash dir.
		const std::string ownWorkspace = Utility::principalWorkspaceDir("test-principal");
		REQUIRE(Utility::validateFilePath(scratch + "/file", "", ""));
		REQUIRE(Utility::validateFilePath(ownWorkspace + "/app1/file", "", ownWorkspace));
		REQUIRE_FALSE(Utility::validateFilePath(workspaces + "/ab12/app1/file", "", ownWorkspace));
		// A jail pointing at Work keeps the same exchange rules.
		REQUIRE(Utility::validateFilePath(scratch + "/file", work, ""));
		REQUIRE(Utility::validateFilePath(ownWorkspace + "/file", work, ownWorkspace));
		REQUIRE_FALSE(Utility::validateFilePath(workspaces + "/ab12/file", work, ownWorkspace));
		REQUIRE_FALSE(Utility::validateFilePath(work + "/other/file", work, ""));
		// The rest of work/ (apps, auth, config, runtime, legacy tmp) is refused.
		REQUIRE_FALSE(Utility::validateFilePath(home + "/work/apps/app.yaml", "", ""));
		REQUIRE_FALSE(Utility::validateFilePath(home + "/work/auth/secrets/x", "", ""));
		REQUIRE_FALSE(Utility::validateFilePath(home + "/work/runtime/stdout/appmesh.a.out", "", ""));
		REQUIRE_FALSE(Utility::validateFilePath(home + "/work/tmp/file", "", ""));
		// A sibling directory sharing the prefix is not the daemon tree.
		REQUIRE(Utility::validateFilePath(home + "2/file", "", ""));
		REQUIRE(Utility::validateFilePath("/tmp", "", ""));
		REQUIRE(Utility::validateFilePath("/tmp/new/dir/file", "", ""));
		REQUIRE_FALSE(Utility::validateFilePath("/tmp/../etc/passwd", "", ""));
		REQUIRE_FALSE(Utility::validateFilePath(std::string("/tmp/a\0b", 8), "", ""));
		REQUIRE(Utility::validateFilePath("/tmp/file", "/tmp", ""));
		REQUIRE(Utility::validateFilePath("/tmp/" + std::string(255, 'a'), "/tmp", ""));
		REQUIRE_FALSE(Utility::validateFilePath("/tmp/" + std::string(256, 'a'), "/tmp", ""));
		std::string deepPath = "/tmp";
		for (int i = 0; i < 32; ++i)
			deepPath += "/" + std::string(140, 'a');
		REQUIRE_FALSE(Utility::validateFilePath(deepPath, "/tmp", ""));
		REQUIRE_FALSE(Utility::validateFilePath("/etc/hostname", "/tmp", ""));
		// Pseudo filesystems are refused even inside an allowed jail: procfs files stat size-0 and would download empty.
		REQUIRE_FALSE(Utility::validateFilePath("/proc/self/environ", "", ""));
		REQUIRE_FALSE(Utility::validateFilePath("/proc/self/environ", "/", ""));
		REQUIRE_FALSE(Utility::validateFilePath("/sys/kernel/notes", "/", ""));
		REQUIRE_FALSE(Utility::validateFilePath("/dev/null", "/", ""));
		REQUIRE_FALSE(Utility::validateFilePath("/proc", "/", ""));
		// A path merely starting with the same letters stays allowed.
		REQUIRE(Utility::validateFilePath("/tmp/proc-note", "", ""));
#if !defined(_WIN32)
		// The pseudo-fs guard sees through symlinks: a planted link must not reach /dev even behind a permissive jail.
		std::error_code linkEc;
		const std::string pseudoLink = "/tmp/appmesh_pseudo_link_test";
		fs::remove(pseudoLink, linkEc);
		fs::create_symlink("/dev/null", pseudoLink, linkEc);
		if (!linkEc)
		{
			REQUIRE_FALSE(Utility::validateFilePath(pseudoLink, "/", ""));
			fs::remove(pseudoLink, linkEc);
		}
#endif
	}

	SECTION("string operation function test")
	{
		const std::string testStr = "hello word";
		bool isNumber = Utility::isNumber(testStr);
		bool isStartWith = Utility::startWith(testStr, "he");
		std::vector<std::string> splitList = Utility::splitString(testStr, " ");
		REQUIRE_FALSE(isNumber);
		REQUIRE(isStartWith == true);
		REQUIRE(splitList.size() == 2);
		REQUIRE(splitList.at(0) == "hello");
		REQUIRE(splitList.at(1) == "word");

		REQUIRE_FALSE(Utility::isNumber("abc012"));
		REQUIRE_FALSE(Utility::isNumber("  "));
		REQUIRE_FALSE(Utility::isNumber(""));
		REQUIRE_FALSE(Utility::isNumber("0.123"));
		REQUIRE(Utility::isNumber("012"));
		REQUIRE(Utility::isNumber("-012"));
	}

	SECTION("string split function test")
	{
		std::string env = "APPMESH_REST_CsrfAllowedOrigins=https://127.0.0.1";
		auto pos = env.find('=');
		if (Utility::startWith(env, ENV_APPMESH_PREFIX) && (pos != std::string::npos))
		{
			LOG_INF << "pos:" << pos;
			auto envKey = env.substr(0, pos);
			REQUIRE(envKey == "APPMESH_REST_CsrfAllowedOrigins");
			auto envVal = env.substr(pos + 1);
			REQUIRE(envVal == "https://127.0.0.1");
		}
		LOG_INF << "stdStringTrim:" << Utility::stdStringTrim(env, "APP");
		LOG_INF << "stdStringTrim:" << Utility::stdStringTrim(env, "0.1");
	}
}

#if !defined(_WIN32)
// The fd jail closes the validate-to-open TOCTOU: an accepted fd only serves content whose resolved location passed the full gate.
TEST_CASE("unlinkFileWithinJail pinned-directory delete", "[Utility][security]")
{
	init();
	const std::string scratch = Utility::getWorkDir() + "/share";
	// jail mirrors the daemon's unset-FileAllowedBaseDir default
	const std::string jail = Utility::getWorkDir();
	REQUIRE(Utility::createDirectory(scratch));
	std::error_code ec;

	SECTION("a regular file in the scratch area is removed")
	{
		const std::string path = scratch + "/unlink_plain.txt";
		{
			std::ofstream f(path, std::ios::binary | std::ios::trunc);
			f << "BENIGN";
		}
		std::string resolved;
		REQUIRE(Utility::unlinkFileWithinJail(path, jail, "", resolved) == Utility::JailUnlinkStatus::Removed);
		REQUIRE_FALSE(fs::exists(path, ec));
	}

	SECTION("missing leaf and directories answer NotFound; a symlink leaf is rejected")
	{
		std::string resolved;
		REQUIRE(Utility::unlinkFileWithinJail(scratch + "/unlink_missing.txt", jail, "", resolved) ==
				Utility::JailUnlinkStatus::NotFound);
		REQUIRE(Utility::unlinkFileWithinJail(scratch, jail, "", resolved) == Utility::JailUnlinkStatus::NotFound);
		// The lexical precheck resolves the leaf: a symlink outside the jail is a violation, never a deletion target.
		const std::string link = scratch + "/unlink_link";
		fs::remove(link, ec);
		fs::create_symlink("/etc/hosts", link, ec);
		REQUIRE(Utility::unlinkFileWithinJail(link, jail, "", resolved) == Utility::JailUnlinkStatus::Rejected);
		REQUIRE(fs::exists("/etc/hosts", ec));
		fs::remove(link, ec);
	}

	SECTION("a middle directory swapped to a symlink outside the jail is rejected")
	{
		const std::string dirLink = scratch + "/unlink_dir_link";
		fs::remove(dirLink, ec);
		fs::create_symlink("/etc", dirLink, ec);
		std::string resolved;
		REQUIRE(Utility::unlinkFileWithinJail(dirLink + "/hosts", jail, "", resolved) ==
				Utility::JailUnlinkStatus::Rejected);
		REQUIRE(fs::exists("/etc/hosts", ec));
		fs::remove(dirLink, ec);
	}
}

TEST_CASE("createDirectoriesWithinJail component walk", "[Utility][security]")
{
	init();
	const std::string scratch = Utility::getWorkDir() + "/share";
	const std::string jail = Utility::getWorkDir();
	REQUIRE(Utility::createDirectory(scratch));
	std::error_code ec;

	SECTION("missing components inside the jail are created")
	{
		const std::string dir = scratch + "/created/inner";
		fs::remove_all(scratch + "/created", ec);
		REQUIRE(Utility::createDirectoriesWithinJail(dir, jail, ""));
		REQUIRE(fs::is_directory(dir, ec));
		fs::remove_all(scratch + "/created", ec);
	}

	SECTION("a middle directory swapped to a symlink outside the jail refuses to create")
	{
		const std::string dirLink = scratch + "/mkdir_dir_link";
		fs::remove(dirLink, ec);
		fs::create_symlink("/etc", dirLink, ec);
		REQUIRE_FALSE(Utility::createDirectoriesWithinJail(dirLink + "/must_not_exist", jail, ""));
		REQUIRE_FALSE(fs::exists("/etc/must_not_exist", ec));
		fs::remove(dirLink, ec);
	}
}

TEST_CASE("openFileWithinJail fd verification", "[Utility][security]")
{
	init();
	const std::string scratch = Utility::getWorkDir() + "/share";
	// jail mirrors the daemon's unset-FileAllowedBaseDir default
	const std::string jail = Utility::getWorkDir();
	REQUIRE(Utility::createDirectory(scratch));
	std::error_code ec;

	SECTION("regular file in the scratch area opens and reads back")
	{
		const std::string path = scratch + "/fd_plain.txt";
		{
			std::ofstream f(path, std::ios::binary | std::ios::trunc);
			f << "BENIGN";
		}
		std::string resolved;
		bool rejected = false;
		const int fd = Utility::openFileWithinJail(path, false, jail, "", resolved, &rejected);
		REQUIRE(fd >= 0);
		REQUIRE_FALSE(rejected);
		REQUIRE(resolved == fs::canonical(path, ec).string());
		char buf[16] = {0};
		REQUIRE(::read(fd, buf, sizeof(buf) - 1) == 6);
		REQUIRE(std::string(buf) == "BENIGN");
		::close(fd);
		fs::remove(path, ec);
	}

	SECTION("a hardlink is rejected: the fd must serve the one and only link")
	{
		const std::string original = scratch + "/fd_link_orig.txt";
		const std::string hardLink = scratch + "/fd_link_alias.txt";
		{
			std::ofstream f(original, std::ios::binary | std::ios::trunc);
			f << "BENIGN";
		}
		fs::remove(hardLink, ec);
		// The link's own path passes the gate; only the inode's link count catches it.
		REQUIRE(::link(original.c_str(), hardLink.c_str()) == 0);
		std::string resolved;
		bool rejected = false;
		REQUIRE(Utility::openFileWithinJail(hardLink, false, jail, "", resolved, &rejected) == -1);
		REQUIRE(rejected);
		// The original is equally multi-link while the alias exists, single-link again once it is gone.
		REQUIRE(Utility::openFileWithinJail(original, false, jail, "", resolved, &rejected) == -1);
		REQUIRE(rejected);
		fs::remove(hardLink, ec);
		const int fd = Utility::openFileWithinJail(original, false, jail, "", resolved, &rejected);
		REQUIRE(fd >= 0);
		REQUIRE_FALSE(rejected);
		::close(fd);
		fs::remove(original, ec);
	}

	SECTION("final component swapped to a symlink into the auth tree is rejected")
	{
		fs::create_directories(Utility::getWorkDir() + "/auth", ec);
		const std::string secret = Utility::getWorkDir() + "/auth/dex.db";
		{
			std::ofstream f(secret, std::ios::binary | std::ios::trunc);
			f << "SECRETS";
		}
		const std::string link = scratch + "/fd_final_link";
		fs::remove(link, ec);
		fs::create_symlink(secret, link, ec);
		std::string resolved;
		bool rejected = false;
		REQUIRE(Utility::openFileWithinJail(link, false, jail, "", resolved, &rejected) == -1);
		REQUIRE(rejected);
		fs::remove(link, ec);
		fs::remove(secret, ec);
	}

	SECTION("directory component swapped to a symlink outside the jail is rejected")
	{
		const std::string dirLink = scratch + "/fd_dir_link";
		fs::remove(dirLink, ec);
		fs::create_symlink("/etc", dirLink, ec);
		std::string resolved;
		bool rejected = false;
		REQUIRE(Utility::openFileWithinJail(dirLink + "/hosts", false, jail, "", resolved, &rejected) == -1);
		REQUIRE(rejected);
		fs::remove(dirLink, ec);
	}

	SECTION("pseudo filesystems are rejected at open time")
	{
		std::string resolved;
		bool rejected = false;
#if defined(__linux__)
		REQUIRE(Utility::openFileWithinJail("/proc/self/environ", false, "/", "", resolved, &rejected) == -1);
		REQUIRE(rejected);
#endif
		REQUIRE(Utility::openFileWithinJail("/dev/null", false, "/", "", resolved, &rejected) == -1);
		REQUIRE(rejected);
	}

	SECTION("an explicit jail applies to the resolved fd location")
	{
		// Outside the home tree: only the explicit jail logic is exercised here.
		const std::string exchange = "/tmp/appmesh_fd_explicit_jail";
		fs::remove_all(exchange, ec);
		fs::create_directories(exchange, ec);
		const std::string inside = exchange + "/in.txt";
		const std::string outside = "/tmp/appmesh_fd_explicit_jail_out.txt";
		for (const auto &path : {inside, outside})
		{
			std::ofstream f(path, std::ios::binary | std::ios::trunc);
			f << "X";
		}
		std::string resolved;
		bool rejected = false;
		const int fd = Utility::openFileWithinJail(inside, false, exchange, "", resolved, &rejected);
		REQUIRE(fd >= 0);
		::close(fd);
		REQUIRE(Utility::openFileWithinJail(outside, false, exchange, "", resolved, &rejected) == -1);
		REQUIRE(rejected);
		fs::remove(outside, ec);
		fs::remove_all(exchange, ec);
	}

	SECTION("upload temp files are exclusive (O_EXCL) and jail-checked")
	{
		const std::string temp = scratch + "/fd_temp.part";
		fs::remove(temp, ec);
		std::string resolved;
		bool rejected = false;
		const int fd = Utility::openFileWithinJail(temp, true, jail, "", resolved, &rejected);
		REQUIRE(fd >= 0);
		REQUIRE_FALSE(rejected);
		REQUIRE(fs::is_regular_file(temp, ec));
		REQUIRE(::write(fd, "abc", 3) == 3);
		::close(fd);
		// A second create of the same name must fail exclusively (IO error, not rejection).
		REQUIRE(Utility::openFileWithinJail(temp, true, jail, "", resolved, &rejected) == -1);
		REQUIRE_FALSE(rejected);
		fs::remove(temp, ec);

		// A temp path whose directory component is a symlink out of the jail is rejected and leaves nothing behind.
		const std::string escDir = "/tmp/appmesh_fd_esc_dir";
		fs::remove_all(escDir, ec);
		fs::create_directories(escDir, ec);
		const std::string dirLink = scratch + "/fd_updir_link";
		fs::remove(dirLink, ec);
		fs::create_symlink(escDir, dirLink, ec);
		REQUIRE(Utility::openFileWithinJail(dirLink + "/t.part", true, jail, "", resolved, &rejected) == -1);
		REQUIRE(rejected);
		REQUIRE(fs::is_empty(escDir, ec));
		fs::remove(dirLink, ec);
		fs::remove_all(escDir, ec);
	}

	SECTION("directories are not transferable payloads")
	{
		std::string resolved;
		bool rejected = false;
		REQUIRE(Utility::openFileWithinJail(scratch, false, jail, "", resolved, &rejected) == -1);
		REQUIRE_FALSE(rejected);
	}

	SECTION("symlink spray against a concurrent downloader never yields the secret")
	{
		fs::create_directories(Utility::getWorkDir() + "/auth", ec);
		const std::string secret = Utility::getWorkDir() + "/auth/spray.db";
		const std::string benign = scratch + "/benign.txt";
		{
			std::ofstream f(secret, std::ios::binary | std::ios::trunc);
			f << "SECRETS";
			std::ofstream g(benign, std::ios::binary | std::ios::trunc);
			g << "BENIGN";
		}
		const std::string target = scratch + "/spray.txt";
		const std::string flip = scratch + "/spray.flip";

		// Attacker atomically flips the final component between an in-jail file and a secret symlink - the validate-to-open window the helper must close.
		std::atomic<bool> stop{false};
		std::thread sprayer(
			[&]
			{
				// Private error_code: the shared ec is read by main-thread assertions; concurrent writes would corrupt their answers.
				std::error_code sprayerEc;
				while (!stop.load())
				{
					fs::remove(flip, sprayerEc);
					fs::create_symlink(benign, flip, sprayerEc);
					fs::rename(flip, target, sprayerEc);
					fs::remove(flip, sprayerEc);
					fs::create_symlink(secret, flip, sprayerEc);
					fs::rename(flip, target, sprayerEc);
				}
			});
		int accepted = 0, rejectedCount = 0;
		for (int i = 0; i < 1000; ++i)
		{
			std::string resolved;
			bool rejected = false;
			const int fd = Utility::openFileWithinJail(target, false, jail, "", resolved, &rejected);
			if (fd < 0)
			{
				if (rejected)
					++rejectedCount;
				continue;
			}
			++accepted;
			char buf[16] = {0};
			REQUIRE(::read(fd, buf, sizeof(buf) - 1) == 6);
			REQUIRE(std::string(buf) == "BENIGN");
			::close(fd);
		}
		stop.store(true);
		sprayer.join();
		REQUIRE(accepted > 0);
		REQUIRE(rejectedCount > 0);
		fs::remove(target, ec);
		fs::remove(benign, ec);
		fs::remove(secret, ec);
	}

	SECTION("upload temp creation survives a directory-component spray")
	{
		const std::string escDir = "/tmp/appmesh_fd_updir_esc";
		fs::remove_all(escDir, ec);
		fs::create_directories(escDir, ec);
		const std::string entry = scratch + "/spray_updir_entry";
		fs::remove_all(entry, ec);

		// Attacker flips a directory component between a real in-jail directory and a symlink to an escape dir; a leaked out-of-jail temp is the upload escape.
		std::atomic<bool> stop{false};
		std::thread sprayer(
			[&]
			{
				// Private error_code: the shared ec is read by main-thread assertions; concurrent writes would corrupt their answers.
				std::error_code sprayerEc;
				while (!stop.load())
				{
					fs::remove_all(entry, sprayerEc);
					fs::create_directory(entry, sprayerEc);
					fs::remove_all(entry, sprayerEc);
					fs::create_symlink(escDir, entry, sprayerEc);
				}
			});
		int accepted = 0, rejectedCount = 0;
		for (int i = 0; i < 1000; ++i)
		{
			std::string resolved;
			bool rejected = false;
			const int fd =
				Utility::openFileWithinJail(entry + "/t" + std::to_string(i) + ".part", true, jail, "", resolved, &rejected);
			if (fd < 0)
			{
				if (rejected)
					++rejectedCount;
				continue;
			}
			++accepted;
			REQUIRE(Utility::startWith(resolved, jail + "/"));
			REQUIRE(::write(fd, "PAYLOAD", 7) == 7);
			::close(fd);
			// Nothing ever lands outside; the sprayer's remove_all may delete escDir itself.
			REQUIRE((!fs::exists(escDir, ec) || fs::is_empty(escDir, ec)));
		}
		stop.store(true);
		sprayer.join();
		REQUIRE(accepted > 0);
		REQUIRE(rejectedCount > 0);
		fs::remove_all(entry, ec);
		fs::remove_all(escDir, ec);
	}

	SECTION("a persistently swapped intermediate component never lands uploads outside the jail")
	{
		const std::string base = scratch + "/spray_mid_up";
		fs::remove_all(base, ec);
		fs::create_directories(base, ec);
		const std::string mid = base + "/b";
		const std::string escDir = "/tmp/appmesh_fd_mid_esc";
		fs::remove_all(escDir, ec);
		fs::create_directories(escDir, ec);
		fs::remove_all(mid, ec);

		// The swap here targets an INTERMEDIATE component across the canonical-to-open window, which whole-path re-checks cannot close.
		std::atomic<bool> stop{false};
		std::thread sprayer(
			[&]
			{
				// Private error_code: the shared ec is read by main-thread assertions; concurrent writes would corrupt their answers.
				std::error_code sprayerEc;
				while (!stop.load())
				{
					fs::remove_all(mid, sprayerEc);
					fs::create_directory(mid, sprayerEc);
					fs::remove_all(mid, sprayerEc);
					fs::create_symlink(escDir, mid, sprayerEc);
				}
			});
		int rejectedCount = 0;
		for (int i = 0; i < 1000; ++i)
		{
			std::string resolved;
			bool rejected = false;
			const int fd =
				Utility::openFileWithinJail(mid + "/t" + std::to_string(i) + ".part", true, jail, "", resolved, &rejected);
			if (fd < 0)
			{
				if (rejected)
					++rejectedCount;
				continue;
			}
			REQUIRE(Utility::startWith(resolved, jail + "/"));
			REQUIRE(::write(fd, "PAYLOAD", 7) == 7);
			::close(fd);
			// Not one create may land in the escape dir the sprayer keeps linking the component to.
			REQUIRE((!fs::exists(escDir, ec) || fs::is_empty(escDir, ec)));
		}
		stop.store(true);
		sprayer.join();
		REQUIRE(rejectedCount > 0);
		REQUIRE((!fs::exists(escDir, ec) || fs::is_empty(escDir, ec)));
		fs::remove_all(base, ec);
		fs::remove_all(escDir, ec);
	}

	SECTION("a persistently swapped intermediate component never leaks the out-of-jail secret to downloads")
	{
		const std::string base = scratch + "/spray_mid_read";
		fs::remove_all(base, ec);
		fs::create_directories(base, ec);
		const std::string mid = base + "/b";
		const std::string escDir = "/tmp/appmesh_fd_read_esc";
		fs::remove_all(escDir, ec);
		fs::create_directories(escDir, ec);
		{
			std::ofstream f(escDir + "/spray.txt", std::ios::binary | std::ios::trunc);
			f << "SECRETS";
		}
		fs::remove_all(mid, ec);
		const std::string stage = base + "/b_stage";
		const std::string flip = base + "/b.flip";

		std::atomic<bool> stop{false};
		std::thread sprayer(
			[&]
			{
				// Private error_code: the shared ec is read by main-thread assertions; concurrent writes would corrupt their answers.
				std::error_code sprayerEc;
				while (!stop.load())
				{
					// The benign dir is fully written under a staging name, so a rename puts it on stage complete.
					fs::remove_all(mid, sprayerEc);
					fs::remove_all(stage, sprayerEc);
					fs::create_directory(stage, sprayerEc);
					{
						std::ofstream f(stage + "/spray.txt", std::ios::binary | std::ios::trunc);
						f << "BENIGN";
					}
					fs::rename(stage, mid, sprayerEc);
					fs::remove_all(mid, sprayerEc);
					fs::remove(flip, sprayerEc);
					fs::create_symlink(escDir, flip, sprayerEc);
					fs::rename(flip, mid, sprayerEc);
				}
			});
		int accepted = 0, rejectedCount = 0;
		for (int i = 0; i < 1000; ++i)
		{
			std::string resolved;
			bool rejected = false;
			const int fd = Utility::openFileWithinJail(mid + "/spray.txt", false, jail, "", resolved, &rejected);
			if (fd < 0)
			{
				if (rejected)
					++rejectedCount;
				continue;
			}
			++accepted;
			// The only readable bytes are the in-jail benign file; "SECRETS" (7 bytes) must never come back.
			char buf[16] = {0};
			REQUIRE(::read(fd, buf, sizeof(buf) - 1) == 6);
			REQUIRE(std::string(buf) == "BENIGN");
			::close(fd);
		}
		stop.store(true);
		sprayer.join();
		REQUIRE(accepted > 0);
		REQUIRE(rejectedCount > 0);
		fs::remove_all(base, ec);
		fs::remove_all(escDir, ec);
	}
}
#endif

TEST_CASE("packaged authorization policy roles", "[Utility]")
{
	init();

	// The shipped default policy is what a fresh deployment boots with; host-forward (X-Target-Host) must stay admin-only so viewers cannot use the node as an outbound probe.
	const auto root =
		Utility::yamlToJson(YAML::LoadFile(std::string(APPMESH_SOURCE_ROOT) + "src/daemon/security/authorization.yaml"));
	REQUIRE(root["Authorization"].isObject());
	REQUIRE(root["Authorization"]["roles"].isObject());

	const auto rolePermissions = [&root](const std::string &role)
	{
		std::set<std::string> permissions;
		const auto &list = root["Authorization"]["roles"][role];
		REQUIRE(list.isArray());
		for (const auto &permission : list)
			permissions.insert(permission.asString());
		return permissions;
	};

	const auto admin = rolePermissions("appmesh-admin");
	REQUIRE(admin.count(PERMISSION_KEY_host_forward) == 1);
	const auto viewer = rolePermissions("appmesh-viewer");
	REQUIRE(viewer.count(PERMISSION_KEY_host_forward) == 0);
	const auto maintenance = rolePermissions("appmesh-maintenance");
	REQUIRE(maintenance.count(PERMISSION_KEY_host_forward) == 0);
}

TEST_CASE("Dependency-backed helpers regression", "[Utility]")
{
	SECTION("stdStringTrim")
	{
		REQUIRE(Utility::stdStringTrim("  ab \t\n") == "ab");
		REQUIRE(Utility::stdStringTrim("   ") == "");
		REQUIRE(Utility::stdStringTrim(std::string()) == "");
		// every occurrence on each side goes, not just one
		REQUIRE(Utility::stdStringTrim("--ab--", '-') == "ab");
		REQUIRE(Utility::stdStringTrim("---", '-') == "");
		REQUIRE(Utility::stdStringTrim("--ab--", '-', true, false) == "ab--");
		REQUIRE(Utility::stdStringTrim("--ab--", '-', false, true) == "--ab");
		REQUIRE(Utility::stdStringTrim("--ab--", '-', false, false) == "--ab--");
		REQUIRE(Utility::stdStringTrim("APPAPPmeshAPP", "APP") == "mesh");
		REQUIRE(Utility::stdStringTrim("ab/x/x", "/x") == "ab");
		REQUIRE(Utility::stdStringTrim("/x/x", "/x") == "");
		REQUIRE(Utility::stdStringTrim("abc", "ABC") == "abc");
	}

	SECTION("splitString keeps multi-character delimiters")
	{
		const auto parts = Utility::splitString("a:: b::::c", "::");
		REQUIRE(parts == std::vector<std::string>{"a", "b", "c"});
		// no delimiter: the whole (trimmed) string is one token
		REQUIRE(Utility::splitString(" ab ", "::") == std::vector<std::string>{"ab"});
		REQUIRE(Utility::splitString("", "::") == std::vector<std::string>{});
	}

	SECTION("startWith endWith")
	{
		REQUIRE(Utility::startWith("hello", ""));
		REQUIRE(Utility::startWith("hello", "hello"));
		REQUIRE_FALSE(Utility::startWith("hi", "hello"));
		REQUIRE(Utility::endWith("hello", ""));
		REQUIRE(Utility::endWith("hello", "hello"));
		REQUIRE_FALSE(Utility::endWith("lo", "hello"));
	}

	SECTION("stringFormat")
	{
		REQUIRE(Utility::stringFormat("%s=%d", "a", 42) == "a=42");
		// output far larger than the format string itself
		const std::string longStr(4096, 'x');
		REQUIRE(Utility::stringFormat("<%s>", longStr.c_str()) == "<" + longStr + ">");
		REQUIRE(Utility::stringFormat("%f", 1.5) == "1.500000");
	}

	SECTION("base64 round-trips")
	{
		REQUIRE(Utility::encode64("") == "");
		REQUIRE(Utility::decode64("") == "");
		REQUIRE(Utility::encode64("123") == "MTIz");
		REQUIRE(Utility::decode64("MTIz") == "123");
		// trailing NUL bytes must survive (32-byte keys can end in 0x00)
		const std::string nulTail = std::string("ab\0\0", 4);
		REQUIRE(Utility::decode64(Utility::encode64(nulTail)) == nulTail);
		REQUIRE(Utility::decode64(Utility::encode64(std::string("\0", 1))) == std::string("\0", 1));
		const std::string nulMid = std::string("a\0b", 3);
		REQUIRE(Utility::decode64(Utility::encode64(nulMid)) == nulMid);
	}

	SECTION("toHex")
	{
		const unsigned char bytes[] = {0x00, 0x0f, 0xa5, 0xff};
		REQUIRE(Utility::toHex(bytes, 4) == "000fa5ff");
		REQUIRE(Utility::toHex(bytes, 0) == "");
	}

	SECTION("utf8LeadByteLength")
	{
		// == 0: ASCII, continuation bytes, overlong leads, and >U+10FFFF bytes are not valid leads
		REQUIRE(Utility::utf8LeadByteLength(0x41) == 0);
		REQUIRE(Utility::utf8LeadByteLength(0x80) == 0);
		REQUIRE(Utility::utf8LeadByteLength(0xC0) == 0);
		REQUIRE(Utility::utf8LeadByteLength(0xC2) == 2);
		REQUIRE(Utility::utf8LeadByteLength(0xDF) == 2);
		REQUIRE(Utility::utf8LeadByteLength(0xE0) == 3);
		REQUIRE(Utility::utf8LeadByteLength(0xEF) == 3);
		REQUIRE(Utility::utf8LeadByteLength(0xF0) == 4);
		REQUIRE(Utility::utf8LeadByteLength(0xF4) == 4);
		REQUIRE(Utility::utf8LeadByteLength(0xF5) == 0);
	}

	SECTION("Uri query decoding")
	{
		const auto plus = Uri::parse("http://h/p?a+b=1").queryParams();
		REQUIRE(plus.begin()->first == "a b");
		const auto params = Uri::parse("http://h/p?a=%41&b=%42").queryParams();
		REQUIRE(params.at("a") == "A");
		REQUIRE(params.at("b") == "B");
	}

	SECTION("parseFilePermission accepts decimal bits only")
	{
		REQUIRE(Utility::parseFilePermission("0") == 0);
		// 493 = 0755 decimal, what fileAttributeHeaders sends
		REQUIRE(Utility::parseFilePermission("493") == 493);
		REQUIRE(Utility::parseFilePermission("511") == 511);
		// octal-style text is out of the decimal range, never reinterpreted
		REQUIRE_FALSE(Utility::parseFilePermission("755").has_value());
		REQUIRE_FALSE(Utility::parseFilePermission("0755").has_value());
		REQUIRE_FALSE(Utility::parseFilePermission("-1").has_value());
		REQUIRE_FALSE(Utility::parseFilePermission("0x1ff").has_value());
		REQUIRE_FALSE(Utility::parseFilePermission(" 493").has_value());
		REQUIRE_FALSE(Utility::parseFilePermission("").has_value());
		REQUIRE_FALSE(Utility::parseFilePermission("512").has_value());
		REQUIRE_FALSE(Utility::parseFilePermission("9999999999").has_value());
	}
}

// Transports take only numeric addresses (trantor never resolves, drogon aborts on hostnames): return a numeric IP verbatim.
TEST_CASE("resolveHostAddress", "[Utility]")
{
	init();

	SECTION("address literals pass through unchanged")
	{
		std::string errorText;
		REQUIRE(Utility::resolveHostAddress("127.0.0.1", errorText) == "127.0.0.1");
		REQUIRE(errorText.empty());
		REQUIRE(Utility::resolveHostAddress("::1", errorText) == "::1");
		REQUIRE(errorText.empty());
	}

	SECTION("hostname resolves to a numeric address, IPv4 preferred")
	{
		std::string errorText;
		const auto resolved = Utility::resolveHostAddress("localhost", errorText);
		if (!errorText.empty())
		{
			// A resolver-less sandbox still proves the failure contract.
			LOG_INF << "resolveHostAddress(localhost) error: " << errorText;
			REQUIRE(resolved.empty());
		}
		else
		{
			REQUIRE_FALSE(resolved.empty());
			struct in_addr v4;
			struct in6_addr v6;
			const bool numeric = resolved.find(':') != std::string::npos ? inet_pton(AF_INET6, resolved.c_str(), &v6) == 1
																		 : inet_pton(AF_INET, resolved.c_str(), &v4) == 1;
			REQUIRE(numeric);
		}
	}

	SECTION("unknown name either resolves numerically or reports an error")
	{
		// Wildcard-DNS sandboxes (fake-IP proxies) resolve anything, so a hard failure cannot be forced: never throws, never returns a non-numeric non-empty string.
		std::string errorText;
		const auto resolved = Utility::resolveHostAddress("nonexistent.invalid.appmesh", errorText);
		if (resolved.empty())
		{
			REQUIRE_FALSE(errorText.empty());
		}
		else
		{
			struct in_addr v4;
			struct in6_addr v6;
			const bool numeric = resolved.find(':') != std::string::npos ? inet_pton(AF_INET6, resolved.c_str(), &v6) == 1
																		 : inet_pton(AF_INET, resolved.c_str(), &v4) == 1;
			REQUIRE(numeric);
		}
	}
}

#if !defined(_WIN32)
TEST_CASE("RestClient requests IPv6 literal URLs without bracketed hosts", "[RestClient]")
{
	init();
	const int listenFd = ::socket(AF_INET6, SOCK_STREAM, 0);
	if (listenFd < 0)
		return;
	int reuse = 1;
	::setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
	struct sockaddr_in6 address{};
	address.sin6_family = AF_INET6;
	address.sin6_addr = in6addr_loopback;
	if (::bind(listenFd, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0 || ::listen(listenFd, 4) != 0)
	{
		::close(listenFd);
		return;
	}
	socklen_t length = sizeof(address);
	REQUIRE(::getsockname(listenFd, reinterpret_cast<struct sockaddr *>(&address), &length) == 0);
	const int port = ntohs(address.sin6_port);
	std::string received;
	std::thread server(
		[&]()
		{
			struct pollfd pfd{listenFd, POLLIN, 0};
			if (::poll(&pfd, 1, 5000) <= 0)
				return;
			const int client = ::accept(listenFd, nullptr, nullptr);
			if (client < 0)
				return;
			char buffer[2048];
			while (received.find("\r\n\r\n") == std::string::npos)
			{
				const auto bytes = ::read(client, buffer, sizeof(buffer));
				if (bytes <= 0)
					break;
				received.append(buffer, static_cast<size_t>(bytes));
			}
			const std::string body = "ok";
			const std::string response =
				"HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
			size_t sent = 0;
			while (sent < response.size())
			{
				const auto bytes = ::send(client, response.data() + sent, response.size() - sent, 0);
				if (bytes <= 0)
					break;
				sent += static_cast<size_t>(bytes);
			}
			::close(client);
		});
	const auto response =
		RestClient::request("http://[::1]:" + std::to_string(port), web::http::methods::GET, "/ping", "", {}, {}, 5);
	REQUIRE(response->statusCode == 200);
	REQUIRE(response->text == "ok");
	::shutdown(listenFd, SHUT_RDWR);
	::close(listenFd);
	if (server.joinable())
		server.join();
	REQUIRE(received.find("GET /ping HTTP/1.1\r\n") == 0);
	REQUIRE(received.find("Host: [::1]:" + std::to_string(port) + "\r\n") != std::string::npos);
}
#endif

TEST_CASE("json", "[Utility]")
{
	init();

	LOG_INF << "Utility::getExecutablePath():" << Utility::getExecutablePath();
	LOG_INF << "Utility::getBinDir():" << Utility::getBinDir();

	Json::Value a;
	LOG_INF << "jsoncpp: " << JSON::dump(a);

	REQUIRE(a.isNull());
	REQUIRE(JSON::dump(a) == "null");

	a = std::string("abc");
	REQUIRE_FALSE(JSON::dump(a) == "abc");
	REQUIRE(a.asString() == "abc");
	REQUIRE(a == std::string("abc"));

	a = JSON::parse("{\"a\":2, \"b\":2}");
	LOG_INF << "jsoncpp: " << JSON::dump(a);

	Json::Value nullBody;
	REQUIRE(nullBody.isNull());
}

TEST_CASE("yaml-json conversion", "[Utility]")
{
	init();

	// Empty YAML collections must convert to empty JSON collections, not null: AuthorizationStore rejects null with "must be an object/array".
	const auto root = Utility::yamlToJson(YAML::Load("Authorization:\n"
													 "  service_principal_roles: {}\n"
													 "  principals:\n"
													 "    system:appmesh:\n"
													 "      roles: []\n"));
	REQUIRE(root.isObject());
	REQUIRE(root["Authorization"].isObject());
	REQUIRE(root["Authorization"]["service_principal_roles"].isObject());
	REQUIRE(root["Authorization"]["principals"]["system:appmesh"]["roles"].isArray());

	// saveLocked() persists this shape via jsonToYaml and daemon start reloads it via yamlToJson: the round-trip must be lossless.
	const auto reloaded = Utility::yamlToJson(YAML::Load(Utility::jsonToYaml(root)));
	REQUIRE(reloaded == root);

	const auto scalars = Utility::yamlToJson(YAML::Load("a: null\nb: true\nc: 3\nd: 1.5\ne: text\n"));
	REQUIRE(scalars["a"].isNull());
	REQUIRE(scalars["b"].asBool());
	REQUIRE(scalars["c"].asInt() == 3);
	REQUIRE(scalars["d"].asDouble() == 1.5);
	REQUIRE(scalars["e"].asString() == "text");

	// Quoted scalars stay strings even when they look like bool/number/null; app env values are read with get<std::string>() and a coerced boolean aborts startup.
	const auto quoted = Utility::yamlToJson(YAML::Load("a: \"true\"\nb: \"3\"\nc: \"null\"\nd: \"+08\"\n"));
	REQUIRE(quoted["a"].asString() == "true");
	REQUIRE(quoted["b"].asString() == "3");
	REQUIRE(quoted["c"].asString() == "null");
	REQUIRE(quoted["d"].asString() == "+08");

	// App definitions persist via jsonToYaml and reload via yamlToJson: bool/number-looking strings must survive or the app file becomes unloadable after an update.
	Json::Value appEnv;
	appEnv["env"]["DEX_CLIENT_CREDENTIAL_GRANT_ENABLED_BY_DEFAULT"] = "true";
	appEnv["env"]["PORT"] = "6062";
	REQUIRE(Utility::yamlToJson(YAML::Load(Utility::jsonToYaml(appEnv))) == appEnv);
}

TEST_CASE("boost_regex", "[boost_regex]")
{
	constexpr auto REST_PATH_CLOUD_APP_OUT_VIEW = R"(/appmesh/cloud/app/([^/\*]+)/output/([^/\*]+))";

	boost::regex expression(REST_PATH_CLOUD_APP_OUT_VIEW);
	boost::smatch what;
	REQUIRE((boost::regex_search(std::string("/appmesh/cloud/app/a1/output/2b"), what, expression) && what.size() > 1));
	{
		// start from position 1, skipping the full-match prefix
		for (size_t i = 1; i < what.size(); ++i)
		{
			REQUIRE(what[i].matched);
			{
				auto result = Utility::stdStringTrim(what[i].str());
				LOG_INF << "regex_search matched: " << result;
			}
		}
	}
}

TEST_CASE("JSON", "[json]")
{
	Json::Value b = JSON::parse("{\"abc\": {\"def\": 123}}");
	auto s = JSON::dump(b);
	LOG_INF << s;
	REQUIRE(b["abc"]["def"].asInt() == 123);

	Json::Value test;
	test["chinese"] = "新加卷";
	test["english"] = "test";
	test["mixed"] = "test新加卷test";

	LOG_INF << "====== Unicode Debug ======";
	LOG_INF << "Dumped: " << JSON::dump(test);

	std::string chinese = "新加卷";
	LOG_INF << "Chinese string byte length: " << chinese.length();
	LOG_INF << "Chinese string content: " << chinese;
}

TEST_CASE("JSON::dump replaces invalid UTF-8", "[json]")
{
	init();

	// Invalid UTF-8 payloads (e.g. non-UTF-8 argv) must not fail the reply: JSON::dump replaces bad bytes with U+FFFD.
	const std::string invalid("ab\xE6\x96\xFF");
	Json::Value j;
	j["name"] = invalid;

	std::string body;
	REQUIRE_NOTHROW(body = JSON::dump(j));
	REQUIRE(body.find("\xEF\xBF\xBD") != std::string::npos);
	REQUIRE(body.find("ab") != std::string::npos);

	Json::Value ok;
	ok["name"] = "\xE6\x96\xB0\xE5\x8A\xA0\xE5\x8D\xB7";
	REQUIRE(JSON::dump(ok).find("\xE6\x96\xB0\xE5\x8A\xA0\xE5\x8D\xB7") != std::string::npos);
}

TEST_CASE("yamlToJson keeps overflow double text as string", "[Utility]")
{
	init();

	// A scalar beyond DBL_MAX makes std::stod throw std::out_of_range; uncaught it aborts daemon startup (config load).
	const std::string overflow(std::string(400, '9') + ".5");
	const auto j = Utility::yamlToJson(YAML::Load("overflow: " + overflow));
	REQUIRE(j["overflow"].isString());
	REQUIRE(j["overflow"].asString() == overflow);

	const auto fine = Utility::yamlToJson(YAML::Load("value: 150.5"));
	REQUIRE(fine["value"].isNumeric());
	REQUIRE(fine["value"].asDouble() == 150.5);
}

TEST_CASE("EventTypes - eventTypeToString", "[EventTypes]")
{
	REQUIRE(std::string(eventTypeToString(AppEventType::PROCESS_START)) == "START");
	REQUIRE(std::string(eventTypeToString(AppEventType::PROCESS_EXIT)) == "EXIT");
	REQUIRE(std::string(eventTypeToString(AppEventType::STDOUT_OUTPUT)) == "STDOUT");
	REQUIRE(std::string(eventTypeToString(AppEventType::HEALTH_CHANGE)) == "HEALTH");
	REQUIRE(std::string(eventTypeToString(AppEventType::STATUS_CHANGE)) == "STATUS");
	REQUIRE(std::string(eventTypeToString(AppEventType::APP_REMOVED)) == "REMOVED");
	REQUIRE(std::string(eventTypeToString(AppEventType::ALL_EVENTS)) == "unknown");
}

TEST_CASE("EventTypes - stringToEventBit", "[EventTypes]")
{
	REQUIRE(stringToEventBit("START") == static_cast<uint32_t>(AppEventType::PROCESS_START));
	REQUIRE(stringToEventBit("EXIT") == static_cast<uint32_t>(AppEventType::PROCESS_EXIT));
	REQUIRE(stringToEventBit("STDOUT") == static_cast<uint32_t>(AppEventType::STDOUT_OUTPUT));
	REQUIRE(stringToEventBit("HEALTH") == static_cast<uint32_t>(AppEventType::HEALTH_CHANGE));
	REQUIRE(stringToEventBit("STATUS") == static_cast<uint32_t>(AppEventType::STATUS_CHANGE));
	REQUIRE(stringToEventBit("REMOVED") == static_cast<uint32_t>(AppEventType::APP_REMOVED));
	REQUIRE(stringToEventBit("ALL") == static_cast<uint32_t>(AppEventType::ALL_EVENTS));
	REQUIRE(stringToEventBit("unknown_junk") == 0);
	REQUIRE(stringToEventBit("") == 0);
}

TEST_CASE("fileBytesToUtf8", "[Utility]")
{
	// The daemon's stdout/log read path converts non-UTF-8 app output to UTF-8; valid UTF-8 must pass through byte-identical.
	SECTION("valid UTF-8 passes through unchanged")
	{
		const std::string ascii = "plain ascii output\n";
		REQUIRE(Utility::fileBytesToUtf8(ascii) == ascii);

		const std::string chinese = "output: \xE6\x96\xB0\xE5\x8A\xA0\xE5\x8D\xB7\n";
		REQUIRE(Utility::fileBytesToUtf8(chinese) == chinese);
	}

	SECTION("UTF-8 BOM is stripped") { REQUIRE(Utility::fileBytesToUtf8("\xEF\xBB\xBFhello") == "hello"); }

	SECTION("GBK converts to UTF-8") { REQUIRE(Utility::fileBytesToUtf8("\xD6\xD0\xCE\xC4") == "\xE4\xB8\xAD\xE6\x96\x87"); }

	SECTION("Big5 and Shift-JIS candidates stay reachable")
	{
		// 0xA2 0xAB is valid Big5 but invalid GBK on both glibc and libiconv
		REQUIRE(Utility::fileBytesToUtf8("\xA2\xAB") == "\xE2\x97\xA4");

		// Half-width katakana separated by ASCII is invalid GBK/Big5 but valid Shift-JIS
		REQUIRE(Utility::fileBytesToUtf8("\xB1\x21\xB2\x21\xB3\x21") == "\xEF\xBD\xB1\x21\xEF\xBD\xB2\x21\xEF\xBD\xB3\x21");
	}

	SECTION("trailing incomplete multi-byte character splits cleanly")
	{
		// Chunk-boundary cut: the complete prefix converts and the dangling tail passes through raw (same for cut UTF-8, kept for the next chunk).
		REQUIRE(Utility::fileBytesToUtf8("hi \xD6\xD0\xCE") == "hi \xE4\xB8\xAD\xCE");

		const std::string splitUtf8 = std::string("abc\xE6\x96", 5);
		REQUIRE(Utility::fileBytesToUtf8(splitUtf8) == splitUtf8);
	}

	SECTION("undetectable bytes pass through unchanged")
	{
		const std::string garbage = std::string("\xFF\x81\x98\x00\xDE\xAD\xBE\xEF", 8);
		REQUIRE(Utility::fileBytesToUtf8(garbage) == garbage);
	}

	SECTION("GB18030 four-byte sequences never degrade")
	{
		// 0xA2 0xAB is Big5, not GBK; U+289C0 GB18030 bytes avoid Latin pages; glibc converts, libiconv rejects: both safe.
		const std::string in = std::string("\x98\x30\x81\x30", 4);
		const std::string out = Utility::fileBytesToUtf8(in);
		REQUIRE((out == in || out == "\xF0\xA8\xA7\x80"));
	}

	SECTION("readFileCpp converts the file content it returns")
	{
		const std::string path = "/tmp/appmesh_test_gbk.out";
		const std::string gbk = "out \xD6\xD0\xCE\xC4\n";
		{
			std::ofstream f(path.c_str(), std::ios::binary | std::ios::trunc);
			f << gbk;
		}
		long pos = 0;
		REQUIRE(Utility::readFileCpp(path, &pos, 1024) == "out \xE4\xB8\xAD\xE6\x96\x87\n");
		REQUIRE(pos == static_cast<long>(gbk.size()));
		std::remove(path.c_str());
	}

	SECTION("utf8IncompleteTailBytes reports cut characters only")
	{
		REQUIRE(Utility::utf8IncompleteTailBytes("abc") == 0);
		REQUIRE(Utility::utf8IncompleteTailBytes("abc\xE4\xB8\xAD") == 0);
		REQUIRE(Utility::utf8IncompleteTailBytes("abc\xE6\x96") == 2);
		REQUIRE(Utility::utf8IncompleteTailBytes("abc\xF0\x9F\x98") == 3);
		REQUIRE(Utility::utf8IncompleteTailBytes("abc\x96") == 0);
		REQUIRE(Utility::utf8IncompleteTailBytes(std::string("\x80\x80", 2)) == 0);
	}
}

TEST_CASE("EventTypes - parseEventMask", "[EventTypes]")
{
	REQUIRE(parseEventMask("") == static_cast<uint32_t>(AppEventType::ALL_EVENTS));

	REQUIRE(parseEventMask("STDOUT") == static_cast<uint32_t>(AppEventType::STDOUT_OUTPUT));

	uint32_t expected =
		static_cast<uint32_t>(AppEventType::PROCESS_START) | static_cast<uint32_t>(AppEventType::PROCESS_EXIT);
	REQUIRE(parseEventMask("START,EXIT") == expected);

	REQUIRE(parseEventMask("ALL") == static_cast<uint32_t>(AppEventType::ALL_EVENTS));

	// Unknown tokens are ignored (return 0), so "junk" alone returns 0 (caller rejects)
	REQUIRE(parseEventMask("junk") == 0);

	REQUIRE(parseEventMask("STDOUT,bogus") == static_cast<uint32_t>(AppEventType::STDOUT_OUTPUT));

	REQUIRE((static_cast<uint32_t>(AppEventType::ALL_EVENTS) & static_cast<uint32_t>(AppEventType::PROCESS_START)) != 0);
	REQUIRE((static_cast<uint32_t>(AppEventType::ALL_EVENTS) & static_cast<uint32_t>(AppEventType::APP_REMOVED)) != 0);
}

TEST_CASE("JSON dump golden baseline", "[json golden]")
{
	init();

	// Byte-exact wire contract (key order, separators, escaping, number formats): any change to these literals is a wire-format change.
	Json::Value j;
	j["chinese"] = "\xE6\x96\xB0\xE5\x8A\xA0\xE5\x8D\xB7";
	j["int64"] = (Json::Int64)9223372036854775807LL;
	j["uint"] = (Json::UInt64)18446744073709551615ULL;
	j["dbl1"] = 0.1;
	j["dbl2"] = 99.0;
	j["dbl3"] = 12.34;
	j["esc"] = std::string("a\"b\\c\nd\te\001f");

	const std::string cn = "\xE6\x96\xB0\xE5\x8A\xA0\xE5\x8D\xB7";
	REQUIRE(
		JSON::dump(j) ==
		R"({"chinese":")" + cn +
			R"(","dbl1":0.10000000000000001,"dbl2":99.0,"dbl3":12.34,"esc":"a\"b\\c\nd\te\u0001f","int64":9223372036854775807,"uint":18446744073709551615})"); // hex-escape: MSVC reads non-BOM sources as ACP and mis-lexes non-ASCII raw strings

	// Pretty format is jsoncpp native (only used for debug logging)
	REQUIRE(JSON::dump(j, 2) == "{\n"
								"  \"chinese\" : \"\xE6\x96\xB0\xE5\x8A\xA0\xE5\x8D\xB7\",\n"
								"  \"dbl1\" : 0.10000000000000001,\n"
								"  \"dbl2\" : 99.0,\n"
								"  \"dbl3\" : 12.34,\n"
								"  \"esc\" : \"a\\\"b\\\\c\\nd\\te\\u0001f\",\n"
								"  \"int64\" : 9223372036854775807,\n"
								"  \"uint\" : 18446744073709551615\n"
								"}");

	// EventDispatcher::dispatch splices fields before the final '}': compact output must stay single-line, end with '}', no trailing newline.
	const auto compact = JSON::dump(j);
	REQUIRE((!compact.empty() && compact.back() == '}'));
	REQUIRE(compact.find('\n') == std::string::npos);

	REQUIRE(JSON::dump(JSON::parse(compact)) == compact);
}

TEST_CASE("JSON::dump invalid UTF-8 golden baseline", "[json golden]")
{
	init();

	// Non-UTF-8 argv in pstree must not fail the reply: JSON::dump maps invalid runs to U+FFFD and stays valid UTF-8.
	const std::string invalidInputs[] = {
		"ab\xE6\x96\xFF", "\xC0\xAF", "\xED\xA0\x80", "\xF5\x80\x80\x80", "\x80", "\xFF",
	};
	for (const auto &input : invalidInputs)
	{
		Json::Value payload;
		payload["v"] = input;
		std::string body;
		REQUIRE_NOTHROW(body = JSON::dump(payload));
		REQUIRE(body.find("\xEF\xBF\xBD") != std::string::npos);
		REQUIRE(Utility::isValidUTF8(body));
	}

	// Byte-exact run folding: one U+FFFD per invalid run (lead + continuations consumed together; bad leads and lone continuations are separate runs).
	Json::Value run;
	run["v"] = std::string("\xED\xA0\x80");
	REQUIRE(JSON::dump(run) == "{\"v\":\"\xEF\xBF\xBD\"}");
	run["v"] = std::string("\xF5\x80\x80\x80");
	REQUIRE(JSON::dump(run) == "{\"v\":\"\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\"}");
	run["v"] = std::string("ok\xE6\x96");
	REQUIRE(JSON::dump(run) == "{\"v\":\"ok\xEF\xBF\xBD\"}");

	Json::Value mixed;
	mixed["v"] = std::string("ok\xE6\x96\x87 big\xFFtail");
	const auto body = JSON::dump(mixed);
	REQUIRE(body.find("ok\xE6\x96\x87 big") != std::string::npos);

	Json::Value ok;
	ok["v"] = "ok\xE6\x96\x87 big";
	REQUIRE(JSON::dump(ok) == "{\"v\":\"ok\xE6\x96\x87 big\"}");
}

TEST_CASE("JSON parse golden baseline", "[json golden]")
{
	init();

	// The 400 contract: malformed or non-UTF-8 request bodies must fail the parse (HttpRequest::extractJson maps the throw to HTTP 400).
	const std::string rejected[] = {
		"",
		"{",
		"{\"a\":1,}",
		"{\"a\":1} xx",
		"// c\n{\"a\":1}",
		"{\"a\":NaN}",
		"{\"a\":-Infinity}",
		std::string("{\"a\":\"\xE6\x96\xFF\"}"),
	};
	for (const auto &text : rejected)
		REQUIRE_THROWS_AS(JSON::parse(text), std::invalid_argument);

	std::string error;
	REQUIRE(JSON::parse("{", &error).isNull());
	REQUIRE(!error.empty());
	REQUIRE(JSON::parse("{}", &error).isNull() == false);
	REQUIRE(error.empty());

	REQUIRE(JSON::parse("123").isNumeric());
	REQUIRE(JSON::parse("\"hi\"").isString());
	REQUIRE(JSON::parse("\"\\u0000\"").isString());
	REQUIRE(JSON::parse("{\"a\":1,\"a\":2}")["a"].asInt() == 2);

	// Deep nesting beyond the reader stack limit: both overloads honor their contract (throw invalid_argument / error path).
	std::string deep(1500, '[');
	deep.append(1500, ']');
	REQUIRE_THROWS_AS(JSON::parse(deep), std::invalid_argument);
	REQUIRE(JSON::parse(deep, &error).isNull());
	REQUIRE(!error.empty());
}

TEST_CASE("JSON merge-patch golden baseline", "[json golden]")
{
	init();

	// hotUpdate contract: nested objects merge, siblings survive, null deletes, scalars replace the whole section.
	Json::Value target;
	target["Labels"] = Json::Value(Json::objectValue);
	target["Labels"]["env"] = "dev";
	target["Labels"]["team"] = "x";
	target["name"] = "a";

	JSON::mergePatch(target, JSON::parse(R"({"Labels":{"env":"prod"}})"));
	REQUIRE(target["Labels"]["env"].asString() == "prod");
	REQUIRE(target["Labels"]["team"].asString() == "x");
	REQUIRE(target["name"].asString() == "a");

	JSON::mergePatch(target, JSON::parse(R"({"name":null})"));
	REQUIRE(!target.isMember("name"));

	JSON::mergePatch(target, JSON::parse(R"({"Labels":"reset"})"));
	REQUIRE(target["Labels"].asString() == "reset");

	Json::Value scalar = Json::Value("str");
	JSON::mergePatch(scalar, JSON::parse(R"({"a":1})"));
	REQUIRE(scalar["a"].asInt() == 1);
}

TEST_CASE("yaml/json round-trip golden baseline", "[json golden]")
{
	init();

	// Config/app persistence path: quoted scalars keep their string type; jsonToYaml re-quotes strings that would change type on reload.
	const auto j = Utility::yamlToJson(YAML::Load("quoted: \"123\"\n"
												  "plain: 123\n"
												  "qtrue: \"true\"\n"
												  "plain_true: true\n"
												  "qnull: \"null\"\n"));
	REQUIRE(j["quoted"].isString());
	REQUIRE(j["quoted"].asString() == "123");
	REQUIRE(j["plain"].isIntegral());
	REQUIRE(j["qtrue"].isString());
	REQUIRE(j["plain_true"].isBool());
	REQUIRE(j["qnull"].isString());

	const auto yamlBack = Utility::jsonToYaml(j);
	const auto reloaded = Utility::yamlToJson(YAML::Load(yamlBack));
	REQUIRE(reloaded["quoted"].isString());
	REQUIRE(reloaded["quoted"].asString() == "123");
	REQUIRE(reloaded["qtrue"].isString());
	REQUIRE(reloaded["qtrue"].asString() == "true");
	REQUIRE(reloaded["plain"].isIntegral());
	REQUIRE(reloaded["plain_true"].isBool());

	Json::Value limits;
	limits["i64max"] = (Json::Int64)9223372036854775807LL;
	limits["u64max"] = (Json::UInt64)18446744073709551615ULL;
	const auto reloadedLimits = Utility::yamlToJson(YAML::Load(Utility::jsonToYaml(limits)));
	REQUIRE(reloadedLimits["i64max"].asInt64() == 9223372036854775807LL);
	REQUIRE(reloadedLimits["u64max"].asUInt64() == 18446744073709551615ULL);
}

TEST_CASE("JSON helper macro golden baseline", "[json golden]")
{
	init();

	// Macro layer contract: missing/null fields fall back to type defaults; wrong-typed fields throw (surfaced as 4xx/5xx, never silently coerced).
	Json::Value obj;
	obj["str"] = "hi ";
	obj["int"] = 7;
	obj["int64"] = (Json::Int64)5000000000LL;
	obj["b"] = true;
	obj["nullv"] = Json::Value();

	REQUIRE(!HAS_JSON_FIELD(obj, "missing"));
	REQUIRE(!HAS_JSON_FIELD(obj, "nullv"));
	REQUIRE(HAS_JSON_FIELD(obj, "str"));
	// GET_JSON_STR_VALUE trims the stored value
	REQUIRE(GET_JSON_STR_VALUE(obj, "str") == "hi");
	REQUIRE(GET_JSON_STR_VALUE(obj, "missing") == "");
	REQUIRE(GET_JSON_INT_VALUE(obj, "int") == 7);
	REQUIRE(GET_JSON_INT_VALUE(obj, "missing") == 0);
	REQUIRE(GET_JSON_INT64_VALUE(obj, "int64") == 5000000000LL);
	REQUIRE(GET_JSON_BOOL_VALUE(obj, "b") == true);
	REQUIRE(GET_JSON_BOOL_VALUE(obj, "missing") == false);
	REQUIRE_THROWS_AS(GET_JSON_INT_VALUE(obj, "str"), Json::Exception);

	// jsoncpp would coerce these ("7"/true); the strict getters keep the 400 contract
	REQUIRE_THROWS_AS(GET_JSON_STR_VALUE(obj, "int"), std::invalid_argument);
	REQUIRE_THROWS_AS(GET_JSON_BOOL_VALUE(obj, "int"), std::invalid_argument);
	REQUIRE_THROWS_AS(GET_JSON_BOOL_VALUE(obj, "str"), std::invalid_argument);

	Json::Value mixed;
	mixed["asText"] = "42";
	mixed["asNum"] = 42;
	REQUIRE(GET_JSON_STR_INT_TEXT(mixed, "asText") == "42");
	REQUIRE(GET_JSON_STR_INT_TEXT(mixed, "asNum") == "42");

	REQUIRE(JSON::dump(Utility::text2json("boom")) == R"({"message":"boom"})");
}

TEST_CASE("jsonStringField rejects coerced scalars", "[json]")
{
	const auto json = JSON::parse(R"({"name":"ok","num":42,"flag":true})");

	REQUIRE(Utility::jsonStringField(json, "name") == "ok");
	REQUIRE_THROWS_AS(Utility::jsonStringField(json, "num"), std::invalid_argument);
	REQUIRE_THROWS_AS(Utility::jsonStringField(json, "flag"), std::invalid_argument);
	REQUIRE_THROWS_AS(Utility::jsonStringField(json, "missing"), std::invalid_argument);

	// The coercion this guards against (jsoncpp silently stringifies scalars):
	REQUIRE(json["num"].asString() == "42");
}

TEST_CASE("resolveHostAddress literal fast path and bounded failure", "[network]")
{
	std::string error;

	SECTION("address literals never touch the resolver")
	{
		REQUIRE(Utility::resolveHostAddress("127.0.0.1", error, 5) == "127.0.0.1");
		REQUIRE(error.empty());
		REQUIRE(Utility::resolveHostAddress("::1", error, 5) == "::1");
		REQUIRE(error.empty());
	}

	SECTION("a locally invalid name fails with a diagnostic")
	{
		// >63-char labels are rejected by getaddrinfo itself (RFC 1035): deterministic even behind a hijacking resolver.
		const std::string invalidLabel(64, 'a');
		const auto ip = Utility::resolveHostAddress(invalidLabel + ".example.com", error, 5);
		REQUIRE(ip.empty());
		REQUIRE_FALSE(error.empty());
		REQUIRE(error.find("example.com") != std::string::npos);
	}

	SECTION("a zero timeout keeps the legacy blocking behavior")
	{
		REQUIRE(Utility::resolveHostAddress("127.0.0.1", error) == "127.0.0.1");
	}
}

TEST_CASE("Utility::str2argv command line tokenization", "[Utility]")
{
	REQUIRE(Utility::str2argv("echo hello world") == std::vector<std::string>{"echo", "hello", "world"});
	REQUIRE(Utility::str2argv("").empty());
	REQUIRE(Utility::str2argv(" \t\n ").empty());

#if !defined(_WIN32)
	REQUIRE(Utility::str2argv(R"(sh -c "echo 'hi'")") == std::vector<std::string>{"sh", "-c", "echo 'hi'"});

	const auto pyArgv = Utility::str2argv(R"cmd(python -c "print('x')")cmd");
	REQUIRE(pyArgv == std::vector<std::string>{"python", "-c", "print('x')"});
	REQUIRE(pyArgv[2] == "print('x')");

	REQUIRE(Utility::str2argv(R"("a'b" 'c"d')") == std::vector<std::string>{"a'b", "c\"d"});
	REQUIRE(Utility::str2argv(R"("" empty '')") == std::vector<std::string>{"", "empty", ""});
	REQUIRE(Utility::str2argv(R"('a'"b" 'it'\''s')") == std::vector<std::string>{"ab", "it's"});
	REQUIRE(Utility::str2argv(R"(a\ b c\\d "e\"f\\g\n" 'h\i')") ==
			std::vector<std::string>{"a b", "c\\d", "e\"f\\g\\n", "h\\i"});

	REQUIRE_THROWS_AS(Utility::str2argv(R"(echo "unclosed)"), std::invalid_argument);
	REQUIRE_THROWS_AS(Utility::str2argv(R"(echo 'unclosed)"), std::invalid_argument);
	REQUIRE_THROWS_AS(Utility::str2argv(R"(echo "escaped\")"), std::invalid_argument);
	REQUIRE_THROWS_AS(Utility::str2argv(R"(echo trailing\)"), std::invalid_argument);
#endif
}

TEST_CASE("initPaths, path tokens, resolveReadablePath, and split-tree validateFilePath", "[Utility][paths]")
{
	init();

	const fs::path tmpRoot = fs::temp_directory_path() / ("appmesh-paths-test-" + Utility::shortID());
	struct PathsRestoreGuard
	{
		fs::path root;
		~PathsRestoreGuard()
		{
			Utility::initPaths();
			std::error_code ec;
			fs::remove_all(root, ec);
		}
	} restore{tmpRoot};

	const fs::path customHome = tmpRoot / "home dir";
	const fs::path customWork = tmpRoot / "work dir";
	const fs::path externalDir = tmpRoot / "external jail";
	REQUIRE(fs::create_directories(customHome / "config"));
	REQUIRE(fs::create_directories(customHome / "ssl"));
	REQUIRE(fs::create_directories(customWork / "share"));
	REQUIRE(fs::create_directories(customWork / "workspaces"));
	REQUIRE(fs::create_directories(customWork / "auth" / "secrets"));
	REQUIRE(fs::create_directories(customWork / "ssl"));
	REQUIRE(fs::create_directories(customWork / "runtime"));
	REQUIRE(fs::create_directories(externalDir));

	Utility::initPaths(customHome.string(), customWork.string());
	const std::string home = Utility::getHomeDir();
	const std::string work = Utility::getWorkDir();
	REQUIRE(home == fs::weakly_canonical(customHome).string());
	REQUIRE(work == fs::weakly_canonical(customWork).string());
	REQUIRE(home != work);

	SECTION("getPidFilePath, getWorkConfigFilePath, and getConfigFilePath follow separated Work")
	{
		REQUIRE(Utility::getPidFilePath() == (fs::path(work) / APPMESH_RUNTIME_DIR / PID_FILE).string());
		REQUIRE(Utility::getWorkConfigFilePath(APPMESH_CONFIG_YAML_FILE) ==
				(fs::path(work) / APPMESH_WORK_CONFIG_DIR / APPMESH_CONFIG_YAML_FILE).string());

		const fs::path homeCfg = fs::path(home) / APPMESH_WORK_CONFIG_DIR / APPMESH_CONFIG_YAML_FILE;
		{
			std::ofstream f(homeCfg);
			f << "BaseConfig: {}\n";
		}
		REQUIRE(Utility::getConfigFilePath(APPMESH_CONFIG_YAML_FILE, false) == homeCfg.string());

		const std::string workCfg = Utility::getConfigFilePath(APPMESH_CONFIG_YAML_FILE, true);
		REQUIRE(workCfg == (fs::path(work) / APPMESH_WORK_CONFIG_DIR / APPMESH_CONFIG_YAML_FILE).string());
		REQUIRE(Utility::isDirExist((fs::path(work) / APPMESH_WORK_CONFIG_DIR).string()));
		{
			std::ofstream f(workCfg);
			f << "BaseConfig: {}\n";
		}
		REQUIRE(Utility::getConfigFilePath(APPMESH_CONFIG_YAML_FILE, false) == workCfg);
	}

	SECTION("expandPathTokens replaces home/work tokens in a single pass and keeps unknown tokens")
	{
		REQUIRE(Utility::expandPathTokens("") == "");
		REQUIRE(Utility::expandPathTokens("plain value") == "plain value");
		REQUIRE(Utility::expandPathTokens("${APPMESH_HOME}/bin/agent --work ${APPMESH_WORK_DIR}/share ${OTHER}") ==
				home + "/bin/agent --work " + work + "/share ${OTHER}");
		REQUIRE(Utility::expandPathTokens("${APPMESH_HOME}:${APPMESH_HOME}:${APPMESH_WORK_DIR}") ==
				home + ":" + home + ":" + work);

		// A path containing another token literally must not undergo a second pass.
		const fs::path literalTokenHome = tmpRoot / "${APPMESH_WORK_DIR}";
		REQUIRE(fs::create_directories(literalTokenHome));
		Utility::initPaths(literalTokenHome.string(), customWork.string());
		REQUIRE(Utility::expandPathTokens("${APPMESH_HOME}/sub") == Utility::getHomeDir() + "/sub");
	}

	SECTION("resolveReadablePath prefers Work, falls back to Home, defaults missing to Work, passes absolute through")
	{
		REQUIRE(Utility::resolveReadablePath("") == "");
		const std::string absRaw = (fs::path(externalDir) / "sub" / ".." / "file.pem").string();
		REQUIRE(Utility::resolveReadablePath(absRaw) == fs::path(absRaw).lexically_normal().string());

		REQUIRE(Utility::resolveReadablePath("ssl/missing.pem") ==
				(fs::path(work) / "ssl" / "missing.pem").lexically_normal().string());

		const fs::path homeOnly = fs::path(home) / "ssl" / "home-only.pem";
		{
			std::ofstream f(homeOnly);
			f << "home";
		}
		REQUIRE(Utility::resolveReadablePath("ssl/home-only.pem") == homeOnly.lexically_normal().string());

		const fs::path homeBoth = fs::path(home) / "ssl" / "both.pem";
		const fs::path workBoth = fs::path(work) / "ssl" / "both.pem";
		{
			std::ofstream f(homeBoth);
			f << "home";
		}
		{
			std::ofstream f(workBoth);
			f << "work";
		}
		REQUIRE(Utility::resolveReadablePath("ssl/both.pem") == workBoth.lexically_normal().string());
	}

	SECTION("validateFilePath protects separated Work and Home trees while permitting exchange and external jails")
	{
		const std::vector<std::string> deniedInWork = {
			(fs::path(work) / "auth" / "secrets" / "secret-master-key").string(),
			(fs::path(work) / "config" / "config.yaml").string(),
			(fs::path(work) / "ssl" / "server-key.pem").string(),
			(fs::path(work) / "runtime" / "appmesh.pid").string(),
		};
		for (const std::string &base : {std::string(""), std::string("/"), work})
		{
			// The scoped workspace dir may not exist yet; the gate is lexical for that case.
			const std::string ownWorkspace = Utility::principalWorkspaceDir("test-principal");
			for (const auto &target : deniedInWork)
				REQUIRE_FALSE(Utility::validateFilePath(target, base, ""));
			REQUIRE(Utility::validateFilePath((fs::path(work) / "share" / "payload.bin").string(), base, ""));
			REQUIRE(Utility::validateFilePath((fs::path(ownWorkspace) / "app" / "data.txt").string(), base, ownWorkspace));
			REQUIRE_FALSE(Utility::validateFilePath((fs::path(work) / "workspaces" / "p1" / "app" / "data.txt").string(),
													base, ownWorkspace));
		}

		REQUIRE_FALSE(Utility::validateFilePath((fs::path(home) / "ssl" / "server-key.pem").string(), "", ""));
		REQUIRE_FALSE(Utility::validateFilePath((fs::path(home) / "ssl" / "server-key.pem").string(), "/", ""));

		const std::string extCanon = fs::weakly_canonical(externalDir).string();
		REQUIRE(Utility::validateFilePath((fs::path(extCanon) / "report.txt").string(), extCanon, ""));
		REQUIRE(Utility::validateFilePath((fs::path(extCanon) / "report.txt").string(), "", ""));
		REQUIRE(Utility::validateFilePath((fs::path(extCanon) / "report.txt").string(), "/", ""));
	}
}

TEST_CASE("TlsConfig bundles a CA directory and validates listener material", "[TlsConfig]")
{
	const std::string pem = R"(-----BEGIN CERTIFICATE-----
MIICqjCCAZICCQC872+NKjTnPjANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAxh
cHBtZXNoLXRlc3QwHhcNMjYxMjI2MTI0NDMxWhcNMjcwMTI1MTI0NDMxWjAXMRUw
EwYDVQQDDAxhcHBtZXNoLXRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQDjS74NJfeB7sojXD5fC0MRqDf1qWOpwAmSYfrkDBE12TTvTKf7+4r5bUEC
LMESQUBhSTYamfp2t2kumGGQP+YWXkglOuJpz5LvbgRlsv28qtItsp7SzNBbQoJr
XvyEoHYHLzbJB9/+K7ggpxSczr/HerWiyIk4vS3RA2B9mTCm5JX97X6a3M/6psYx
usm7GlTyzPnsN3llbZ9VGnl+IgfWbiHmn8OpmTtd6fRAD80TqQoA6heuq0JYNZne
UQIRr2GpuEk1qBiQkdXgwEB6GimJrtgMrLR2HiO6QPpjLRDaOS7OWKdtAqB9OcVB
TNwQ803Xd8AWnXA0DCzSKAY82SjHAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAElD
Zk91RseyKOGSDA3wHtu6S8J7WuACPQiYfHTuzldGFcsPjJ/VrkJYALUt5nTdQuCC
8fnMW5kIGuHLlKzbG6N5yA452nb5uXrpgU/lxxD33PbTFOe7/A8ZSmM/Wr0HG8Kz
SPQPCdq7rew+yXjQI738GvCAyOC2e1TmKCutf1HC/tN3GAZ/eg7kuXwiEW7Zc++B
zixnsBuen8/JdQuSiveir/Azy2BGBggn6IV58P1pMv4gZ4L/ayxdw7pQqR2Cv7ho
DxxhdgSe9+6wBUYpWh7EqPY/Xb/jdhgLvIuxEAypuftYhHKIxHBaHH2ttL1+XLBC
O8oAxNfrZDKwsJvFD+c=
-----END CERTIFICATE-----
)";
	const fs::path root = fs::temp_directory_path() / ("appmesh-tls-test-" + Utility::shortID());
	struct Cleanup
	{
		fs::path path;
		~Cleanup() { fs::remove_all(path); }
	} cleanup{root};
	const fs::path caDir = root / "ca";
	const fs::path runtime = root / "runtime";
	fs::create_directories(caDir / "nested");
	{
		std::ofstream(caDir / "a.pem") << pem;
		std::ofstream(caDir / "b.pem") << pem;
		std::ofstream(caDir / "nested" / "ignored.pem") << pem;
		std::ofstream(caDir / "ignore.txt") << "not a certificate";
	}

	const auto bundle = TlsConfig::resolveCaFile(caDir.string(), runtime.string());
	REQUIRE(fs::path(bundle).parent_path() == runtime);
	const auto bundleName = fs::path(bundle).filename().string();
	REQUIRE(bundleName.rfind("tls-ca-bundle-", 0) == 0);
	REQUIRE(bundleName.size() > std::string("tls-ca-bundle-.pem").size());
	{
		std::ifstream in(bundle);
		const std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
		const auto countCertificates = [&content]()
		{
			std::size_t count = 0;
			for (auto pos = content.find("BEGIN CERTIFICATE"); pos != std::string::npos;
				 pos = content.find("BEGIN CERTIFICATE", pos + 1))
				++count;
			return count;
		};
		REQUIRE(countCertificates() == 2);
		REQUIRE(content.find("not a certificate") == std::string::npos);
	}

	const fs::path otherDir = root / "other";
	fs::create_directories(otherDir);
	std::ofstream(otherDir / "ca.pem") << pem;
	const auto otherBundle = TlsConfig::resolveCaFile(otherDir.string(), runtime.string());
	REQUIRE(otherBundle != bundle);

	const fs::path single = root / "single.pem";
	std::ofstream(single) << pem;
	REQUIRE(TlsConfig::resolveCaFile(single.string(), runtime.string()) == single.string());
	REQUIRE(TlsConfig::resolveCaFile("", runtime.string()).empty());
	REQUIRE_THROWS_AS(TlsConfig::resolveCaFile((root / "missing.pem").string(), runtime.string()), std::runtime_error);

	const fs::path emptyDir = root / "empty";
	fs::create_directories(emptyDir);
	REQUIRE_THROWS_AS(TlsConfig::resolveCaFile(emptyDir.string(), runtime.string()), std::runtime_error);
	const fs::path nonPemDir = root / "non-pem";
	fs::create_directories(nonPemDir);
	std::ofstream(nonPemDir / "notes.txt") << "not a certificate";
	REQUIRE_THROWS_AS(TlsConfig::resolveCaFile(nonPemDir.string(), runtime.string()), std::runtime_error);
	REQUIRE_THROWS_AS(TlsConfig::resolveCaFile(caDir.string(), ""), std::runtime_error);

	const auto writeKeyPair = [](const fs::path &certPath, const fs::path &keyPath, const char *cn)
	{
		std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr),
																		EVP_PKEY_CTX_free);
		EVP_PKEY *rawKey = nullptr;
		if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) <= 0 ||
			EVP_PKEY_keygen(ctx.get(), &rawKey) <= 0)
			return false;
		std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(rawKey, EVP_PKEY_free);
		std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
		if (!cert)
			return false;
		X509_set_version(cert.get(), 2);
		ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
		X509_gmtime_adj(X509_get_notBefore(cert.get()), 0);
		X509_gmtime_adj(X509_get_notAfter(cert.get()), 3600);
		if (X509_set_pubkey(cert.get(), key.get()) != 1)
			return false;
		std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
		if (!name ||
			!X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(cn), -1, -1,
										0) ||
			X509_set_subject_name(cert.get(), name.get()) != 1 || X509_set_issuer_name(cert.get(), name.get()) != 1 ||
			X509_sign(cert.get(), key.get(), EVP_sha256()) <= 0)
			return false;
		std::unique_ptr<BIO, decltype(&BIO_free)> certBio(BIO_new_file(certPath.string().c_str(), "w"), BIO_free);
		std::unique_ptr<BIO, decltype(&BIO_free)> keyBio(BIO_new_file(keyPath.string().c_str(), "w"), BIO_free);
		return certBio && keyBio && PEM_write_bio_X509(certBio.get(), cert.get()) == 1 &&
			   PEM_write_bio_PrivateKey(keyBio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1;
	};
	const fs::path cert1 = root / "pair1.pem";
	const fs::path key1 = root / "pair1-key.pem";
	const fs::path cert2 = root / "pair2.pem";
	const fs::path key2 = root / "pair2-key.pem";
	REQUIRE(writeKeyPair(cert1, key1, "pair-1"));
	REQUIRE(writeKeyPair(cert2, key2, "pair-2"));
	REQUIRE_NOTHROW(TlsConfig::validateKeyPair(cert1.string(), key1.string()));
	REQUIRE_THROWS_AS(TlsConfig::validateKeyPair(cert1.string(), key2.string()), std::runtime_error);
	REQUIRE_THROWS_AS(TlsConfig::validateKeyPair((root / "missing-cert.pem").string(), key1.string()), std::runtime_error);
	REQUIRE_THROWS_AS(TlsConfig::validateKeyPair(cert1.string(), (root / "missing-key.pem").string()), std::runtime_error);

	const auto cipherConf = TlsConfig::cipherConf();
	REQUIRE(std::find(cipherConf.begin(), cipherConf.end(),
					  std::make_pair(std::string("MinProtocol"), std::string("TLSv1.2"))) != cipherConf.end());
	const auto serverConf = TlsConfig::serverConf("/tmp/ca.pem");
	REQUIRE(std::find(serverConf.begin(), serverConf.end(),
					  std::make_pair(std::string("VerifyCAFile"), std::string("/tmp/ca.pem"))) != serverConf.end());
	REQUIRE(std::find(serverConf.begin(), serverConf.end(),
					  std::make_pair(std::string("VerifyMode"), std::string("require"))) != serverConf.end());
	const auto plainConf = TlsConfig::serverConf("");
	REQUIRE(std::find(plainConf.begin(), plainConf.end(),
					  std::make_pair(std::string("VerifyMode"), std::string("require"))) == plainConf.end());

	const auto serverPolicy = TlsConfig::serverPolicy(cert1.string(), key1.string(), single.string());
	REQUIRE(serverPolicy->getCertPath() == cert1.string());
	REQUIRE(serverPolicy->getKeyPath() == key1.string());
	REQUIRE(serverPolicy->getCaPath() == single.string());
	REQUIRE(serverPolicy->getValidate());
	REQUIRE_FALSE(TlsConfig::serverPolicy(cert1.string(), key1.string(), "")->getValidate());
	const auto verifyPolicy = TlsConfig::clientPolicy(true, "engine.example", "", cert1.string(), key1.string());
	REQUIRE(verifyPolicy->getValidate());
	REQUIRE(verifyPolicy->getUseSystemCertStore());
	REQUIRE(verifyPolicy->getHostname() == "engine.example");
	REQUIRE(verifyPolicy->getCertPath() == cert1.string());
	REQUIRE(verifyPolicy->getKeyPath() == key1.string());
	const auto insecurePolicy = TlsConfig::clientPolicy(false, "engine.example", "/tmp/ca.pem");
	REQUIRE_FALSE(insecurePolicy->getValidate());
	REQUIRE(insecurePolicy->getCaPath().empty());
}

TEST_CASE("TlsConfig resolves outbound client certificates from config", "[TlsConfig]")
{
	const std::string configCert = "/tmp/config-cert.pem";
	const std::string configKey = "/tmp/config-key.pem";
	std::string resolvedCert, resolvedKey;
	TlsConfig::resolveClientCertificate("", "", resolvedCert, resolvedKey);
	REQUIRE(resolvedCert.empty());
	REQUIRE(resolvedKey.empty());

	TlsConfig::resolveClientCertificate(configCert, configKey, resolvedCert, resolvedKey);
	REQUIRE(resolvedCert == configCert);
	REQUIRE(resolvedKey == configKey);

	REQUIRE_THROWS_AS(TlsConfig::resolveClientCertificate(configCert, "", resolvedCert, resolvedKey), std::invalid_argument);
	REQUIRE_THROWS_AS(TlsConfig::resolveClientCertificate("", configKey, resolvedCert, resolvedKey), std::invalid_argument);
}

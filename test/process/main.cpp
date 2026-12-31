#define CATCH_CONFIG_MAIN // This tells Catch to provide a main() - only do this in one cpp file
#include "../../src/daemon/Configuration.h"
#include "../../src/daemon/DaemonContext.h"
#include "../../src/daemon/application/Application.h"
#include "../../src/daemon/process/DockerApiProcess.h"
#include "../../src/daemon/process/ForkExec.h"
#include "../../src/daemon/process/ShellScriptLaunch.h"
#include "../../src/daemon/process/StdoutPump.h"
#include "../../src/daemon/rest/event/EventDispatcher.h"
#include "../../src/daemon/rest/http/FileUpload.h"
#include "../../src/daemon/rest/http/HttpRequest.h"
#include "../../src/daemon/rest/http/drogon/WsController.h"
#include "../../src/daemon/security/AccessTokenStore.h"
#include <catch.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace
{
	std::atomic<int> g_alarmDeliveries{0};
	int g_signalWriteFd = -1;

	// No SA_RESTART: the read fails with EINTR; first delivery releases the drain (write and close are async-signal-safe).
	extern "C" void alarmSignalHandler(int)
	{
		if (g_alarmDeliveries.fetch_add(1) == 0 && g_signalWriteFd >= 0)
		{
			const char byte = 'x';
			// best effort; close still gives EOF
			::write(g_signalWriteFd, &byte, 1);
			::close(g_signalWriteFd);
			g_signalWriteFd = -1;
		}
	}
}

// The drain must retry after EINTR: a repeating timer interrupts a blocking read; with the retry acceptedBytes == 1, without it 0.
TEST_CASE("StdoutPump stop drains through an EINTR interruption", "[process]")
{
	int pipeFds[2];
	REQUIRE(::pipe(pipeFds) == 0);
	// Blocking read end: the drain blocks and the interrupt is deterministic.

	char diskTemplate[] = "/tmp/appmesh-eintr-test-XXXXXX";
	const int diskFd = ::mkstemp(diskTemplate);
	REQUIRE(diskFd >= 0);
	::unlink(diskTemplate);

	struct sigaction installed{};
	installed.sa_handler = alarmSignalHandler;
	sigemptyset(&installed.sa_mask);
	installed.sa_flags = 0;
	struct sigaction previous;
	REQUIRE(::sigaction(SIGALRM, &installed, &previous) == 0);

	g_alarmDeliveries = 0;
	g_signalWriteFd = pipeFds[1];
	struct itimerval timer{};
	// interval keeps interrupting retries; value fires while blocked in read()
	timer.it_interval.tv_usec = 300 * 1000;
	timer.it_value.tv_usec = 300 * 1000;
	REQUIRE(::setitimer(ITIMER_REAL, &timer, nullptr) == 0);

	auto diskMutex = std::make_shared<std::mutex>();
	auto pump = std::make_shared<StdoutPump>("eintr-test", pipeFds[0], diskFd, diskMutex);
	pump->stop();

	struct itimerval off{};
	::setitimer(ITIMER_REAL, &off, nullptr);
	::sigaction(SIGALRM, &previous, nullptr);
	g_signalWriteFd = -1;
	::close(diskFd);

	REQUIRE(g_alarmDeliveries.load() >= 1);
	REQUIRE(pump->acceptedBytes() == 1);
}

// Concurrent-run loss signature: bytes written right after activation and much later through the same pipe must all arrive, and EOF reached on writer close.
TEST_CASE("StdoutPump poller captures early and late bytes through EOF", "[process]")
{
	int pipeFds[2];
	REQUIRE(::pipe(pipeFds) == 0);
	const int flags = ::fcntl(pipeFds[0], F_GETFL, 0);
	// O_NONBLOCK, as the daemon creates it
	REQUIRE(::fcntl(pipeFds[0], F_SETFL, flags | O_NONBLOCK) == 0);

	char diskTemplate[] = "/tmp/appmesh-poller-test-XXXXXX";
	const int diskFd = ::mkstemp(diskTemplate);
	REQUIRE(diskFd >= 0);
	::unlink(diskTemplate);

	const std::string early = "PROBE\n";
	const std::string late = "hi-late\n";
	auto diskMutex = std::make_shared<std::mutex>();
	auto pump = std::make_shared<StdoutPump>("poller-test", pipeFds[0], diskFd, diskMutex);
	pump->activate();

	REQUIRE(::write(pipeFds[1], early.data(), early.size()) == static_cast<ssize_t>(early.size()));
	// several poll cycles
	std::this_thread::sleep_for(std::chrono::milliseconds(300));
	REQUIRE(::write(pipeFds[1], late.data(), late.size()) == static_cast<ssize_t>(late.size()));
	::close(pipeFds[1]);

	// The poller processes EOF on writer close; the daemon's teardown waits for it, and so does this test.
	const std::string expected = early + late;
	for (int i = 0; i < 100 && pump->acceptedBytes() < static_cast<long>(expected.size()); ++i)
		std::this_thread::sleep_for(std::chrono::milliseconds(20));
	pump->stop();

	REQUIRE(pump->acceptedBytes() == static_cast<long>(expected.size()));
	std::string disk(expected.size(), '\0');
	REQUIRE(::pread(diskFd, disk.data(), disk.size(), 0) == static_cast<ssize_t>(expected.size()));
	REQUIRE(disk == expected);
	::close(diskFd);
}

// Lost-stop-race regression: a pump destroyed while registered (writer open, no EOF) must detach cleanly and the poller keep serving later pumps - no closed fd spinning the poll set.
TEST_CASE("poller survives a pump destroyed while registered", "[process]")
{
	auto diskMutex = std::make_shared<std::mutex>();

	int pipeFds[2];
	REQUIRE(::pipe(pipeFds) == 0);
	const int flags = ::fcntl(pipeFds[0], F_GETFL, 0);
	REQUIRE(::fcntl(pipeFds[0], F_SETFL, flags | O_NONBLOCK) == 0);
	{
		char diskTemplate[] = "/tmp/appmesh-poller-drop-test-XXXXXX";
		const int diskFd = ::mkstemp(diskTemplate);
		REQUIRE(diskFd >= 0);
		::unlink(diskTemplate);
		auto pump = std::make_shared<StdoutPump>("drop-test", pipeFds[0], diskFd, diskMutex);
		pump->activate();
		// No stop(), no EOF: destroy while the poller holds the registration.
		pump.reset();
		::close(diskFd);
	}

	// One full poll cycle: the poller observes the closed fd (POLLNVAL) and drops the retired pump before the next pump allocates fresh fds.
	std::this_thread::sleep_for(std::chrono::milliseconds(400));

	REQUIRE(::close(pipeFds[1]) == 0);

	int pipe2[2];
	REQUIRE(::pipe(pipe2) == 0);
	const int flags2 = ::fcntl(pipe2[0], F_GETFL, 0);
	REQUIRE(::fcntl(pipe2[0], F_SETFL, flags2 | O_NONBLOCK) == 0);
	char diskTemplate2[] = "/tmp/appmesh-poller-after-test-XXXXXX";
	const int disk2 = ::mkstemp(diskTemplate2);
	REQUIRE(disk2 >= 0);
	::unlink(diskTemplate2);
	auto pump2 = std::make_shared<StdoutPump>("after-drop", pipe2[0], disk2, diskMutex);
	pump2->activate();
	const std::string payload = "still-alive\n";
	REQUIRE(::write(pipe2[1], payload.data(), payload.size()) == static_cast<ssize_t>(payload.size()));
	::close(pipe2[1]);
	for (int i = 0; i < 100 && pump2->acceptedBytes() < static_cast<long>(payload.size()); ++i)
		std::this_thread::sleep_for(std::chrono::milliseconds(20));
	pump2->stop();
	REQUIRE(pump2->acceptedBytes() == static_cast<long>(payload.size()));
	::close(disk2);
}

namespace
{
	int waitExit(pid_t pid)
	{
		int status = 0;
		REQUIRE(::waitpid(pid, &status, 0) == pid);
		return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}

	ForkExecRequest shellRequest(const std::string &script)
	{
		ForkExecRequest request;
		request.executable = "/bin/sh";
		request.argv = {"/bin/sh", "-c", script};
		request.environment = {"PATH=/usr/bin:/bin"};
		return request;
	}
}

TEST_CASE("forkExec execs with the requested argv, environment, directory and process group", "[process]")
{
	// The test's own environment stands in for anything that could leak past the explicit environment.
	::setenv("APPMESH_TEST_CANARY", "leak", 1);
	auto request = shellRequest("test \"$1\" = hello && test -z \"$APPMESH_TEST_CANARY\" && test \"$FOO\" = bar"
								" && test \"$(pwd -P)\" = \"$(cd /tmp && pwd -P)\""
								" && test \"$(ps -o pgid= -p $$ | tr -d ' ')\" = \"$$\" && exit 7");
	request.argv.push_back("sh");
	request.argv.push_back("hello");
	request.environment.push_back("FOO=bar");
	request.workingDirectory = "/tmp";
	const auto result = forkExec(request);
	REQUIRE(result.pid > 0);
	REQUIRE(waitExit(result.pid) == 7);
}

TEST_CASE("forkExec hands the child nothing beyond stdin, stdout and stderr", "[process]")
{
	// Many open descriptors in the parent; none may reach the child.
	std::vector<int> held;
	for (int i = 0; i < 50; ++i)
	{
		int fds[2];
		REQUIRE(::pipe(fds) == 0);
		held.push_back(fds[0]);
		held.push_back(fds[1]);
	}
	char outTemplate[] = "/tmp/appmesh-forkexec-XXXXXX";
	const int outFd = ::mkstemp(outTemplate);
	REQUIRE(outFd >= 0);
	auto request = shellRequest("echo /dev/fd/*");
	request.stdoutFd = outFd;
	request.stderrFd = outFd;
	const auto result = forkExec(request);
	REQUIRE(result.pid > 0);
	REQUIRE(waitExit(result.pid) == 0);
	for (int fd : held)
		::close(fd);
	std::string output(4096, '\0');
	const ssize_t n = ::pread(outFd, output.data(), output.size(), 0);
	::close(outFd);
	::unlink(outTemplate);
	REQUIRE(n > 0);
	output.resize(static_cast<std::size_t>(n));
	// Every token is /dev/fd/N; the shell's own glob scan holds /dev/fd as descriptor 3, so nothing above 3 may appear.
	REQUIRE(output.rfind("/dev/fd/0 /dev/fd/1 /dev/fd/2", 0) == 0);
	int highest = -1;
	for (std::size_t pos = output.find("/dev/fd/"); pos != std::string::npos; pos = output.find("/dev/fd/", pos + 8))
		highest = std::max(highest, std::atoi(output.c_str() + pos + 8));
	REQUIRE(highest <= 3);
}

TEST_CASE("forkExec reports a failed step synchronously, before any run exists", "[process]")
{
	auto missing = shellRequest("exit 0");
	missing.executable = "/nonexistent/program";
	missing.argv[0] = "/nonexistent/program";
	auto result = forkExec(missing);
	REQUIRE(result.pid < 0);
	REQUIRE(result.error == ENOENT);
	REQUIRE(std::string(result.stage) == "execve");

	auto badDir = shellRequest("exit 0");
	badDir.workingDirectory = "/nonexistent/dir";
	result = forkExec(badDir);
	REQUIRE(result.pid < 0);
	REQUIRE(result.error == ENOENT);
	REQUIRE(std::string(result.stage) == "chdir");

	auto badCgroup = shellRequest("exit 0");
	badCgroup.cgroupProcsFiles = {"/nonexistent/cgroup.procs"};
	result = forkExec(badCgroup);
	REQUIRE(result.pid < 0);
	REQUIRE(std::string(result.stage) == "cgroup");

	if (::geteuid() != 0)
	{
		// A non-root parent cannot take another identity; root can (and does).
		auto other = shellRequest("exit 0");
		other.uid = 1;
		other.gid = 1;
		result = forkExec(other);
		REQUIRE(result.pid < 0);
		REQUIRE(result.error == EPERM);
		REQUIRE(std::string(result.stage) == "setgid");
	}
	// Switching to the identity the parent already has is permitted everywhere.
	auto self = shellRequest("exit 0");
	self.uid = ::geteuid();
	self.gid = ::getegid();
	result = forkExec(self);
	REQUIRE(result.pid > 0);
	REQUIRE(waitExit(result.pid) == 0);
}

#if !defined(_WIN32)
// Overwrite publishes a fresh inode: the replaced attributes must survive and the payload must hit disk before the rename.
TEST_CASE("FileUploadInfo overwrite commit", "[rest][security]")
{
	namespace fs = std::filesystem;
	const std::string jail = "/tmp/appmesh_upload_commit_jail";
	const std::string dest = jail + "/tmp/dest.txt";
	std::error_code ec;
	fs::remove_all(jail, ec);
	REQUIRE(Utility::createDirectory(jail + "/tmp"));
	auto statMode = [&dest](struct stat &st) { REQUIRE(::stat(dest.c_str(), &st) == 0); };

	SECTION("overwrite replays the replaced file's mode and owner")
	{
		{
			std::ofstream f(dest, std::ios::binary | std::ios::trunc);
			f << "OLD";
		}
		REQUIRE(::chmod(dest.c_str(), 0640) == 0);
		struct stat before{};
		statMode(before);

		// no attribute headers: the original attributes win
		HttpHeaderMap headers;
		FileUploadInfo upload(dest, dest + ".part", headers, true, jail, "");
		REQUIRE(upload.m_file.is_open());
		upload.m_file.write("NEW!", 4);
		REQUIRE(upload.m_file.good());
		REQUIRE(upload.commit() == FileUploadInfo::CommitResult::Committed);

		struct stat after{};
		statMode(after);
		// replayed, not the temp default 0644
		REQUIRE((after.st_mode & 07777) == 0640);
		REQUIRE(after.st_uid == before.st_uid);
		REQUIRE(after.st_gid == before.st_gid);
		std::ifstream in(dest, std::ios::binary);
		std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
		REQUIRE(content == "NEW!");
		REQUIRE_FALSE(fs::exists(dest + ".part", ec));
	}

	SECTION("explicit client attribute headers beat the replay")
	{
		{
			std::ofstream f(dest, std::ios::binary | std::ios::trunc);
			f << "OLD";
		}
		REQUIRE(::chmod(dest.c_str(), 0600) == 0);
		HttpHeaderMap headers;
		// 416 = 0640 decimal, as fileAttributeHeaders sends it
		headers.emplace(HTTP_HEADER_KEY_file_mode, "416");
		FileUploadInfo upload(dest, dest + ".part", headers, true, jail, "");
		upload.m_file.write("NEW", 3);
		REQUIRE(upload.commit() == FileUploadInfo::CommitResult::Committed);
		// explicit headers apply after the commit, on the still-open fd
		Utility::applyFilePermission(dest, headers, upload.fd());

		struct stat after{};
		statMode(after);
		REQUIRE((after.st_mode & 07777) == 0640);
	}

	SECTION("a fresh (non-overwrite) commit keeps the temp default mode")
	{
		HttpHeaderMap headers;
		FileUploadInfo upload(dest, dest + ".part", headers, false, jail, "");
		upload.m_file.write("FRESH", 5);
		REQUIRE(upload.commit() == FileUploadInfo::CommitResult::Committed);
		struct stat after{};
		statMode(after);
		REQUIRE((after.st_mode & 07777) == 0644);
	}

	SECTION("invalid X-File-Mode keeps the 0644 share default and preserved overwrite mode")
	{
		REQUIRE(Utility::createDirectory(jail + "/share"));
		const std::string shareDest = jail + "/share/invalid_mode.txt";
		HttpHeaderMap headers;
		headers.emplace(HTTP_HEADER_KEY_file_mode, "755");
		const mode_t prevUmask = ::umask(0077);
		FileUploadInfo upload(shareDest, FileUploadInfo::makeTempPath(shareDest), headers, false, jail, "");
		::umask(prevUmask);
		REQUIRE(upload.m_file.is_open());
		upload.m_file.write("SHARE", 5);
		REQUIRE(upload.commit() == FileUploadInfo::CommitResult::Committed);
		Utility::applyFilePermission(shareDest, headers, upload.fd());
		struct stat after{};
		REQUIRE(::stat(shareDest.c_str(), &after) == 0);
		REQUIRE((after.st_mode & 07777) == 0644);

		{
			std::ofstream f(dest, std::ios::binary | std::ios::trunc);
			f << "OLD";
		}
		REQUIRE(::chmod(dest.c_str(), 0640) == 0);
		FileUploadInfo overwriteUpload(dest, FileUploadInfo::makeTempPath(dest), headers, true, jail, "");
		REQUIRE(overwriteUpload.m_file.is_open());
		overwriteUpload.m_file.write("NEW", 3);
		REQUIRE(overwriteUpload.commit() == FileUploadInfo::CommitResult::Committed);
		Utility::applyFilePermission(dest, headers, overwriteUpload.fd());
		statMode(after);
		REQUIRE((after.st_mode & 07777) == 0640);
	}

	SECTION("255-byte filename commits using sibling temp path")
	{
		const std::string longDest = jail + "/tmp/" + std::string(255, 'a');
		REQUIRE(FileUploadInfo::isPathLengthValid(longDest));
		REQUIRE_FALSE(FileUploadInfo::isPathLengthValid(jail + "/tmp/" + std::string(256, 'a')));
		const std::string tempPath = FileUploadInfo::makeTempPath(longDest);
		REQUIRE(fs::path(tempPath).parent_path() == fs::path(longDest).parent_path());
		REQUIRE(fs::path(tempPath).filename().string().size() <= 255);
		HttpHeaderMap headers;
		FileUploadInfo upload(longDest, tempPath, headers, false, jail, "");
		REQUIRE(upload.m_file.is_open());
		upload.m_file.write("OK", 2);
		REQUIRE(upload.commit() == FileUploadInfo::CommitResult::Committed);
		REQUIRE(fs::exists(longDest, ec));
		REQUIRE_FALSE(fs::exists(tempPath, ec));
	}

	fs::remove_all(jail, ec);
}
#endif

#if !defined(_WIN32)
// Container ownership must carry the node: nodes sharing one Docker engine are otherwise indistinguishable (mutual delete/adopt/sweep of same-named apps).
TEST_CASE("Docker container naming carries the node identity", "[docker]")
{
	REQUIRE_FALSE(dockerNodeIdentity().empty());
	REQUIRE(DockerApiProcess::namespacedContainerName("demo") == "appmesh-" + dockerNodeIdentity() + "-demo");
}

TEST_CASE("Docker HostSecurityPolicy flags host-facing container settings", "[docker][security]")
{
	const auto hasFinding = [](const std::vector<std::string> &findings, const std::string &needle)
	{
		return std::any_of(findings.begin(), findings.end(),
						   [&needle](const std::string &item) { return item.find(needle) != std::string::npos; });
	};

	SECTION("host path binds are denied by default while named volumes stay allowed")
	{
		Json::Value body;
		body["HostConfig"]["Binds"][0] = "/etc:/hostetc:rw";
		body["HostConfig"]["Binds"][1] = "/opt/appmesh-docker/work:/work:rw";
		body["HostConfig"]["Binds"][2] = "data:/data";
		const auto findings = dockerHostSecurityFindings(body);
		REQUIRE(hasFinding(findings, "bind of host path </etc>"));
		REQUIRE(hasFinding(findings, "bind of host path </opt/appmesh-docker/work>"));
		REQUIRE_FALSE(hasFinding(findings, "data"));
	}

	SECTION("workspace binds are resolved and confined to the application workspace")
	{
		const auto jail = std::filesystem::temp_directory_path() / ("appmesh-bind-root-" + Utility::shortID());
		std::error_code ec;
		const auto workspace = jail / "workspace";
		std::filesystem::create_directories(workspace / "data", ec);
		REQUIRE_FALSE(ec);
		std::filesystem::create_symlink("/etc", workspace / "escape", ec);
		REQUIRE_FALSE(ec);
		Json::Value body;
		body["HostConfig"]["Binds"][0] = "./data:/data:rw";
		body["HostConfig"]["Binds"][1] = (workspace / "data").string() + ":/data2:rw";
		body["HostConfig"]["Binds"][2] = "/etc:/hostetc:rw";
		body["HostConfig"]["Binds"][3] = "data:/data3";
		body["HostConfig"]["Binds"][4] = "./escape:/host:rw";
		body["HostConfig"]["Binds"][5] = "../outside:/out:rw";
		const auto findings = dockerHostSecurityFindings(body, workspace.string());
		const auto resolvedData = std::filesystem::weakly_canonical(workspace / "data").string();
		REQUIRE(body["HostConfig"]["Binds"][0].asString() == resolvedData + ":/data:rw");
		REQUIRE(body["HostConfig"]["Binds"][1].asString() == resolvedData + ":/data2:rw");
		REQUIRE(body["HostConfig"]["Binds"][2].asString() == "/etc:/hostetc:rw");
		REQUIRE(body["HostConfig"]["Binds"][3].asString() == "data:/data3");
		REQUIRE(body["HostConfig"]["Binds"][4].asString() == "./escape:/host:rw");
		REQUIRE(body["HostConfig"]["Binds"][5].asString() == "../outside:/out:rw");
		REQUIRE(findings.size() == 3);
		REQUIRE(hasFinding(findings, "bind of host path </etc>"));
		REQUIRE(hasFinding(findings, "bind of host path <./escape>"));
		REQUIRE(hasFinding(findings, "bind of host path <../outside>"));
		std::filesystem::remove_all(jail, ec);
	}

	SECTION("workspace binds are rewritten to the host work directory path")
	{
		Json::Value body;
		body["HostConfig"]["Binds"][0] = "./data:/data:rw";
		body["HostConfig"]["Binds"][1] = "/opt/appmesh/work/workspaces/abc/app/data:/data2:rw";
		body["HostConfig"]["Binds"][2] = "/etc:/hostetc:rw";
		const auto findings =
			dockerHostSecurityFindings(body, "/opt/appmesh/work/workspaces/abc/app", "/srv/appmesh/work/workspaces/abc/app");
		REQUIRE(findings.size() == 1);
		REQUIRE(hasFinding(findings, "bind of host path </etc>"));
		REQUIRE(body["HostConfig"]["Binds"][0].asString() == "/srv/appmesh/work/workspaces/abc/app/data:/data:rw");
		REQUIRE(body["HostConfig"]["Binds"][1].asString() == "/srv/appmesh/work/workspaces/abc/app/data:/data2:rw");
	}

	SECTION("mounts follow the same workspace rules")
	{
		const auto jail = std::filesystem::temp_directory_path() / ("appmesh-mount-root-" + Utility::shortID());
		std::error_code ec;
		const auto workspace = jail / "workspace";
		std::filesystem::create_directories(workspace / "data", ec);
		REQUIRE_FALSE(ec);
		Json::Value body;
		body["HostConfig"]["Mounts"][0]["Type"] = "bind";
		body["HostConfig"]["Mounts"][0]["Source"] = "./data";
		body["HostConfig"]["Mounts"][1]["Type"] = "bind";
		body["HostConfig"]["Mounts"][1]["Source"] = "/etc";
		body["HostConfig"]["Mounts"][2]["Type"] = "volume";
		body["HostConfig"]["Mounts"][2]["Source"] = "vol";
		body["HostConfig"]["Mounts"][3]["Type"] = "tmpfs";
		const auto findings = dockerHostSecurityFindings(body, workspace.string());
		REQUIRE(body["HostConfig"]["Mounts"][0]["Source"].asString() ==
				std::filesystem::weakly_canonical(workspace / "data").string());
		REQUIRE(findings.size() == 1);
		REQUIRE(hasFinding(findings, "mount of host path </etc>"));
		std::filesystem::remove_all(jail, ec);
	}

	SECTION("an empty workspace root rejects every host path bind")
	{
		Json::Value body;
		body["HostConfig"]["Binds"][0] = "/srv/data:/data:rw";
		body["HostConfig"]["Binds"][1] = "./data:/data2:rw";
		const auto findings = dockerHostSecurityFindings(body, "");
		REQUIRE(findings.size() == 2);
	}

	SECTION("non-canonical and duplicate Docker field names cannot bypass the policy")
	{
		Json::Value lowercase;
		lowercase["hostconfig"]["privileged"] = true;
		lowercase["hostconfig"]["binds"][0] = "/etc:/hostetc:rw";
		const auto lowercaseFindings = dockerHostSecurityFindings(lowercase);
		REQUIRE(hasFinding(lowercaseFindings, "privileged container"));
		REQUIRE(hasFinding(lowercaseFindings, "bind of host path </etc>"));

		Json::Value duplicate;
		duplicate["HostConfig"]["Privileged"] = false;
		duplicate["hostconfig"]["Privileged"] = true;
		const auto duplicateFindings = dockerHostSecurityFindings(duplicate);
		REQUIRE(hasFinding(duplicateFindings, "duplicate field <hostconfig>"));
	}

	SECTION("volume driver config cannot bind a host path through a volume mount")
	{
		Json::Value body;
		body["HostConfig"]["mounts"][0]["type"] = "volume";
		body["HostConfig"]["mounts"][0]["target"] = "/host";
		body["HostConfig"]["mounts"][0]["volumeoptions"]["driverconfig"]["name"] = "local";
		body["HostConfig"]["mounts"][0]["volumeoptions"]["driverconfig"]["options"]["type"] = "none";
		body["HostConfig"]["mounts"][0]["volumeoptions"]["driverconfig"]["options"]["device"] = "/etc";
		body["HostConfig"]["mounts"][0]["volumeoptions"]["driverconfig"]["options"]["o"] = "bind";
		const auto findings = dockerHostSecurityFindings(body);
		REQUIRE(hasFinding(findings, "VolumeOptions.DriverConfig"));
	}

	SECTION("additional host-facing Docker options are rejected")
	{
		Json::Value body;
		body["HostConfig"]["UsernsMode"] = "host";
		body["HostConfig"]["DeviceRequests"][0]["Driver"] = "nvidia";
		body["HostConfig"]["MaskedPaths"] = Json::Value(Json::arrayValue);
		body["HostConfig"]["ReadonlyPaths"] = Json::Value(Json::arrayValue);
		body["HostConfig"]["Sysctls"]["net.ipv4.ip_forward"] = "1";
		body["HostConfig"]["Runtime"] = "kata";
		body["HostConfig"]["VolumeDriver"] = "local";
		body["HostConfig"]["GroupAdd"][0] = "0";
		body["HostConfig"]["ContainerIDFile"] = "/tmp/id";
		body["HostConfig"]["CgroupParent"] = "/system.slice";
		const auto findings = dockerHostSecurityFindings(body);
		for (const auto *needle :
			 {"userns=host", "DeviceRequests", "MaskedPaths", "ReadonlyPaths", "Sysctls", "custom runtime <kata>",
			  "custom volume driver <local>", "GroupAdd", "ContainerIDFile", "custom cgroup"})
			REQUIRE(hasFinding(findings, needle));
	}

	SECTION("dangling symlinks are rejected")
	{
		const auto jail = std::filesystem::temp_directory_path() / ("appmesh-dangling-root-" + Utility::shortID());
		std::error_code ec;
		const auto workspace = jail / "workspace";
		std::filesystem::create_directories(workspace, ec);
		REQUIRE_FALSE(ec);
		std::filesystem::create_symlink("/definitely/not/a/real/host/path", workspace / "dangling", ec);
		REQUIRE_FALSE(ec);
		Json::Value body;
		body["HostConfig"]["Binds"][0] = "./dangling:/host:rw";
		const auto findings = dockerHostSecurityFindings(body, workspace.string());
		REQUIRE(findings.size() == 1);
		REQUIRE(hasFinding(findings, "bind of host path <./dangling>"));
		std::filesystem::remove_all(jail, ec);
	}

	SECTION("shared namespaces and host-facing options are rejected")
	{
		Json::Value body;
		body["HostConfig"]["PidMode"] = "container:abc";
		body["HostConfig"]["IpcMode"] = "shareable";
		body["HostConfig"]["NetworkMode"] = "container:abc";
		body["HostConfig"]["UTSMode"] = "host";
		body["HostConfig"]["CgroupnsMode"] = "host";
		body["HostConfig"]["Privileged"] = true;
		body["HostConfig"]["PublishAllPorts"] = true;
		body["HostConfig"]["DeviceCgroupRules"][0] = "c 1:3 rwm";
		body["HostConfig"]["CapAdd"][0] = "NET_ADMIN";
		body["HostConfig"]["SecurityOpt"][0] = "seccomp=unconfined";
		body["HostConfig"]["Devices"][0]["PathOnHost"] = "/dev/sda";
		body["HostConfig"]["VolumesFrom"][0] = "ecs1";
		const auto findings = dockerHostSecurityFindings(body);
		REQUIRE(hasFinding(findings, "pid=container:abc"));
		REQUIRE(hasFinding(findings, "ipc=shareable"));
		REQUIRE(hasFinding(findings, "network=container:abc"));
		REQUIRE(hasFinding(findings, "uts=host"));
		REQUIRE(hasFinding(findings, "cgroupns=host"));
		REQUIRE(hasFinding(findings, "privileged container"));
		REQUIRE(hasFinding(findings, "PublishAllPorts"));
		REQUIRE(hasFinding(findings, "DeviceCgroupRules"));
		REQUIRE(hasFinding(findings, "CapAdd NET_ADMIN"));
		REQUIRE(hasFinding(findings, "security opt <seccomp=unconfined>"));
		REQUIRE(hasFinding(findings, "host device mapping"));
		REQUIRE(hasFinding(findings, "volumes-from"));
	}

	SECTION("host network and private namespace spellings")
	{
		Json::Value body;
		body["HostConfig"]["NetworkMode"] = "host";
		body["HostConfig"]["IpcMode"] = "private";
		body["HostConfig"]["UTSMode"] = "private";
		const auto findings = dockerHostSecurityFindings(body);
		REQUIRE(findings.size() == 1);
		REQUIRE(hasFinding(findings, "network=host"));
	}

	SECTION("HostConfig keys with the wrong JSON type are rejected")
	{
		Json::Value body;
		body["HostConfig"]["CapAdd"] = "SYS_ADMIN";
		body["HostConfig"]["Privileged"] = "true";
		body["HostConfig"]["PublishAllPorts"] = "true";
		body["HostConfig"]["SecurityOpt"] = "seccomp=unconfined";
		body["HostConfig"]["Devices"] = "hostdev";
		body["HostConfig"]["DeviceCgroupRules"] = "c 0:0 rwm";
		body["HostConfig"]["DeviceRequests"] = "gpu";
		body["HostConfig"]["GroupAdd"] = "0";
		body["HostConfig"]["VolumesFrom"] = "ecs1";
		body["HostConfig"]["Binds"] = "/etc:/hostetc:rw";
		body["HostConfig"]["Mounts"] = "data";
		body["HostConfig"]["Sysctls"] = "net.ipv4.ip_forward=1";
		body["HostConfig"]["NetworkMode"] = 1;
		const auto findings = dockerHostSecurityFindings(body);
		for (const auto *needle :
			 {"CapAdd must be a JSON array", "Privileged must be a JSON boolean",
			  "PublishAllPorts must be a JSON boolean", "SecurityOpt must be a JSON array",
			  "Devices must be a JSON array", "DeviceCgroupRules must be a JSON array",
			  "DeviceRequests must be a JSON array", "GroupAdd must be a JSON array",
			  "VolumesFrom must be a JSON array", "Binds must be a JSON array",
			  "Mounts must be a JSON array", "Sysctls must be a JSON object",
			  "NetworkMode must be a JSON string"})
			REQUIRE(hasFinding(findings, needle));
	}

	SECTION("port bindings require an explicit host port")
	{
		Json::Value body;
		body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostIp"] = "0.0.0.0";
		body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostPort"] = "0";
		body["HostConfig"]["PortBindings"]["81/tcp"][0]["HostPort"] = "";
		body["HostConfig"]["PortBindings"]["82/tcp"][0]["HostPort"] = 8080;
		body["HostConfig"]["PortBindings"]["83/tcp"] = "8080";
		body["HostConfig"]["PortBindings"]["84/tcp"][0]["HostPort"] = "70000";
		body["HostConfig"]["PortBindings"]["85/tcp"][0]["HostIp"] = "127.0.0.1";
		const auto findings = dockerHostSecurityFindings(body);
		for (const auto *needle : {"80/tcp", "81/tcp", "82/tcp", "83/tcp", "84/tcp", "85/tcp"})
			REQUIRE(hasFinding(findings, needle));
		REQUIRE(findings.size() == 6);
	}

	SECTION("explicit host port bindings remain allowed")
	{
		Json::Value body;
		body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostIp"] = "0.0.0.0";
		body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostPort"] = "8080";
		body["HostConfig"]["PortBindings"]["53/udp"][0]["HostIp"] = "127.0.0.1";
		body["HostConfig"]["PortBindings"]["53/udp"][0]["HostPort"] = "5353";
		const auto findings = dockerHostSecurityFindings(body);
		REQUIRE(findings.empty());
	}

	SECTION("well-typed CapAdd arrays and allowed fields keep their findings")
	{
		Json::Value body;
		body["HostConfig"]["CapAdd"][0] = "SYS_ADMIN";
		body["HostConfig"]["SecurityOpt"][0] = "label:disable";
		body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostPort"] = "8080";
		const auto findings = dockerHostSecurityFindings(body);
		REQUIRE(hasFinding(findings, "CapAdd SYS_ADMIN"));
		REQUIRE(hasFinding(findings, "security opt <label:disable>"));
		REQUIRE(findings.size() == 2);
	}
}

// Shell mode's generated script travels inside the command, never as a host bind a sibling dockerd cannot resolve.
TEST_CASE("inlineShellScriptCmd inlines the shell-mode script bind", "[docker]")
{
	namespace fs = std::filesystem;
	const auto jail = fs::temp_directory_path() / "appmesh_inline_shell";
	std::error_code ec;
	fs::remove_all(jail, ec);
	fs::create_directories(jail);
	const auto scriptPath = (jail / "appmesh.demo.x1.sh").string();
	const std::string scriptBody = "#!/bin/bash\nset -e\ncd /tmp\necho hi\n";
	{
		std::ofstream out(scriptPath, std::ios::binary);
		out << scriptBody;
	}

	SECTION("bash <script> plus the same-path bind is inlined as bash -c")
	{
		Json::Value body;
		body["Cmd"][0] = "bash";
		body["Cmd"][1] = scriptPath;
		body["HostConfig"]["Binds"][0] = scriptPath + ":" + scriptPath + ":ro";
		body["HostConfig"]["Binds"][1] = "vol:/data";

		inlineShellScriptCmd(body);

		REQUIRE(body["Cmd"].size() == 3);
		REQUIRE(body["Cmd"][0].asString() == "bash");
		REQUIRE(body["Cmd"][1].asString() == "-c");
		// multi-line content, no re-escaping; the generated cd header is tolerant so a generic image without the daemon path still boots
		REQUIRE(body["Cmd"][2].asString() ==
				"#!/bin/bash\nset -e\ncd \"/tmp\" 2>/dev/null || echo 'App Mesh: working dir </tmp> not present in this "
				"container, using the image default' >&2\necho hi\n");
		REQUIRE(body["HostConfig"]["Binds"].size() == 1);
		REQUIRE(body["HostConfig"]["Binds"][0].asString() == "vol:/data");
	}

	SECTION("a user cd line outside the generated header stays untouched")
	{
		const std::string userScript = "#!/bin/bash\nset -e\ncd /opt\ncd /tmp\necho hi\n";
		{
			std::ofstream out(scriptPath, std::ios::binary);
			out << userScript;
		}
		Json::Value body;
		body["Cmd"][0] = "bash";
		body["Cmd"][1] = scriptPath;
		body["HostConfig"]["Binds"][0] = scriptPath + ":" + scriptPath + ":ro";

		inlineShellScriptCmd(body);

		REQUIRE(body["Cmd"][2].asString() ==
				"#!/bin/bash\nset -e\ncd \"/opt\" 2>/dev/null || echo 'App Mesh: working dir </opt> not present in this "
				"container, using the image default' >&2\ncd /tmp\necho hi\n");
	}

	SECTION("a quoted generator cd with spaces keeps its quotes through the rewrite")
	{
		const std::string spacedScript = "#!/bin/bash\nset -e\ncd \"/tmp/My Dir\"\necho hi\n";
		{
			std::ofstream out(scriptPath, std::ios::binary);
			out << spacedScript;
		}
		Json::Value body;
		body["Cmd"][0] = "bash";
		body["Cmd"][1] = scriptPath;
		body["HostConfig"]["Binds"][0] = scriptPath + ":" + scriptPath + ":ro";

		inlineShellScriptCmd(body);

		REQUIRE(body["Cmd"][2].asString() ==
				"#!/bin/bash\nset -e\ncd \"/tmp/My Dir\" 2>/dev/null || echo 'App Mesh: working dir </tmp/My Dir> not "
				"present in this container, using the image default' >&2\necho hi\n");
	}

	SECTION("a longer bash argv keeps its shape")
	{
		Json::Value body;
		body["Cmd"][0] = "bash";
		body["Cmd"][1] = scriptPath;
		body["Cmd"][2] = "-x";
		body["HostConfig"]["Binds"][0] = scriptPath + ":" + scriptPath + ":ro";

		inlineShellScriptCmd(body);

		REQUIRE(body["Cmd"].size() == 3);
		REQUIRE(body["Cmd"][1].asString() == scriptPath);
	}

	SECTION("a bash script without its own bind stays untouched")
	{
		Json::Value body;
		body["Cmd"][0] = "bash";
		body["Cmd"][1] = scriptPath;
		body["HostConfig"]["Binds"][0] = "vol:/data";

		inlineShellScriptCmd(body);

		REQUIRE(body["Cmd"].size() == 2);
		REQUIRE(body["Cmd"][1].asString() == scriptPath);
	}

	SECTION("a bind whose script is missing locally stays untouched")
	{
		const auto missing = (jail / "nope.sh").string();
		Json::Value body;
		body["Cmd"][0] = "bash";
		body["Cmd"][1] = missing;
		body["HostConfig"]["Binds"][0] = missing + ":" + missing + ":ro";

		inlineShellScriptCmd(body);

		REQUIRE(body["Cmd"].size() == 2);
		REQUIRE(body["HostConfig"]["Binds"].size() == 1);
	}

	SECTION("a create body without a command gains no members")
	{
		Json::Value body;
		// ENTRYPOINT-only image: no Cmd, no Binds
		body["Image"] = "alpine:3.21";

		inlineShellScriptCmd(body);

		REQUIRE(body.isMember("Image"));
		REQUIRE_FALSE(body.isMember("Cmd"));
		REQUIRE_FALSE(body.isMember("HostConfig"));
	}

	fs::remove_all(jail, ec);
}
#endif

#if !defined(_WIN32)
namespace
{
	// Answers the container-service calls one run needs: exercises the output path without a Docker engine or the Go agent.
	class FakeContainerAgent
	{
	public:
		FakeContainerAgent()
		{
			m_listenFd = ::socket(AF_INET, SOCK_STREAM, 0);
			REQUIRE(m_listenFd >= 0);
			int reuse = 1;
			::setsockopt(m_listenFd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
			struct sockaddr_in address{};
			address.sin_family = AF_INET;
			address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			REQUIRE(::bind(m_listenFd, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) == 0);
			REQUIRE(::listen(m_listenFd, 16) == 0);
			socklen_t length = sizeof(address);
			REQUIRE(::getsockname(m_listenFd, reinterpret_cast<struct sockaddr *>(&address), &length) == 0);
			m_port = ntohs(address.sin_port);
			m_thread = std::thread([this] { serve(); });
		}

		~FakeContainerAgent()
		{
			::shutdown(m_listenFd, SHUT_RDWR);
			::close(m_listenFd);
			if (m_thread.joinable())
				m_thread.join();
		}

		int port() const { return m_port; }

	private:
		void serve()
		{
			for (;;)
			{
				const int client = ::accept(m_listenFd, nullptr, nullptr);
				if (client < 0)
					return;
				handle(client);
				::close(client);
			}
		}

		static void handle(int client)
		{
			std::string request;
			char buffer[4096];
			while (request.find("\r\n\r\n") == std::string::npos)
			{
				const auto bytes = ::read(client, buffer, sizeof(buffer));
				if (bytes <= 0)
					return;
				request.append(buffer, static_cast<size_t>(bytes));
			}
			const auto headerEnd = request.find("\r\n\r\n");
			const auto headerText = request.substr(0, headerEnd);
			size_t contentLength = 0;
			if (const auto lengthKey = headerText.find("Content-Length:"); lengthKey != std::string::npos)
				contentLength = std::strtoul(headerText.c_str() + lengthKey + std::strlen("Content-Length:"), nullptr, 10);
			while (request.size() < headerEnd + 4 + contentLength)
			{
				const auto bytes = ::read(client, buffer, sizeof(buffer));
				if (bytes <= 0)
					return;
				request.append(buffer, static_cast<size_t>(bytes));
			}

			std::istringstream requestLine(headerText.substr(0, headerText.find("\r\n")));
			std::string method;
			std::string target;
			requestLine >> method >> target;

			std::string status = "200 OK";
			std::string body;
			if (target.rfind("/appmesh/container/image", 0) == 0)
				body = R"({"present":true})";
			else if (method == "POST" && target == "/appmesh/container/run")
				body = R"({"id":"cid1","pid":999999,"running":true,"exitCode":0,"replacedLogs":""})";
			else if (target.rfind("/appmesh/container/cid1/logs", 0) == 0)
				body = R"({"lines":[{"ns":1764100000000000000,"text":"hello"}]})";
			else if (method == "GET" && target == "/appmesh/container/cid1")
				body = R"({"id":"cid1","pid":999999,"running":false,"exitCode":0})";
			else if (target.rfind("/appmesh/container/cid1/stop", 0) == 0 ||
					 target.rfind("/appmesh/container/cid1/kill", 0) == 0 ||
					 (method == "DELETE" && target == "/appmesh/container/cid1"))
				body = R"({"ok":true})";
			else
				status = "404 Not Found";

			const auto response = "HTTP/1.1 " + status +
								  "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
								  "\r\nConnection: close\r\n\r\n" + body;
			size_t sent = 0;
			while (sent < response.size())
			{
				const auto bytes = ::send(client, response.data() + sent, response.size() - sent, 0);
				if (bytes <= 0)
					return;
				sent += static_cast<size_t>(bytes);
			}
		}

		int m_listenFd{-1};
		int m_port{0};
		std::thread m_thread;
	};
}

// Sync-run completion reads output after teardown: the terminate-time log archive in the run's stdout slot - the base fallback's cleared path would drop the output entirely.
TEST_CASE("Docker run output survives container teardown through the stdout archive", "[docker][process]")
{
	namespace fs = std::filesystem;
	FakeContainerAgent agent;

	Json::Value root;
	root["REST"]["RestListenAddress"] = "127.0.0.1";
	root["REST"]["RestListenPort"] = agent.port();
	// the request client speaks plaintext to the fake
	root["REST"]["SSL"]["SSLEnabled"] = false;
	Configuration::instance(Configuration::FromJson(root, false));
	// The endpoint gate checks DOCKER_HOST before any engine call.
	::setenv("DOCKER_HOST", "tcp://127.0.0.1:1", 1);

	const auto stdoutFile = (fs::temp_directory_path() / ("appmesh-docker-archive-" + Utility::shortID() + ".out")).string();
	{
		auto process = std::make_shared<DockerApiProcess>(std::weak_ptr<Application>(), "archive-test", "alpine:3.19");
		const auto started = process->start("echo hello", "", "", {}, nullptr, stdoutFile, Json::Value(Json::objectValue));
		REQUIRE(started.accepted);

		// While the container exists, the agent's demultiplexed log projection is the source.
		long position = 0;
		REQUIRE(process->getOutputMsg(&position) == "hello\n");
		REQUIRE(position == 1764100000000000000LL);

		// Teardown deletes the container after archiving its logs into the run's own stdout slot; the completion read must return that archive.
		process->terminate();
		long archivePosition = 0;
		REQUIRE(process->getOutputMsg(&archivePosition) == "hello\n");
		// a byte cursor, not the container's nanosecond stamp
		REQUIRE(archivePosition == 6);

		// A cursor handed back from the container path restarts the archive read instead of failing on an out-of-range byte offset.
		long stalePosition = 1764100000000000000LL;
		REQUIRE(process->getOutputMsg(&stalePosition) == "hello\n");
		REQUIRE(stalePosition == 6);
	}

	::unsetenv("DOCKER_HOST");
	std::error_code ec;
	fs::remove(stdoutFile, ec);
	Configuration::instance(std::make_shared<Configuration>());
}
#endif

#if !defined(_WIN32)
namespace
{
	// One work tree for the whole binary: Application fixes its stdout directory at the first definition it parses.
	struct RunWorkTree
	{
		std::string path;
		RunWorkTree() : path((fs::temp_directory_path() / ("appmesh-runtest-" + Utility::shortID())).string())
		{
			for (const auto *leaf : {"runtime/stdin", "runtime/stdout", "runtime/shell", "share"})
				std::filesystem::create_directories(std::filesystem::path(path) / leaf);
			path = std::filesystem::weakly_canonical(path).string();
		}
	};
	const RunWorkTree g_runWorkTree;

	void configureRunWorkTree()
	{
		Utility::initPaths("", g_runWorkTree.path);
		Json::Value root;
		root["BaseConfig"]["WorkingDirectory"] = g_runWorkTree.path;
		// These routing tests do not exercise Landlock; keep the sandbox off on platforms without it.
		root["Sandbox"]["Enable"] = false;
		root["Sandbox"]["Mode"] = "off";
		Configuration::instance(Configuration::FromJson(root));
	}

	// A run instance like the engine registers for POST /appmesh/apps/run.
	std::shared_ptr<Application> defineRunInstance(const std::string &name, const std::string &baseName, bool oneShot = true)
	{
		Json::Value definition;
		definition["name"] = name;
		if (!baseName.empty())
			definition["run_base"] = baseName;
		definition["command"] = "true";
		definition["owner_principal_id"] = "oidc:owner";
		auto app = std::make_shared<Application>();
		Application::FromJson(app, definition);
		if (oneShot)
			app->setUnPersistable();
		return app;
	}
}

TEST_CASE("docker_ports requires an explicit host port", "[docker][application]")
{
	configureRunWorkTree();
	struct DockerHostEnv
	{
		bool had = false;
		std::string value;
		DockerHostEnv()
		{
			if (const auto previous = std::getenv("DOCKER_HOST"))
			{
				had = true;
				value = previous;
			}
			::setenv("DOCKER_HOST", "unix:///nonexistent", 1);
		}
		~DockerHostEnv()
		{
			if (had)
				::setenv("DOCKER_HOST", value.c_str(), 1);
			else
				::unsetenv("DOCKER_HOST");
		}
	} dockerHostEnv;
	const auto parseApp = [](const std::vector<std::string> &ports)
	{
		Json::Value definition;
		definition["name"] = "portdemo";
		definition["owner_principal_id"] = "oidc:owner";
		definition["docker_image"] = "alpine:3";
		Json::Value entries(Json::arrayValue);
		for (const auto &port : ports)
			entries.append(port);
		definition["docker_ports"] = entries;
		auto app = std::make_shared<Application>();
		Application::FromJson(app, definition);
	};
	const auto expectRejected = [&parseApp](const std::vector<std::string> &ports)
	{
		try
		{
			parseApp(ports);
			FAIL("docker_ports entry should be rejected");
		}
		catch (const std::invalid_argument &ex)
		{
			REQUIRE(std::string(ex.what()).find("must carry numeric ports between 1 and 65535") != std::string::npos);
		}
	};
	SECTION("zero and out-of-range ports are rejected")
	{
		expectRejected({"0.0.0.0:0:80"});
		expectRejected({"0:80"});
		expectRejected({"127.0.0.1:65536:80"});
		expectRejected({"8080:0"});
	}
	SECTION("explicit host ports are accepted")
	{
		REQUIRE_NOTHROW(parseApp({"0.0.0.0:8080:80"}));
		REQUIRE_NOTHROW(parseApp({"127.0.0.1:5353:53/udp"}));
		REQUIRE_NOTHROW(parseApp({"8080:80"}));
	}
}

// A workflow trigger subscribes under the base application name while its run instance registers as <base>_N; the run's process events must still reach that subscription.
TEST_CASE("run instance exit fans out under the base app name", "[application][events]")
{
	configureRunWorkTree();
	DaemonContext context(Configuration::instance(), nullptr);
	const auto app = defineRunInstance("evt-base_1", "evt-base");
	REQUIRE(app->isOneShot());
	REQUIRE(app->eventAppName() == "evt-base");

	std::promise<std::string> exitSeen;
	auto subId = context.eventDispatcher().subscribe(
		"evt-base", static_cast<uint32_t>(AppEventType::PROCESS_EXIT), "oidc:owner",
		[&exitSeen](const EventEnvelope &envelope)
		{
			exitSeen.set_value(envelope.appName + ":" + envelope.eventType);
			return true;
		},
		ConnectionKey::wss(1), "default", "subscribe",
		[](const std::string &principalId, const std::string &, const std::string &, const std::string &,
		   const std::string &ownerPrincipalId, int, bool concreteResource)
		{ return concreteResource && !ownerPrincipalId.empty() && principalId == ownerPrincipalId; });

	REQUIRE_FALSE(app->runAsync(0).empty());
	auto future = exitSeen.get_future();
	REQUIRE(future.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
	REQUIRE(future.get() == "evt-base:EXIT");

	context.eventDispatcher().unsubscribe(subId);
	// destroy cancels the exit-armed removal timer
	app->destroy();
	// Let the timer thread settle the cancelled removal before the test ends.
	std::this_thread::sleep_for(std::chrono::milliseconds(200));
}

TEST_CASE("event delivery reauthorizes concrete resources and removed applications", "[application][events][security]")
{
	DaemonContext context(Configuration::instance(), nullptr);
	bool active = true;
	int deliveries = 0;
	std::string lastOwner;
	const auto subId = context.eventDispatcher().subscribe(
		"*", static_cast<uint32_t>(AppEventType::STATUS_CHANGE) | static_cast<uint32_t>(AppEventType::APP_REMOVED),
		"oidc:owner",
		[&deliveries](const EventEnvelope &)
		{
			++deliveries;
			return true;
		},
		ConnectionKey::wss(2), "team-a", "subscribe",
		[&active, &lastOwner](const std::string &, const std::string &action, const std::string &ns,
							  const std::string &appName, const std::string &owner, int, bool concrete)
		{
			lastOwner = owner;
			return active && concrete && action == "subscribe" && ns == "team-a" && appName != "denied-app" &&
				   owner == "oidc:owner";
		});

	context.eventDispatcher().dispatch("allowed-app", AppEventType::STATUS_CHANGE, {}, "team-a", "oidc:owner", 11, true);
	REQUIRE(deliveries == 1);
	context.eventDispatcher().dispatch("denied-app", AppEventType::STATUS_CHANGE, {}, "team-a", "oidc:owner", 11, true);
	REQUIRE(deliveries == 1);
	active = false;
	context.eventDispatcher().dispatch("allowed-app", AppEventType::STATUS_CHANGE, {}, "team-a", "oidc:owner", 11, true);
	REQUIRE(deliveries == 1);
	active = true;
	context.eventDispatcher().dispatch("removed-app", AppEventType::APP_REMOVED, {}, "team-a", "oidc:owner", 11, true);
	REQUIRE(deliveries == 2);
	REQUIRE(lastOwner == "oidc:owner");
	context.eventDispatcher().dispatch("unknown-app", AppEventType::APP_REMOVED, {}, "team-a", "", 11, false);
	REQUIRE(deliveries == 2);
	REQUIRE(context.eventDispatcher().unsubscribe(subId));
}

TEST_CASE("event delivery revalidates subscription token and drops revoked subscriptions", "[application][events][security]")
{
	DaemonContext context(Configuration::instance(), nullptr);
	bool tokenValid = true;
	int deliveries = 0;
	const auto subId = context.eventDispatcher().subscribe(
		"*", static_cast<uint32_t>(AppEventType::STATUS_CHANGE), "oidc:owner",
		[&deliveries](const EventEnvelope &)
		{
			++deliveries;
			return true;
		},
		ConnectionKey::wss(3), "team-a", "subscribe",
		[](const std::string &, const std::string &action, const std::string &ns, const std::string &,
		   const std::string &, int, bool concrete)
		{ return concrete && action == "subscribe" && ns == "team-a"; },
		[&tokenValid]() { return tokenValid; });

	context.eventDispatcher().dispatch("allowed-app", AppEventType::STATUS_CHANGE, {}, "team-a", "oidc:owner", 11, true);
	REQUIRE(deliveries == 1);
	tokenValid = false;
	context.eventDispatcher().dispatch("allowed-app", AppEventType::STATUS_CHANGE, {}, "team-a", "oidc:owner", 11, true);
	REQUIRE(deliveries == 1);
	tokenValid = true;
	context.eventDispatcher().dispatch("allowed-app", AppEventType::STATUS_CHANGE, {}, "team-a", "oidc:owner", 11, true);
	REQUIRE(deliveries == 1);
	REQUIRE_FALSE(context.eventDispatcher().unsubscribe(subId));
}

TEST_CASE("WebSocket upgrade rejects missing and local access-token credentials", "[rest][security][ws]")
{
	REQUIRE_THROWS_AS(dgn::resolveWsUpgradePrincipal(""), std::domain_error);
	REQUIRE_THROWS_AS(dgn::resolveWsUpgradePrincipal("   "), std::domain_error);
	REQUIRE_THROWS_AS(dgn::resolveWsUpgradePrincipal("Basic abc"), std::domain_error);
	REQUIRE_THROWS_AS(dgn::resolveWsUpgradePrincipal(std::string("Bearer ") + AccessTokenStore::PREFIX +
													 "0123456789abcdef0123456789abcdef_" + std::string(64, 'a')),
					  std::domain_error);
}

TEST_CASE("managed application keeps its event name", "[application][events]")
{
	configureRunWorkTree();
	const auto app = defineRunInstance("evt-managed", "", false);
	REQUIRE_FALSE(app->isOneShot());
	REQUIRE(app->eventAppName() == "evt-managed");
}

// A bad stdout_index or process_uuid surfaces as NotFoundException (the 404 funnel), never as an internal 417.
TEST_CASE("getOutput rejects unknown run outputs with NotFoundException", "[application][events]")
{
	configureRunWorkTree();
	const auto app = defineRunInstance("outidx_1", "outidx");
	long position = 0;
	REQUIRE_THROWS_AS(app->getOutput(position, 1024, "", 5, 0), NotFoundException);
	REQUIRE_THROWS_AS(app->getOutput(position, 1024, "bogus-uuid", 0, 0), NotFoundException);
}

// The output endpoint never accepted `position`; refuse it (400 through the invalid_argument funnel) instead of silently returning page 0.
TEST_CASE("output view rejects the unsupported position query", "[application][events]")
{
	configureRunWorkTree();
	const auto app = defineRunInstance("posrun_1", "posrun");
	Request request;
	request.query["position"] = "5";
	auto view = std::make_shared<HttpRequestOutputView>(std::make_shared<HttpRequest>(std::move(request)), app);
	REQUIRE_THROWS_AS(view->init(), std::invalid_argument);
}
#endif

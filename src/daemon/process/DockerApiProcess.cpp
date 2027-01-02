#include "DockerApiProcess.h"
#include "ShellScriptLaunch.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

#include <json/json.h>

#include "../../common/RestClient.h"
#include "../../common/TlsConfig.h"
#include "../../common/Utility.h"
#include "../../common/json.h"
#include "../Configuration.h"
#include "../ResourceLimitation.h"
#include "../application/Application.h"
#include "../security/HMACVerifier.h"

namespace
{
	constexpr long DOCKER_REQUEST_TIMEOUT_SECONDS = 15;
	constexpr int DEFAULT_PULL_TIMEOUT_SECONDS = 300;
	// The pull request outlives its window by this margin so the agent's bounded pull, not the transport, decides the outcome.
	constexpr long PULL_REQUEST_TIMEOUT_MARGIN_SECONDS = 15;

	// Output drain probe cadence and budget for post-exit replies (see waitOutputDrained()).
	constexpr auto OUTPUT_DRAIN_PROBE_INTERVAL = std::chrono::milliseconds(250);
	constexpr int OUTPUT_DRAIN_MAX_PROBES = 24;
	constexpr int OUTPUT_DRAIN_STABLE_PROBES = 8;
	// Docker stamps a line when the engine copies it, so a tail stamp reaching the observed exit
	// (minus stamping slack) means the flush walked past everything the container wrote.
	constexpr std::int64_t OUTPUT_DRAIN_STAMP_SLACK_NS = 100LL * 1000000;

	constexpr const char *const CONTAINER_SERVICE_BASE = "/appmesh/container";

	// Daemon-only registry credentials never reach the container environment.
	bool isDaemonOnlyDockerEnv(const std::string &name)
	{
		return name == ENV_APPMESH_DOCKER_REGISTRY_SERVER || name == ENV_APPMESH_DOCKER_REGISTRY_USER ||
			   name == ENV_APPMESH_DOCKER_REGISTRY_PASSWORD;
	}

	// PSK headers shared by every daemon->agent container call, signed with the agent's current process proof.
	void signContainerRequest(std::map<std::string, std::string> &header)
	{
		auto uuid = Utility::shortID();
		header["X-Request-ID"] = uuid;
		if (const auto agent = Configuration::instance()->getApp(SEPARATE_AGENT_APP_NAME, false))
			header[HMAC_HTTP_HEADER] = agent->signProcessProof(uuid);
	}

	std::string dockerAgentDialAddress()
	{
		auto address = Configuration::instance()->getRestListenAddress();
		// A wildcard listener is not a peer name for certificate verification.
		if (address == "0.0.0.0")
			return "127.0.0.1";
		if (address == "::" || address == "[::]")
			return "[::1]";
		if (address.find(':') != std::string::npos && address.front() != '[')
			return "[" + address + "]";
		return address;
	}

	std::string dockerAgentBaseUrl()
	{
		// The agent shares the REST listener and serves plaintext when SSL is off; no hardcoded https://.
		const auto scheme = Configuration::instance()->getSslEnabled() ? "https://" : "http://";
		return std::string(scheme) + dockerAgentDialAddress() + ":" +
			   std::to_string(Configuration::instance()->getRestListenPort());
	}

	std::optional<ClientSSLConfig> dockerAgentSslConfig()
	{
		auto config = Configuration::instance();
		if (!config->getSslEnabled())
			return std::nullopt;
		ClientSSLConfig ssl;
		ssl.m_verify_server = config->getSslVerifyServer();
		if (ssl.m_verify_server)
			ssl.m_ca_location = TlsConfig::resolveCaFile(config->getSSLCaPath(), config->getRuntimeDir());
		TlsConfig::resolveClientCertificate(config->getSSLClientCertificateFile(), config->getSSLClientCertificateKeyFile(),
											ssl.m_client_cert_location, ssl.m_client_key_location);
		return ssl;
	}

	void appendToFile(const std::string &path, const std::string &content)
	{
		std::ofstream out(path, std::ios::app);
		out << content;
	}
}

namespace
{
	// Normalizes '//' and '/./' so they cannot disguise a host-path exposure in bind/mount sources.
	std::string normalizeHostPath(const std::string &raw)
	{
		auto normalized = std::filesystem::path(raw).lexically_normal().generic_string();
		while (normalized.size() > 1 && normalized.back() == '/')
			normalized.pop_back();
		return normalized;
	}

	bool isUnderPath(const std::string &path, const std::string &root)
	{
		if (root == "/")
			return !path.empty() && path.front() == '/';
		return path == root ||
			   (path.size() > root.size() && path.compare(0, root.size(), root) == 0 && path[root.size()] == '/');
	}

	bool isNamedVolumeSource(const std::string &source)
	{
		if (source.empty() || source.front() == '-' || source.front() == '.')
			return false;
		for (const unsigned char ch : source)
		{
			const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' ||
							ch == '.' || ch == '-';
			if (!ok)
				return false;
		}
		return true;
	}

	bool resolveHostPath(const std::string &normalized, std::string &resolved)
	{
		if (normalized.empty() || normalized.front() != '/')
			return false;
		std::error_code ec;
		const auto status = std::filesystem::symlink_status(normalized, ec);
		if (ec == std::errc::no_such_file_or_directory || status.type() == std::filesystem::file_type::not_found)
		{
			const std::filesystem::path path(normalized);
			const auto parent = path.parent_path();
			if (parent.empty() || parent == path)
				return false;
			std::string parentResolved;
			if (!resolveHostPath(normalizeHostPath(parent.generic_string()), parentResolved))
				return false;
			resolved = normalizeHostPath(parentResolved + "/" + path.filename().generic_string());
			return !resolved.empty() && resolved.front() == '/';
		}
		if (ec)
			return false;
		const auto canonical = std::filesystem::canonical(std::filesystem::path(normalized), ec);
		if (ec)
			return false;
		resolved = normalizeHostPath(canonical.generic_string());
		return !resolved.empty() && resolved.front() == '/';
	}

	bool resolveBindSource(const std::string &source, const std::string &workspaceRoot, const std::string &hostWorkspaceRoot,
						   std::string &resolvedHost)
	{
		if (workspaceRoot.empty() || workspaceRoot.front() != '/')
			return false;
		const auto normalizedWorkspace = normalizeHostPath(workspaceRoot);
		if (normalizedWorkspace.empty() || normalizedWorkspace.front() != '/' || normalizedWorkspace == "/")
			return false;
		const auto normalizedHostRoot =
			hostWorkspaceRoot.empty() ? normalizedWorkspace : normalizeHostPath(hostWorkspaceRoot);
		std::string daemonCandidate;
		if (source == "." || Utility::startWith(source, "./"))
		{
			const auto relative = source == "." ? std::string() : source.substr(2);
			daemonCandidate = normalizeHostPath(normalizedWorkspace + (relative.empty() ? "" : "/" + relative));
		}
		else if (!source.empty() && source.front() == '/')
		{
			const auto normalizedSource = normalizeHostPath(source);
			if (isUnderPath(normalizedSource, normalizedWorkspace))
				daemonCandidate = normalizedSource;
			else if (normalizedHostRoot != normalizedWorkspace && normalizedHostRoot.front() == '/' &&
					 normalizedHostRoot != "/" && isUnderPath(normalizedSource, normalizedHostRoot))
				daemonCandidate =
					normalizeHostPath(normalizedWorkspace + normalizedSource.substr(normalizedHostRoot.size()));
			else
				return false;
		}
		else
		{
			return false;
		}
		std::string resolved;
		std::string resolvedRoot;
		if (!resolveHostPath(daemonCandidate, resolved) || !resolveHostPath(normalizedWorkspace, resolvedRoot))
			return false;
		if (!isUnderPath(resolved, resolvedRoot))
			return false;
		const auto suffix = resolved.size() == resolvedRoot.size() ? std::string() : resolved.substr(resolvedRoot.size());
		const auto hostRoot = hostWorkspaceRoot.empty() ? resolvedRoot : normalizedHostRoot;
		if (hostRoot.empty() || hostRoot.front() != '/' || hostRoot == "/")
			return false;
		resolvedHost = normalizeHostPath(hostRoot + suffix);
		return true;
	}

#if defined(__linux__)
	std::string decodeMountInfoField(const std::string &field)
	{
		std::string decoded;
		for (size_t i = 0; i < field.size(); ++i)
		{
			if (field[i] == '\\' && i + 3 < field.size() && field[i + 1] >= '0' && field[i + 1] <= '7' &&
				field[i + 2] >= '0' && field[i + 2] <= '7' && field[i + 3] >= '0' && field[i + 3] <= '7')
			{
				decoded.push_back(
					static_cast<char>((field[i + 1] - '0') * 64 + (field[i + 2] - '0') * 8 + (field[i + 3] - '0')));
				i += 3;
			}
			else
			{
				decoded.push_back(field[i]);
			}
		}
		return decoded;
	}
#endif

	std::string detectHostWorkDir(const std::string &workDir)
	{
#if defined(__linux__)
		std::ifstream input("/proc/self/mountinfo");
		std::string line;
		std::string bestMount;
		std::string bestRoot;
		while (std::getline(input, line))
		{
			std::istringstream fields(line);
			std::string id, parent, device, root, mountPoint;
			if (!(fields >> id >> parent >> device >> root >> mountPoint))
				continue;
			const auto mount = normalizeHostPath(decodeMountInfoField(mountPoint));
			const auto hostRoot = normalizeHostPath(decodeMountInfoField(root));
			if (!isUnderPath(workDir, mount) || hostRoot.empty() || hostRoot.front() != '/' || hostRoot == "/")
				continue;
			if (mount.size() >= bestMount.size())
			{
				bestMount = mount;
				bestRoot = hostRoot;
			}
		}
		if (!bestMount.empty())
		{
			const auto suffix = workDir.size() == bestMount.size() ? std::string() : workDir.substr(bestMount.size());
			return normalizeHostPath(bestRoot + (bestMount == "/" ? "/" + suffix : suffix));
		}
#endif
		return workDir;
	}

	std::string hostWorkspaceRootFor(const std::string &workspaceRoot)
	{
		const auto workDir = normalizeHostPath(Utility::getWorkDir());
		const auto root = normalizeHostPath(workspaceRoot);
		if (!root.empty() && root != workDir && Utility::startWith(root, workDir + "/"))
		{
			const auto hostWorkDir = detectHostWorkDir(workDir);
			if (!hostWorkDir.empty() && hostWorkDir != "/")
				return normalizeHostPath(hostWorkDir + root.substr(workDir.size()));
		}
		return workspaceRoot;
	}
}

namespace
{
	void canonicalizeDockerFieldNames(Json::Value &object, const std::vector<const char *> &known,
									  std::vector<std::string> &findings)
	{
		if (!object.isObject())
			return;
		for (const auto &name : object.getMemberNames())
		{
			const auto lowered = Utility::strTolower(name);
			const char *matched = nullptr;
			for (const auto *candidate : known)
			{
				if (Utility::strTolower(candidate) == lowered)
				{
					matched = candidate;
					break;
				}
			}
			if (!matched || name == matched)
				continue;
			if (object.isMember(matched))
			{
				findings.push_back("duplicate field <" + name + ">");
				object.removeMember(name);
				continue;
			}
			object[matched] = object[name];
			object.removeMember(name);
		}
	}

	std::vector<std::string> normalizeDockerCreateBody(Json::Value &createBody)
	{
		static const std::vector<const char *> configFields = {
			"Hostname",        "Domainname",  "User",      "AttachStdin", "AttachStdout", "AttachStderr",
			"ExposedPorts",    "Tty",         "OpenStdin", "StdinOnce",   "Env",          "Cmd",
			"Healthcheck",     "ArgsEscaped", "Image",     "Volumes",     "WorkingDir",   "Entrypoint",
			"NetworkDisabled", "MacAddress",  "OnBuild",   "Labels",      "StopSignal",   "StopTimeout",
			"Shell",           "HostConfig"};
		static const std::vector<const char *> hostConfigFields = {"Binds",
																   "ContainerIDFile",
																   "LogConfig",
																   "NetworkMode",
																   "PortBindings",
																   "RestartPolicy",
																   "AutoRemove",
																   "VolumeDriver",
																   "VolumesFrom",
																   "ConsoleSize",
																   "Annotations",
																   "CapAdd",
																   "CapDrop",
																   "CgroupnsMode",
																   "Dns",
																   "DnsOptions",
																   "DnsSearch",
																   "ExtraHosts",
																   "GroupAdd",
																   "IpcMode",
																   "Cgroup",
																   "Links",
																   "OomScoreAdj",
																   "PidMode",
																   "Privileged",
																   "PublishAllPorts",
																   "ReadonlyRootfs",
																   "SecurityOpt",
																   "StorageOpt",
																   "Tmpfs",
																   "UTSMode",
																   "UsernsMode",
																   "ShmSize",
																   "Sysctls",
																   "Runtime",
																   "Isolation",
																   "Resources",
																   "Mounts",
																   "MaskedPaths",
																   "ReadonlyPaths",
																   "Init",
																   "CpuShares",
																   "Memory",
																   "NanoCPUs",
																   "CgroupParent",
																   "BlkioWeight",
																   "BlkioWeightDevice",
																   "BlkioDeviceReadBps",
																   "BlkioDeviceWriteBps",
																   "BlkioDeviceReadIOps",
																   "BlkioDeviceWriteIOps",
																   "CpuPeriod",
																   "CpuQuota",
																   "CpuRealtimePeriod",
																   "CpuRealtimeRuntime",
																   "CpusetCpus",
																   "CpusetMems",
																   "Devices",
																   "DeviceCgroupRules",
																   "DeviceRequests",
																   "KernelMemory",
																   "KernelMemoryTCP",
																   "MemoryReservation",
																   "MemorySwap",
																   "MemorySwappiness",
																   "OomKillDisable",
																   "PidsLimit",
																   "Ulimits",
																   "CpuCount",
																   "CpuPercent",
																   "IOMaximumIOps",
																   "IOMaximumBandwidth"};
		static const std::vector<const char *> mountFields = {
			"Type",        "Source",        "Target",       "ReadOnly",     "Consistency",
			"BindOptions", "VolumeOptions", "ImageOptions", "TmpfsOptions", "ClusterOptions"};
		static const std::vector<const char *> volumeOptionsFields = {"NoCopy", "Labels", "Subpath", "DriverConfig"};

		std::vector<std::string> findings;
		if (!createBody.isObject())
			return findings;
		canonicalizeDockerFieldNames(createBody, configFields, findings);
		if (!createBody["HostConfig"].isObject())
			return findings;
		auto &hostConfig = createBody["HostConfig"];
		canonicalizeDockerFieldNames(hostConfig, hostConfigFields, findings);
		if (hostConfig["Mounts"].isArray())
		{
			for (auto &mount : hostConfig["Mounts"])
			{
				if (!mount.isObject())
					continue;
				canonicalizeDockerFieldNames(mount, mountFields, findings);
				if (mount["VolumeOptions"].isObject())
					canonicalizeDockerFieldNames(mount["VolumeOptions"], volumeOptionsFields, findings);
			}
		}
		return findings;
	}
}

// The OS hostname: the daemon and the embedded agent run on the same host and derive the
// identical ownership identity, so nodes sharing one Docker engine stay distinguishable.
std::string dockerNodeIdentity()
{
	char host[256] = {};
	if (::gethostname(host, sizeof(host) - 1) != 0 || host[0] == '\0')
		return "unknown-node";
	return host;
}

std::string dockerUnavailableReason()
{
	if (!Configuration::instance()->getDockerEnabled())
		return "Docker support is disabled by configuration (Docker.Enable: false)";
	if (::getenv("DOCKER_HOST") == nullptr && !Utility::isFileExist("/var/run/docker.sock"))
		return "no Docker endpoint on this node (no /var/run/docker.sock, no DOCKER_HOST)";
	return {};
}

std::vector<std::string> dockerHostSecurityFindings(Json::Value &createBody, const std::string &workspaceRoot,
													const std::string &hostWorkspaceRoot)
{
	auto findings = normalizeDockerCreateBody(createBody);
	if (!createBody.isObject())
		return findings;
	auto &hostConfig = createBody["HostConfig"];
	if (!hostConfig.isObject())
		return findings;

	const auto typedString = [&](const char *key) -> std::string
	{
		if (!HAS_JSON_FIELD(hostConfig, key))
			return {};
		if (!hostConfig[key].isString())
		{
			findings.push_back(std::string(key) + " must be a JSON string");
			return {};
		}
		return Utility::stdStringTrim(hostConfig[key].asString());
	};
	const auto typedBool = [&](const char *key) -> bool
	{
		if (!HAS_JSON_FIELD(hostConfig, key))
			return false;
		if (!hostConfig[key].isBool())
		{
			findings.push_back(std::string(key) + " must be a JSON boolean");
			return false;
		}
		return hostConfig[key].asBool();
	};
	const auto typedArray = [&](const char *key) -> Json::Value *
	{
		if (!HAS_JSON_FIELD(hostConfig, key))
			return nullptr;
		if (!hostConfig[key].isArray())
		{
			findings.push_back(std::string(key) + " must be a JSON array");
			return nullptr;
		}
		return &hostConfig[key];
	};
	const auto typedObject = [&](const char *key) -> Json::Value *
	{
		if (!HAS_JSON_FIELD(hostConfig, key))
			return nullptr;
		if (!hostConfig[key].isObject())
		{
			findings.push_back(std::string(key) + " must be a JSON object");
			return nullptr;
		}
		return &hostConfig[key];
	};
	if (typedBool("Privileged"))
		findings.push_back("privileged container");
	const auto pidMode = Utility::strTolower(typedString("PidMode"));
	if (pidMode == "host")
		findings.push_back("host PID namespace (pid=host)");
	else if (Utility::startWith(pidMode, "container:"))
		findings.push_back("shared PID namespace (pid=" + pidMode + ")");
	const auto ipcMode = Utility::strTolower(typedString("IpcMode"));
	if (!ipcMode.empty() && ipcMode != "private" && ipcMode != "none")
		findings.push_back("shared IPC namespace (ipc=" + ipcMode + ")");
	const auto networkMode = Utility::strTolower(typedString("NetworkMode"));
	if (networkMode == "host")
		findings.push_back("host network namespace (network=host)");
	else if (Utility::startWith(networkMode, "container:"))
		findings.push_back("shared network namespace (network=" + networkMode + ")");
	const auto utsMode = Utility::strTolower(typedString("UTSMode"));
	if (!utsMode.empty() && utsMode != "private")
		findings.push_back("shared UTS namespace (uts=" + utsMode + ")");
	const auto usernsMode = Utility::strTolower(typedString("UsernsMode"));
	if (usernsMode == "host")
		findings.push_back("host user namespace (userns=host)");
	const auto cgroupnsMode = Utility::strTolower(typedString("CgroupnsMode"));
	if (cgroupnsMode == "host")
		findings.push_back("host cgroup namespace (cgroupns=host)");
	if (typedBool("PublishAllPorts"))
		findings.push_back("publish all ports (PublishAllPorts=true)");
	if (const auto rules = typedArray("DeviceCgroupRules"); rules && !rules->empty())
		findings.push_back("device cgroup rules (DeviceCgroupRules)");
	if (const auto requests = typedArray("DeviceRequests"); requests && !requests->empty())
		findings.push_back("device requests (DeviceRequests)");
	if (const auto devices = typedArray("Devices"); devices && !devices->empty())
		findings.push_back("host device mapping (device)");
	if (hostConfig.isMember("MaskedPaths"))
		findings.push_back("custom masked paths (MaskedPaths)");
	if (hostConfig.isMember("ReadonlyPaths"))
		findings.push_back("custom readonly paths (ReadonlyPaths)");
	if (const auto sysctls = typedObject("Sysctls"); sysctls && !sysctls->empty())
		findings.push_back("custom sysctls (Sysctls)");
	if (const auto groups = typedArray("GroupAdd"); groups && !groups->empty())
		findings.push_back("supplementary groups (GroupAdd)");
	const auto runtime = typedString("Runtime");
	if (!runtime.empty())
		findings.push_back("custom runtime <" + runtime + ">");
	const auto volumeDriver = typedString("VolumeDriver");
	if (!volumeDriver.empty())
		findings.push_back("custom volume driver <" + volumeDriver + ">");
	const auto containerIdFile = typedString("ContainerIDFile");
	if (!containerIdFile.empty())
		findings.push_back("host container ID file (ContainerIDFile)");
	const auto cgroup = typedString("Cgroup");
	const auto cgroupParent = typedString("CgroupParent");
	if (!cgroup.empty() || !cgroupParent.empty())
		findings.push_back("custom cgroup (Cgroup)");
	if (auto binds = typedArray("Binds"))
	{
		for (auto &bind : *binds)
		{
			if (!bind.isString())
			{
				findings.push_back("invalid bind mount entry");
				continue;
			}
			const auto spec = bind.asString();
			const auto separator = spec.find(':');
			if (separator == std::string::npos || separator == 0)
			{
				findings.push_back("invalid bind mount <" + spec + ">");
				continue;
			}
			const auto source = spec.substr(0, separator);
			if (isNamedVolumeSource(source))
				continue;
			std::string resolvedHost;
			if (!resolveBindSource(source, workspaceRoot, hostWorkspaceRoot, resolvedHost))
				findings.push_back("bind of host path <" + source + ">");
			else if (resolvedHost != source)
				bind = resolvedHost + spec.substr(separator);
		}
	}
	if (auto mounts = typedArray("Mounts"))
	{
		for (auto &mount : *mounts)
		{
			if (!mount.isObject())
			{
				findings.push_back("invalid mount entry");
				continue;
			}
			const auto type = Utility::strTolower(GET_JSON_STR_VALUE(mount, "Type"));
			const auto source = GET_JSON_STR_VALUE(mount, "Source");
			// Read-only mounts still expose host content; every bind type counts.
			if (type == "bind")
			{
				std::string resolvedHost;
				if (!resolveBindSource(source, workspaceRoot, hostWorkspaceRoot, resolvedHost))
					findings.push_back("mount of host path <" + source + ">");
				else if (resolvedHost != source)
					mount["Source"] = resolvedHost;
			}
			else if (type == "volume")
			{
				if (!source.empty() && !isNamedVolumeSource(source))
					findings.push_back("invalid volume mount source <" + source + ">");
				if (mount["VolumeOptions"].isObject() && mount["VolumeOptions"].isMember("DriverConfig"))
					findings.push_back("volume driver config (VolumeOptions.DriverConfig)");
			}
			else if (type != "tmpfs")
			{
				findings.push_back("unsupported mount type <" + type + ">");
			}
		}
	}
	// Volumes-from or raw host-device mapping is a host-facing capability by construction.
	if (const auto volumesFrom = typedArray("VolumesFrom"); volumesFrom && !volumesFrom->empty())
		findings.push_back("volumes inherited from another container (volumes-from)");
	if (const auto securityOpts = typedArray("SecurityOpt"))
	{
		for (const auto &opt : *securityOpts)
		{
			if (!opt.isString())
			{
				findings.push_back("invalid SecurityOpt entry");
				continue;
			}
			// apparmor/seccomp/systempaths "unconfined" and label disabling are the profile-escape spellings.
			// Any seccomp= profile (inline JSON or file path) can allow every syscall; without seccomp= the
			// engine's default profile still filters.
			const auto text = Utility::strTolower(opt.asString());
			if (text.find("seccomp=") == 0 || text.find("seccomp:") == 0 ||
				text.find("unconfined") != std::string::npos || text.find("label=disable") == 0 ||
				text.find("label:disable") != std::string::npos)
				findings.push_back("security opt <" + opt.asString() + ">");
		}
	}
	if (const auto caps = typedArray("CapAdd"))
	{
		for (const auto &cap : *caps)
		{
			if (cap.isString() && !cap.asString().empty())
				findings.push_back("CapAdd " + cap.asString());
			else
				findings.push_back("invalid CapAdd entry");
		}
	}
	// Host-resource and name-resolution knobs: the engine applies them live on the host.
	if (HAS_JSON_FIELD(hostConfig, "OomScoreAdj") && hostConfig["OomScoreAdj"].isIntegral() &&
		hostConfig["OomScoreAdj"].asInt64() < 0)
		findings.push_back("negative OOM score adjustment (OomScoreAdj=" +
						   std::to_string(hostConfig["OomScoreAdj"].asInt64()) + ")");
	if (const auto ulimits = typedArray("Ulimits"))
	{
		for (const auto &ulimit : *ulimits)
		{
			if (!ulimit.isObject())
			{
				findings.push_back("invalid Ulimits entry");
				continue;
			}
			// A negative limit is RLIM_INFINITY: the entry removes a limit instead of setting one.
			const auto negativeLimit = [&ulimit](const char *key)
			{ return ulimit.isMember(key) && ulimit[key].isIntegral() && ulimit[key].asInt64() < 0; };
			if (negativeLimit("Soft") || negativeLimit("Hard"))
				findings.push_back("unlimited ulimit <" +
								   (ulimit.isMember("Name") && ulimit["Name"].isString() ? ulimit["Name"].asString()
																						 : "") +
								   "> (Ulimits)");
		}
	}
	if (const auto dns = typedArray("Dns"); dns && !dns->empty())
		findings.push_back("custom DNS servers (Dns)");
	if (const auto dnsSearch = typedArray("DnsSearch"); dnsSearch && !dnsSearch->empty())
		findings.push_back("custom DNS search domains (DnsSearch)");
	if (const auto dnsOptions = typedArray("DnsOptions"); dnsOptions && !dnsOptions->empty())
		findings.push_back("custom DNS options (DnsOptions)");
	if (const auto extraHosts = typedArray("ExtraHosts"); extraHosts && !extraHosts->empty())
		findings.push_back("extra host mappings (ExtraHosts)");
	if (const auto logConfig = typedObject("LogConfig"))
	{
		// Local drivers keep logs on the engine; delivery drivers make dockerd open host-originated connections.
		const auto &logType = (*logConfig)["Type"];
		const auto logDriver = Utility::strTolower(logType.isString() ? logType.asString() : "");
		if (!logDriver.empty() && logDriver != "json-file" && logDriver != "local")
			findings.push_back("log driver <" + logDriver + "> (LogConfig)");
	}
	for (const auto *realtimeKey : {"CpuRealtimePeriod", "CpuRealtimeRuntime"})
	{
		if (HAS_JSON_FIELD(hostConfig, realtimeKey) && hostConfig[realtimeKey].isIntegral() &&
			hostConfig[realtimeKey].asInt64() > 0)
			findings.push_back("real-time CPU scheduling (" + std::string(realtimeKey) + ")");
	}
	if (const auto portBindings = typedObject("PortBindings"))
	{
		for (const auto &containerPort : portBindings->getMemberNames())
		{
			const auto &entries = (*portBindings)[containerPort];
			if (!entries.isArray())
			{
				findings.push_back("invalid port binding <" + containerPort + ">");
				continue;
			}
			for (const auto &entry : entries)
			{
				if (!entry.isObject())
				{
					findings.push_back("invalid port binding <" + containerPort + ">");
					continue;
				}
				const auto hostPort = entry.isMember("HostPort") && entry["HostPort"].isString()
										  ? Utility::stdStringTrim(entry["HostPort"].asString())
										  : std::string();
				if (!Utility::parsePort(hostPort))
					findings.push_back("port binding <" + containerPort + "> requires an explicit host port");
			}
		}
	}
	return findings;
}

// Namespaced by node and app so an App Mesh container can never collide with an
// operator container, nor with the same-named application of another node.
std::string DockerApiProcess::namespacedContainerName(const std::string &appName)
{
	return "appmesh-" + dockerNodeIdentity() + "-" + appName;
}

namespace
{
	// Event-push liveness: the scheduler demotes the poll only while markers stay fresh.
	std::atomic<int64_t> g_containerEventsAliveMs{0};
	constexpr int64_t CONTAINER_EVENTS_FRESH_MS = 90 * 1000;
	// Backstop inspect interval while markers stay fresh.
	constexpr int64_t CONTAINER_EVENTS_BACKSTOP_MS = 60 * 1000;
}

DockerApiProcess::DockerApiProcess(std::weak_ptr<Application> owner, const std::string &appName,
								   const std::string &dockerImage)
	: AppProcess(std::move(owner)), m_containerName(namespacedContainerName(appName)), m_dockerImage(dockerImage),
	  m_legacyContainerName(appName)
{
	const static char fname[] = "DockerApiProcess::DockerApiProcess() ";
	LOG_DBG << fname << "Entered";
}

DockerApiProcess::~DockerApiProcess()
{
	const static char fname[] = "DockerApiProcess::~DockerApiProcess() ";
	LOG_DBG << fname << "Entered";

	// Destructors must not throw: cleanup is best-effort during teardown.
	try
	{
		// Destruction has no shared owner; call terminateImpl directly, skipping lifecycle callbacks.
		DockerApiProcess::terminateImpl();
	}
	catch (...)
	{
	}
}

void DockerApiProcess::selfCheckDockerAgent()
{
	const static char fname[] = "DockerApiProcess::selfCheckDockerAgent() ";
	if (const auto unavailable = dockerUnavailableReason(); !unavailable.empty())
	{
		LOG_INF << fname << "Docker support inactive on this node: " << unavailable;
		return;
	}

	for (int attempt = 1; attempt <= 3; attempt++)
	{
		try
		{
			std::map<std::string, std::string> header;
			signContainerRequest(header);
			const auto ssl = dockerAgentSslConfig();
			const auto resp = RestClient::request(dockerAgentBaseUrl(), web::http::methods::GET,
												  std::string(CONTAINER_SERVICE_BASE) + "/ping", "", header, {}, 10,
												  ssl ? &*ssl : nullptr);
			if (resp->statusCode == web::http::status_codes::OK)
			{
				LOG_INF << fname << "Docker agent channel verified";
				return;
			}
			LOG_ERR << fname << "Docker agent self-check got status <" << resp->statusCode
					<< ">: Docker applications will fail to start until the agent serves the container service again <"
					<< resp->text.substr(0, 200) << ">";
			return;
		}
		catch (const std::exception &ex)
		{
			if (attempt == 3)
			{
				LOG_ERR << fname << "Docker agent self-check failed: " << ex.what()
						<< "; Docker applications will fail to start until the agent is reachable on the REST listen port";
				return;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(500));
		}
	}
}

void DockerApiProcess::sweepOrphanContainers()
{
	const static char fname[] = "DockerApiProcess::sweepOrphanContainers() ";
	if (const auto unavailable = dockerUnavailableReason(); !unavailable.empty())
	{
		LOG_DBG << fname << "skipped: " << unavailable;
		return;
	}

	const auto sweepMode = ::getenv("APPMESH_DOCKER_ORPHAN_SWEEP");
	const bool deleteOrphans = sweepMode != nullptr && ::strcmp(sweepMode, "delete") == 0;

	try
	{
		std::map<std::string, std::string> header;
		signContainerRequest(header);
		const auto ssl = dockerAgentSslConfig();
		const auto resp =
			RestClient::request(dockerAgentBaseUrl(), web::http::methods::GET, std::string(CONTAINER_SERVICE_BASE) + "/list",
								"", header, {}, 15, ssl ? &*ssl : nullptr);
		if (resp->statusCode != web::http::status_codes::OK)
		{
			LOG_WAR << fname << "labeled container list failed <" << resp->statusCode << ">, skipping sweep";
			return;
		}
		const auto containers = JSON::parse(resp->text, nullptr);
		if (!containers.isArray())
			return;

		for (const auto &container : containers)
		{
			const auto labels = container["labels"];
			const auto appName = labels.isObject() ? GET_JSON_STR_VALUE(labels, DOCKER_LABEL_APP) : std::string();
			if (appName.empty())
				continue;
			// Another node's container on the shared engine is not ours to judge; the node that owns it runs its own sweep.
			if (!labels.isObject() || GET_JSON_STR_VALUE(labels, DOCKER_LABEL_NODE) != dockerNodeIdentity())
				continue;
			const auto app = Configuration::instance()->getApp(appName, false);
			if (app && app->isContainerized())
				continue;

			const auto containerId = GET_JSON_STR_VALUE(container, "id");
			LOG_WAR << fname << "orphan container <" << containerId << "> of removed application <" << appName << ">"
					<< (deleteOrphans ? ", deleting" : "; set APPMESH_DOCKER_ORPHAN_SWEEP=delete to remove it");
			if (deleteOrphans && !containerId.empty())
			{
				std::map<std::string, std::string> deleteHeader;
				signContainerRequest(deleteHeader);
				const auto deleted =
					RestClient::request(dockerAgentBaseUrl(), web::http::methods::DEL,
										Utility::stringFormat("%s/%s", CONTAINER_SERVICE_BASE, containerId.c_str()), "",
										deleteHeader, {{"force", "1"}}, 15, ssl ? &*ssl : nullptr);
				if (deleted->statusCode >= web::http::status_codes::BadRequest &&
					deleted->statusCode != web::http::status_codes::NotFound)
					LOG_WAR << fname << "delete of orphan container <" << containerId << "> failed <" << deleted->text
							<< ">";
			}
		}
	}
	catch (const std::exception &ex)
	{
		LOG_WAR << fname << "sweep failed: " << ex.what();
	}
}

void DockerApiProcess::noteContainerEventsAlive()
{
	g_containerEventsAliveMs.store(
		std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(),
		std::memory_order_release);
}

bool DockerApiProcess::containerEventsFresh()
{
	const auto last = g_containerEventsAliveMs.load(std::memory_order_acquire);
	if (last == 0)
		return false;
	const auto now =
		std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
	return now - last < CONTAINER_EVENTS_FRESH_MS;
}

std::shared_ptr<HttpResponse> DockerApiProcess::requestDockerAgent(const web::http::method &mtd, const std::string &path,
																   std::map<std::string, std::string> query,
																   Json::Value *body, long timeoutSeconds)
{
	const static char fname[] = "DockerApiProcess::requestDockerAgent() ";

	auto wrapperPath = std::string(CONTAINER_SERVICE_BASE) + path;
	std::map<std::string, std::string> header;
	signContainerRequest(header);

	std::string bodyContent;
	if (body)
	{
		bodyContent = JSON::dump(*body);
		// Mask container Env and registry passwords in the logged copy.
		auto logBody = *body;
		if (logBody.isMember("createBody") && logBody["createBody"].isObject() && logBody["createBody"].isMember("Env"))
			logBody["createBody"]["Env"] = "***";
		if (logBody.isMember("auth") && logBody["auth"].isObject() && logBody["auth"].isMember("password"))
			logBody["auth"]["password"] = "***";
		LOG_DBG << fname << path << " " << JSON::dump(logBody);
	}

	const auto restURL = dockerAgentBaseUrl();
	auto response = std::make_shared<HttpResponse>();
	std::string errorMsg = std::string("exception caught: ").append(path);
	const long effectiveTimeout = timeoutSeconds > 0 ? timeoutSeconds : DOCKER_REQUEST_TIMEOUT_SECONDS;

	// Idempotent GETs retry once (agent restart window); mutations never retry.
	const int maxAttempts = (mtd == web::http::methods::GET) ? 2 : 1;
	const auto requestStart = std::chrono::steady_clock::now();
	for (int attempt = 1; attempt <= maxAttempts; attempt++)
	{
		try
		{
			const auto ssl = dockerAgentSslConfig();
			response = RestClient::request(restURL, mtd, wrapperPath, bodyContent, header, query, effectiveTimeout,
										   ssl ? &*ssl : nullptr);
			// A transport failure returns normally with status 0; retry it like the exception path.
			if (response->statusCode != 0 || attempt == maxAttempts)
				break;
		}
		catch (const std::exception &ex)
		{
			errorMsg = ex.what();
			LOG_ERR << fname << path << " got exception: " << ex.what();
			if (attempt < maxAttempts)
				continue;
			response->statusCode = web::http::status_codes::ServiceUnavailable;
			response->text = errorMsg;
		}
		catch (...)
		{
			LOG_ERR << fname << "Unknown exception on request <" << path << ">";
			if (attempt < maxAttempts)
				continue;
			response->statusCode = web::http::status_codes::ServiceUnavailable;
			response->text = errorMsg;
		}
	}
	// Never leave a fake status 0 success behind.
	if (response->statusCode == 0)
	{
		response->statusCode = web::http::status_codes::ServiceUnavailable;
		response->text = "connection to the agent container service failed";
	}
	LOG_DBG << fname << path << " status <" << response->statusCode << "> took <"
			<< std::chrono::duration<double>(std::chrono::steady_clock::now() - requestStart).count() << "s>";
	return response;
}

// PID 1 (init/systemd) means no real host PID was exposed: report INVALID_PID.
pid_t DockerApiProcess::getpid() const
{
	if (AppProcess::getpid() == 1)
	{
		return INVALID_PID;
	}
	return AppProcess::getpid();
}

std::string DockerApiProcess::containerId() const
{
	std::lock_guard guard(m_dockerMutex);
	return m_containerId;
}

int DockerApiProcess::returnValue() const
{
	const static char fname[] = "DockerApiProcess::returnValue() ";

	// The recorded exit code survives container removal; only an unobserved exit falls back to a live inspect.
	if (exitObserved())
		return AppProcess::returnValue();

	const auto containerId = this->containerId();
	if (!containerId.empty())
	{
		const auto state = this->inspectState(containerId);
		if (state)
			return (*state)["exitCode"].asInt();

		LOG_WAR << fname << "Failed to get exit code for container <" << containerId << ">";
		return DOCKER_COMMAND_ERROR;
	}
	return AppProcess::returnValue();
}

bool DockerApiProcess::oomKilled() const
{
	return m_oomKilled.load(std::memory_order_acquire);
}

const std::string DockerApiProcess::getOutputMsg(long *position, int maxSize, bool readLine, bool *moreAfter)
{
	if (moreAfter)
		*moreAfter = false;
	const auto containerId = this->containerId();
	if (!containerId.empty())
	{
		std::map<std::string, std::string> query{{"tail", readLine ? "1" : "all"}};
		if (position && *position > 0)
			query["sinceNs"] = std::to_string(*position);
		// Cap the agent-side fetch at the requested page: an unbounded log stream is the memory
		// amplifier when a stalled cursor keeps re-reading the whole remaining log.
		if (!readLine && maxSize > 0)
			query["bytesLimit"] = std::to_string(maxSize);
		auto resp = requestDockerAgent(web::http::methods::GET, Utility::stringFormat("/%s/logs", containerId.c_str()),
									   std::move(query), nullptr);
		if (resp->statusCode != web::http::status_codes::OK)
		{
			LOG_WAR << "DockerApiProcess::getOutputMsg() log fetch failed <" << resp->statusCode << ">";
			// An error body is not application output; fall back to the archived stdout file.
			return AppProcess::getOutputMsg(position, maxSize, readLine);
		}

		// Each entry: {payload, docker epoch-ns cursor, output start offset, payload end offset}.
		std::vector<std::tuple<std::string, long, size_t, size_t>> lines;
		const auto parsed = JSON::parse(resp->text, nullptr);
		bool logTruncated = parsed.isObject() && HAS_JSON_FIELD(parsed, "more") && parsed["more"].isBool() &&
							parsed["more"].asBool();
		if (parsed.isObject() && parsed["lines"].isArray())
		{
			for (const auto &line : parsed["lines"])
			{
				if (!line.isObject() || !HAS_JSON_FIELD(line, "text"))
					continue;
				const auto ns = HAS_JSON_FIELD(line, "ns") && line["ns"].isIntegral() ? line["ns"].asInt64() : -1;
				lines.emplace_back(GET_JSON_STR_VALUE(line, "text"), static_cast<long>(ns), 0, 0);
			}
		}
		// docker's since filter is inclusive: lines stamped exactly at the cursor come back on every
		// read, so skip the count already handed out with that cursor.
		size_t skip = 0;
		bool resumedAtCursor = false;
		{
			std::lock_guard guard(m_dockerMutex);
			if (position && *position > 0 && *position == m_outputCursorNs)
			{
				resumedAtCursor = true;
				while (skip < lines.size() && static_cast<size_t>(m_outputCursorDups) > skip &&
					   std::get<1>(lines[skip]) == *position)
					++skip;
			}
		}
		std::string output;
		for (size_t i = skip; i < lines.size(); ++i)
		{
			auto &[payload, nanos, start, payloadEnd] = lines[i];
			start = output.size();
			output += payload;
			payloadEnd = output.size();
			output += '\n';
		}
		size_t frontCut = 0;
		if (readLine)
		{
			const auto newline = output.find('\n');
			if (newline != std::string::npos)
				output.resize(newline);
		}
		else if (maxSize > 0 && output.size() > static_cast<size_t>(maxSize))
			output.resize(static_cast<size_t>(maxSize));
		else if (maxSize < 0 && output.size() > static_cast<size_t>(-maxSize))
		{
			frontCut = output.size() - static_cast<size_t>(-maxSize);
			output.erase(0, frontCut);
		}
		// The cursor advances only to fully delivered lines; truncated ones re-deliver on the next poll.
		if (position)
		{
			for (const auto &[payload, nanos, start, payloadEnd] : lines)
			{
				if (nanos < 0 || nanos <= *position)
					continue;
				// Fully delivered: neither end truncated nor beginning cut off.
				if (start >= frontCut && payloadEnd <= output.size())
					*position = nanos;
			}
			// Count what this read handed out at the returned cursor; the next inclusive read skips it.
			size_t delivered = 0;
			for (size_t i = skip; i < lines.size(); ++i)
			{
				const auto &[payload, nanos, start, payloadEnd] = lines[i];
				if (nanos == *position && start >= frontCut && payloadEnd <= output.size())
					++delivered;
			}
			std::lock_guard guard(m_dockerMutex);
			// Accumulate only when this read resumed at the tracked cursor and it did not advance;
			// any other read re-counts from scratch.
			m_outputCursorDups = resumedAtCursor && *position == m_outputCursorNs
									 ? m_outputCursorDups + static_cast<int>(delivered)
									 : static_cast<int>(delivered);
			m_outputCursorNs = *position;
		}
		if (moreAfter)
			*moreAfter = logTruncated;
		return output;
	}

	if (const auto archiveFile = this->stdoutArchiveFile(); !archiveFile.empty())
	{
		try
		{
			return !readLine ? Utility::readFilePage(archiveFile, position, maxSize)
							 : Utility::readFileCpp(archiveFile, position, maxSize, readLine);
		}
		catch (const std::invalid_argument &)
		{
			// A container-log cursor is a nanosecond stamp, not a byte offset: restart the read instead of failing.
			if (position)
				*position = 0;
			return !readLine ? Utility::readFilePage(archiveFile, position, maxSize)
							 : Utility::readFileCpp(archiveFile, position, maxSize, readLine);
		}
	}

	// No container is left (stopped or never created): output lives in the terminate-time archive under this run's
	// stdout slot; the base fallback reads the path attach() left behind, which is empty for container runs.
	try
	{
		return AppProcess::getOutputMsg(position, maxSize, readLine);
	}
	catch (const std::invalid_argument &)
	{
		// Same cursor-space rule as the archive branch above: a runtime ns cursor cannot address the
		// byte-offset file the stop switched to, so restart the read instead of a permanent 417.
		if (position)
			*position = 0;
		return AppProcess::getOutputMsg(position, maxSize, readLine);
	}
}

void DockerApiProcess::waitOutputDrained(std::int64_t diedAtNs)
{
	const static char fname[] = "DockerApiProcess::waitOutputDrained() ";
	const auto containerId = this->containerId();
	if (containerId.empty() || running())
		return;
	// The die report can beat the engine's stdout copy into the log: wait until the log tail stamp
	// reaches the exit (stamps mark the copy moment); an idle tail covers writes stamped before it.
	size_t previousSize = 0;
	std::int64_t previousTailNs = -1;
	int stableProbes = 0;
	for (int probe = 0; probe < OUTPUT_DRAIN_MAX_PROBES; ++probe)
	{
		const auto resp = requestDockerAgent(web::http::methods::GET, Utility::stringFormat("/%s/logs", containerId.c_str()),
											 {{"tail", "all"}, {"bytesLimit", std::to_string(APP_STD_OUT_VIEW_DEFAULT_SIZE)}},
											 nullptr);
		if (resp->statusCode != web::http::status_codes::OK)
		{
			LOG_WAR << fname << "log probe failed <" << resp->statusCode << ">, continuing with the drained state";
			return;
		}
		const auto logs = JSON::parse(resp->text, nullptr);
		const auto fetched = joinLogLines(logs);
		if (fetched.size() >= static_cast<size_t>(APP_STD_OUT_VIEW_DEFAULT_SIZE))
			return;
		std::int64_t tailNs = 0;
		if (logs.isObject() && logs["lines"].isArray())
			for (const auto &line : logs["lines"])
				if (line.isObject() && HAS_JSON_FIELD(line, "ns") && line["ns"].isIntegral())
					tailNs = std::max(tailNs, line["ns"].asInt64());
		if (tailNs >= diedAtNs - OUTPUT_DRAIN_STAMP_SLACK_NS)
			return;
		if (fetched.size() == previousSize && tailNs == previousTailNs)
		{
			if (++stableProbes >= OUTPUT_DRAIN_STABLE_PROBES)
				return;
		}
		else
		{
			stableProbes = 0;
			previousSize = fetched.size();
			previousTailNs = tailNs;
		}
		std::this_thread::sleep_for(OUTPUT_DRAIN_PROBE_INTERVAL);
	}
	LOG_WAR << fname << "log drain still growing after the probe budget, replying with what arrived";
}

std::optional<int> DockerApiProcess::execHealthProbe(const std::string &cmd)
{
	const static char fname[] = "DockerApiProcess::execHealthProbe() ";
	const auto containerId = this->containerId();
	if (containerId.empty() || cmd.empty())
		return std::nullopt;

	// The agent owns the exec protocol; the daemon sends the parsed argv.
	Json::Value body;
	auto cmdArray = Json::Value(Json::arrayValue);
	for (const auto &arg : Utility::str2argv(cmd))
		cmdArray.append(std::string(arg));
	body["cmd"] = std::move(cmdArray);

	auto resp =
		requestDockerAgent(web::http::methods::POST, Utility::stringFormat("/%s/exec", containerId.c_str()), {}, &body);
	if (resp->statusCode != web::http::status_codes::OK)
	{
		LOG_WAR << fname << "exec probe failed <" << resp->statusCode << ">: " << resp->text.substr(0, 200);
		return std::nullopt;
	}
	const auto result = JSON::parse(resp->text, nullptr);
	if (HAS_JSON_FIELD(result, "exitCode") && result["exitCode"].isIntegral())
		return result["exitCode"].asInt();
	LOG_WAR << fname << "exec result unavailable: " << resp->text.substr(0, 200);
	return std::nullopt;
}

void DockerApiProcess::reportBackendExit()
{
	const auto containerId = this->containerId();
	if (containerId.empty())
	{
		onExit(returnValue());
		return;
	}

	// The marker demotion may suppress the next poll until this ages past the backstop.
	m_lastBackendPollMs.store(
		std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(),
		std::memory_order_release);

	// Docker decides; a channel failure never fabricates an exit.
	const auto state = this->inspectState(containerId);
	if (!state)
	{
		LOG_WAR << "DockerApiProcess::reportBackendExit() inspect failed for <" << containerId << ">";
		return;
	}
	if ((*state)["running"].asBool())
	{
		m_containerRunning.store(true, std::memory_order_release);
		return;
	}
	m_containerRunning.store(false, std::memory_order_release);
	onExit((*state)["exitCode"].asInt());
}

void DockerApiProcess::adoptRecoveredContainer()
{
	const static char fname[] = "DockerApiProcess::adoptRecoveredContainer() ";
	if (!containerId().empty())
		return;

	auto resp =
		requestDockerAgent(web::http::methods::GET, Utility::stringFormat("/%s", m_containerName.c_str()), {}, nullptr);
	if (resp->statusCode != web::http::status_codes::OK)
		return;
	const auto inspect = JSON::parse(resp->text, nullptr);
	if (!inspect.isObject() || !HAS_JSON_FIELD(inspect, "labels") || !inspect["labels"].isObject())
		return;
	const auto &labels = inspect["labels"];
	// Same ownership proof the agent's run operation applies: only a container labeled for this app is adopted.
	if (GET_JSON_STR_VALUE(labels, DOCKER_LABEL_MANAGED) != "true" ||
		GET_JSON_STR_VALUE(labels, DOCKER_LABEL_APP) != legacyContainerName() ||
		GET_JSON_STR_VALUE(labels, DOCKER_LABEL_NODE) != dockerNodeIdentity())
		return;
	if (!HAS_JSON_FIELD(inspect, "running") || !inspect["running"].isBool())
		return;

	const auto running = GET_JSON_BOOL_VALUE(inspect, "running");
	setContainerId(HAS_JSON_FIELD(inspect, "id") && inspect["id"].isString() ? GET_JSON_STR_VALUE(inspect, "id")
																			 : m_containerName);
	m_containerRunning.store(running, std::memory_order_release);
	m_hostPidVisible.store(AppProcess::running(), std::memory_order_release);
	LOG_INF << fname << "adopted recovered container <" << m_containerName << "> (running: <" << running
			<< ">) for application <" << legacyContainerName() << ">";
}

std::optional<int> DockerApiProcess::containerHealthVerdict()
{
	const static char fname[] = "DockerApiProcess::containerHealthVerdict() ";
	const auto containerId = this->containerId();
	if (containerId.empty())
		return std::nullopt;

	// Fail closed: a channel failure is not proof of health.
	const auto state = this->inspectState(containerId);
	if (!state)
	{
		LOG_WAR << fname << "container inspect failed, marking unhealthy";
		return 1;
	}
	// A stopped container keeps its last Health; reading it would bounce a dead app back to healthy.
	if (!(*state)["running"].asBool())
		return 1;
	// Health exists only when the image defines a HEALTHCHECK.
	if (!HAS_JSON_FIELD(*state, "health"))
		return std::nullopt;

	const auto status = GET_JSON_STR_VALUE(*state, "health");
	if (status == "healthy")
		return 0;
	if (status == "unhealthy")
		return 1;
	// "starting" gets docker's own start-period leniency.
	if (status == "starting")
		return 0;
	LOG_WAR << fname << "unknown HEALTHCHECK status <" << status << ">";
	return std::nullopt;
}

bool DockerApiProcess::running() const
{
	if (m_pullInFlight.load(std::memory_order_acquire))
		return true;
	{
		std::lock_guard guard(m_dockerMutex);
		if (!m_containerId.empty() && !m_hostPidVisible.load(std::memory_order_acquire))
			return m_containerRunning.load(std::memory_order_acquire);
	}
	return AppProcess::running();
}

pid_t DockerApiProcess::startImpl(std::string cmd, std::string execUser, std::string workDir,
								  std::map<std::string, std::string> envMap, std::shared_ptr<ResourceLimitation> limit,
								  const std::string &stdoutFile, const Json::Value &stdinFileContent, int maxStdoutSize,
								  bool stdinPipe, const SandboxSpec &sandbox)
{
	const static char fname[] = "DockerApiProcess::startImpl() ";
	LOG_DBG << fname << "Entered";
	// stdinPipe is rejected at registration; a container is isolated by Docker, never by Landlock.
	(void)stdinPipe;
	(void)sandbox;
	{
		std::lock_guard guard(m_dockerMutex);
		m_stdoutFile = stdoutFile;
	}

	// Fail here: with the service off, the forwarded 404 would read as "image missing".
	if (const auto unavailable = dockerUnavailableReason(); !unavailable.empty())
	{
		LOG_WAR << fname << "cannot start container application: " << unavailable;
		setStartError(unavailable + " — this application runs in a Docker container");
		return INVALID_PID;
	}

	auto resp = requestDockerAgent(web::http::methods::GET, "/image", {{"ref", m_dockerImage}}, nullptr);
	// On-demand runs never pull; managed applications arm the pull as an intermediate run.
	if (resp->statusCode == web::http::status_codes::NotFound)
	{
		if (const auto ownerApplication = owner().lock(); ownerApplication && ownerApplication->isOneShot())
		{
			auto msg = std::string("image <") + m_dockerImage +
					   "> is not present locally; an on-demand run does not pull — register the application to "
					   "pull first or pre-pull the image";
			LOG_WAR << fname << msg;
			setStartError(msg);
			return INVALID_PID;
		}
		int pullTimeout = DEFAULT_PULL_TIMEOUT_SECONDS;
		if (const auto timeoutSetting = envMap.find(ENV_APPMESH_DOCKER_IMG_PULL_TIMEOUT); timeoutSetting != envMap.end())
		{
			try
			{
				const auto parsed = std::stoi(timeoutSetting->second);
				if (parsed > 0)
					pullTimeout = parsed;
			}
			catch (const std::exception &)
			{
				LOG_WAR << fname << "ignored invalid " << ENV_APPMESH_DOCKER_IMG_PULL_TIMEOUT << " <"
						<< timeoutSetting->second << ">, using default <" << pullTimeout << "> seconds";
			}
		}
		startApiImagePull(std::move(envMap), pullTimeout, stdoutFile);
		return INVALID_PID;
	}
	if (resp->statusCode != web::http::status_codes::OK)
	{
		LOG_WAR << fname << "Docker image check failed with status <" << resp->statusCode << ">: " << resp->text;
		setStartError(resp->text.empty() ? "Docker container service is unavailable" : resp->text);
		return INVALID_PID;
	}

	if (!stdinFileContent.isNull() && !stdinFileContent.isObject())
	{
		auto msg = std::string("input error format of metadata, should be a JSON format for Docker container definition: ") +
				   JSON::dump(stdinFileContent);
		LOG_WAR << fname << msg;
		setStartError(msg);
		return INVALID_PID;
	}

	// First-class fields were compiled into metadata by the application; labels are stamped agent-side.
	auto createBody = stdinFileContent.isObject() ? stdinFileContent : Json::Value(Json::objectValue);
	const auto normalizationFindings = normalizeDockerCreateBody(createBody);

	if (cmd.length())
	{
		createBody["Cmd"] = JSON::toJsonArray(Utility::str2argv(cmd));
	}

	if (m_dockerImage.length())
	{
		createBody["Image"] = std::string(m_dockerImage);
	}

	// Container user follows the application's execution_user, the intuitive mapping; an explicit metadata User still wins.
	if (execUser.length() && !HAS_JSON_FIELD(createBody, "User"))
	{
		createBody["User"] = execUser;
	}

	if (workDir.length())
	{
		createBody["WorkingDir"] = workDir;
	}

	if (envMap.size())
	{
		// Metadata Env entries survive; task-provided env (--env/--secret-env) overlays by key and wins.
		std::map<std::string, std::string> merged;
		if (HAS_JSON_FIELD(createBody, "Env") && createBody["Env"].isArray())
		{
			for (const auto &entry : createBody["Env"])
			{
				if (!entry.isString())
					continue;
				const auto text = entry.asString();
				const auto sep = text.find('=');
				if (sep == std::string::npos)
					continue;
				merged[text.substr(0, sep)] = text.substr(sep + 1);
			}
		}
		for (const auto &[key, value] : envMap)
			merged[key] = value;
		auto array = Json::Value(Json::arrayValue);
		for (const auto &[key, value] : merged)
		{
			if (isDaemonOnlyDockerEnv(key))
				continue;
			array.append(key + "=" + value);
		}
		createBody["Env"] = array;
	}

	if (HAS_JSON_FIELD(createBody, "HostConfig") && !createBody["HostConfig"].isObject())
	{
		setStartError("Docker HostConfig must be a JSON object");
		return INVALID_PID;
	}
	auto hostConfig = HAS_JSON_FIELD(createBody, "HostConfig") ? createBody["HostConfig"] : Json::Value(Json::objectValue);

	if (limit)
	{
		constexpr int64_t MB = 1024LL * 1024LL;
		if (limit->m_memoryMb > 0)
			hostConfig["Memory"] = static_cast<int64_t>(limit->m_memoryMb) * MB;
		if (limit->m_memoryVirtSpecified)
			hostConfig["MemorySwap"] = static_cast<int64_t>(limit->m_memoryVirtMb) * MB;
		if (limit->m_cpuShares > 0)
			hostConfig["CpuShares"] = (limit->m_cpuShares);
		if (limit->m_cpuCores > 0)
			hostConfig["NanoCPUs"] = static_cast<int64_t>(limit->m_cpuCores * 1e9);
	}

	// Keep the stopped container until its final state/logs are inspected.
	hostConfig["AutoRemove"] = false;
	Json::Value restartPolicy;
	restartPolicy["Name"] = "no";
	hostConfig["RestartPolicy"] = restartPolicy;
	createBody["HostConfig"] = hostConfig;

	// Shell mode's generated script never travels as a host bind (invisible to a docker.sock /
	// sibling dockerd): it is inlined into the command instead.
	inlineShellScriptCmd(createBody);

	const auto ownerApplication = owner().lock();
	std::string workspaceRoot, hostWorkspaceRoot;
	if (ownerApplication && !ownerApplication->isSystemProtected())
	{
		workspaceRoot = ownerApplication->sandboxWorkdir();
		hostWorkspaceRoot = hostWorkspaceRootFor(workspaceRoot);
	}
	// Docker.HostSecurityPolicy: audited or rejected before the container exists.
	auto findings = dockerHostSecurityFindings(createBody, workspaceRoot, hostWorkspaceRoot);
	findings.insert(findings.begin(), normalizationFindings.begin(), normalizationFindings.end());
	const auto policy = Configuration::instance()->getDockerHostSecurityPolicy();
	if (policy != "off" && !findings.empty())
	{
		std::string joined;
		for (const auto &f : findings)
			joined += (joined.empty() ? "" : "; ") + f;
		if (policy == "enforce")
		{
			setStartError("Docker.HostSecurityPolicy=enforce rejected the container definition: " + joined, true);
			LOG_WAR << fname << startError();
			this->detach();
			return INVALID_PID;
		}
		LOG_WAR << fname << "Docker.HostSecurityPolicy=audit: container <" << m_containerName << "> uses " << joined;
	}
	Json::Value runRequest;
	runRequest["name"] = m_containerName;
	runRequest["app"] = legacyContainerName();
	runRequest["legacyName"] = legacyContainerName();
	// A managed application re-binds to a still-running orphan of its own instead of replacing it,
	// so a node crash keeps the container and its in-container state.
	runRequest["adoptRunning"] = ownerApplication && !ownerApplication->isOneShot();
	runRequest["graceSeconds"] = stopGraceSeconds();
	runRequest["createBody"] = createBody;
	// One signed call: owned leftovers removed, container created, started, inspected.
	resp = requestDockerAgent(web::http::methods::POST, "/run", {}, &runRequest);
	if (resp->statusCode != web::http::status_codes::OK)
	{
		LOG_WAR << fname << "container run failed <" << resp->text << ">";
		setStartError(resp->text);
		this->detach();
		terminate();
		return this->getpid();
	}

	const auto runResponse = JSON::parse(resp->text, nullptr);
	const auto replacedLogs = GET_JSON_STR_VALUE(runResponse, "replacedLogs");
	// The replaced leftover's final logs precede this run's own output.
	if (!stdoutFile.empty() && !replacedLogs.empty())
	{
		appendToFile(stdoutFile, replacedLogs);
	}

	const auto containerId = GET_JSON_STR_VALUE(runResponse, "id");
	setContainerId(containerId.empty() ? m_containerName : containerId);
	if (GET_JSON_BOOL_VALUE(runResponse, "adopted"))
		LOG_INF << fname << "adopted running orphan container <" << m_containerName << "> for application <"
				<< legacyContainerName() << ">";

	if (!GET_JSON_BOOL_VALUE(runResponse, "running"))
	{
		const int exitCode = HAS_JSON_FIELD(runResponse, "exitCode") && runResponse["exitCode"].isIntegral()
								 ? runResponse["exitCode"].asInt()
								 : DOCKER_COMMAND_ERROR;
		LOG_INF << fname << "container <" << m_containerName << "> completed before host PID inspection, exit code <"
				<< exitCode << ">";
		reportEarlyExit(exitCode);
		return INVALID_PID;
	}

	const auto pid = runResponse["pid"].isIntegral() ? runResponse["pid"].asInt64() : 0;
	if (pid > 1 && pid <= std::numeric_limits<pid_t>::max())
	{
		this->attach(static_cast<pid_t>(pid));
		// A containerized daemon cannot see sibling containers' host PIDs; Docker's own state becomes
		// the liveness authority (needsAlwaysExitPoll / reportBackendExit).
		m_hostPidVisible.store(AppProcess::running(), std::memory_order_release);
		m_containerRunning.store(true, std::memory_order_release);
		LOG_INF << fname << "started pid <" << pid << "> (visible: " << m_hostPidVisible.load(std::memory_order_acquire)
				<< ") for container: " << m_containerName;
		return this->getpid();
	}

	setStartError("container reported running without a valid host pid");
	LOG_WAR << fname << startError();
	this->detach();
	terminate();
	return this->getpid();
}

bool DockerApiProcess::terminateImpl()
{
	const static char fname[] = "DockerApiProcess::terminateImpl() ";

	// A pull in flight has no container; the cancel flag ends its bounded request silently.
	m_pullCancelled.store(true, std::memory_order_release);

	auto containerId = takeContainerId();
	// A pull thread owns its own exit; the native fallback takes the OS answer.
	if (containerId.empty())
		return AppProcess::terminateImpl();

	// Graceful stop — SIGTERM first; docker returns as soon as the container exits.
	const auto grace = stopGraceSeconds();
	Json::Value stopBody;
	stopBody["graceSeconds"] = grace;
	auto resp = requestDockerAgent(web::http::methods::POST, Utility::stringFormat("/%s/stop", containerId.c_str()), {},
								   &stopBody, grace + DOCKER_REQUEST_TIMEOUT_SECONDS);
	if (resp->statusCode >= web::http::status_codes::BadRequest && resp->statusCode != web::http::status_codes::NotFound)
	{
		// Never fall back to the host PID (exit handling may have reused it); the kill + delete below is the backstop.
		LOG_WAR << fname << "Graceful stop of container <" << containerId << "> failed <" << resp->text << ">";
	}

	// Persist the container's final logs before the delete removes them.
	archiveContainerLogs(containerId);

	// Kill only if still running: every stop of a completed run would otherwise log docker's "is not running" noise.
	const auto state = this->inspectState(containerId);
	if (!state || (*state)["running"].asBool())
	{
		resp = requestDockerAgent(web::http::methods::POST, Utility::stringFormat("/%s/kill", containerId.c_str()), {},
								  nullptr);

		if (resp->statusCode >= web::http::status_codes::BadRequest && resp->statusCode != web::http::status_codes::NotFound)
		{
			LOG_WAR << fname << "Kill container <" << containerId << "> failed <" << resp->text << ">";
		}
	}

	resp = requestDockerAgent(web::http::methods::DEL, Utility::stringFormat("/%s", containerId.c_str()),
							  {{"force", "1"}, {"volumes", "1"}}, nullptr);

	if (resp->statusCode >= web::http::status_codes::BadRequest && resp->statusCode != web::http::status_codes::NotFound)
	{
		LOG_WAR << fname << "Delete container <" << containerId << "> failed <" << resp->text << ">";
	}

	this->detach();
	return true;
}

void DockerApiProcess::startApiImagePull(std::map<std::string, std::string> envMap, int pullTimeoutSeconds,
										 const std::string &stdoutFile)
{
	const static char fname[] = "DockerApiProcess::startApiImagePull() ";

	LOG_INF << fname << "pulling image <" << m_dockerImage << "> via the agent, timeout <" << pullTimeoutSeconds << ">s";

	m_pullCancelled.store(false, std::memory_order_release);
	m_pullInFlight.store(true, std::memory_order_release);
	// Accepted run without a PID — the early-exit handshake; the pull thread owns the report.
	resolveStart(true, INVALID_PID);

	// The thread holds the only strong self reference until its request ends.
	auto self = std::dynamic_pointer_cast<DockerApiProcess>(shared_from_this());
	std::thread(
		[self = std::move(self), envMap = std::move(envMap), pullTimeoutSeconds, stdoutFile]() mutable
		{
			const static char pullName[] = "DockerApiProcess::imagePullThread ";

			// A stop that raced this thread must not launch the pull; the exit report still fires.
			if (self->m_pullCancelled.load(std::memory_order_acquire))
			{
				self->setStartError("image pull cancelled");
				self->onExit(1);
				self->m_pullInFlight.store(false, std::memory_order_release);
				return;
			}

			std::string pullError;
			std::string progressDump;
			try
			{
			// Registry secrets stay daemon-side in the request body; a same-reference pull collapses agent-side.
				Json::Value body;
				body["ref"] = self->m_dockerImage;
				body["timeoutSeconds"] = pullTimeoutSeconds;
				if (const auto user = envMap.find(ENV_APPMESH_DOCKER_REGISTRY_USER);
					user != envMap.end() && !user->second.empty())
				{
					Json::Value auth;
					auth["username"] = user->second;
					if (const auto password = envMap.find(ENV_APPMESH_DOCKER_REGISTRY_PASSWORD); password != envMap.end())
						auth["password"] = password->second;
					if (const auto server = envMap.find(ENV_APPMESH_DOCKER_REGISTRY_SERVER);
						server != envMap.end() && !server->second.empty())
						auth["server"] = server->second;
					body["auth"] = auth;
				}

				const auto resp = requestDockerAgent(web::http::methods::POST, "/image/ensure", {}, &body,
													 pullTimeoutSeconds + PULL_REQUEST_TIMEOUT_MARGIN_SECONDS);
				if (resp->statusCode != web::http::status_codes::OK)
				{
					pullError = Utility::stringFormat("image pull failed with status <%ld>: %s", resp->statusCode,
													  resp->text.substr(0, 512).c_str());
				}
				else
				{
					const auto result = JSON::parse(resp->text, nullptr);
					progressDump = GET_JSON_STR_VALUE(result, "progress");
					if (HAS_JSON_FIELD(result, "ok") && !result["ok"].asBool())
						pullError = "image pull failed: " + GET_JSON_STR_VALUE(result, "error");
				}
			}
			catch (const std::exception &ex)
			{
				pullError = std::string("image pull request failed: ") + ex.what();
			}
			catch (...)
			{
				pullError = "image pull request failed with an unknown exception";
			}

			if (!stdoutFile.empty() && !progressDump.empty() && !self->m_pullCancelled.load(std::memory_order_acquire))
			{
				appendToFile(stdoutFile, progressDump);
			}

			const int exitCode = pullError.empty() ? 0 : 1;
			if (!pullError.empty())
			{
				LOG_WAR << pullName << pullError;
				self->setStartError(pullError);
			}
			else
				LOG_INF << pullName << "image <" << self->m_dockerImage << "> pulled, progress bytes <"
						<< progressDump.size() << ">, stdout file <" << (stdoutFile.empty() ? "<none>" : stdoutFile) << ">";

			// The only exit report this PID-less run ever gets.
			self->onExit(exitCode);
			self->m_pullInFlight.store(false, std::memory_order_release);
		})
		.detach();
}

void DockerApiProcess::archiveContainerLogs(const std::string &containerId)
{
	const static char fname[] = "DockerApiProcess::archiveContainerLogs() ";
	const auto stdoutFile = this->stdoutArchiveFile();
	if (stdoutFile.empty() || containerId.empty())
		return;
	try
	{
		// The archive is the only surviving copy after the container is removed: fetch everything,
		// bounded like the live stdout file.
		constexpr size_t ARCHIVE_MAX_BYTES = APP_STD_OUT_MAX_FILE_SIZE;
		auto resp = requestDockerAgent(web::http::methods::GET, Utility::stringFormat("/%s/logs", containerId.c_str()),
									   {{"tail", "all"}}, nullptr);
		if (resp->statusCode == web::http::status_codes::OK)
		{
			auto output = joinLogLines(JSON::parse(resp->text, nullptr));
			if (output.size() > ARCHIVE_MAX_BYTES)
				output.erase(0, output.size() - ARCHIVE_MAX_BYTES);
			if (!output.empty())
			{
				appendToFile(stdoutFile, output);
			}
		}
		else
			LOG_WAR << fname << "log fetch failed <" << resp->statusCode << ">, archive skipped";
	}
	catch (const std::exception &ex)
	{
		LOG_WAR << fname << "failed: " << ex.what();
	}
}

std::optional<Json::Value> DockerApiProcess::inspectState(const std::string &idOrName) const
{
	auto resp = requestDockerAgent(web::http::methods::GET, Utility::stringFormat("/%s", idOrName.c_str()), {}, nullptr);
	if (resp->statusCode != web::http::status_codes::OK)
		return std::nullopt;
	auto state = JSON::parse(resp->text, nullptr);
	if (!state.isObject() || !HAS_JSON_FIELD(state, "running") || !state["running"].isBool())
	{
		LOG_WAR << "DockerApiProcess::inspectState() unparseable inspect response for <" << idOrName << ">";
		return std::nullopt;
	}
	if (!HAS_JSON_FIELD(state, "exitCode") || !state["exitCode"].isIntegral())
		state["exitCode"] = DOCKER_COMMAND_ERROR;
	// Stamp the OOM flag before callers remove the container; only a positive report sticks.
	if (HAS_JSON_FIELD(state, "OOMKilled") && state["OOMKilled"].isBool() && state["OOMKilled"].asBool())
		m_oomKilled.store(true, std::memory_order_release);
	return state;
}

// The agent's log projection joined back into plain text (timestamps dropped).
std::string DockerApiProcess::joinLogLines(const Json::Value &logs)
{
	if (!logs.isObject() || !logs["lines"].isArray())
		return {};
	std::string output;
	for (const auto &line : logs["lines"])
	{
		if (!line.isObject() || !HAS_JSON_FIELD(line, "text"))
			continue;
		output += GET_JSON_STR_VALUE(line, "text");
		output += '\n';
	}
	return output;
}

std::string DockerApiProcess::stdoutArchiveFile() const
{
	std::lock_guard guard(m_dockerMutex);
	return m_stdoutFile;
}

int DockerApiProcess::stopGraceSeconds() const
{
	if (const auto ownerApplication = owner().lock())
	{
		const auto grace = ownerApplication->stopGraceSeconds();
		if (grace > 0)
			return grace;
	}
	return 10;
}

void DockerApiProcess::setContainerId(const std::string &containerId)
{
	std::lock_guard guard(m_dockerMutex);
	m_containerId = containerId;
}

std::string DockerApiProcess::takeContainerId()
{
	std::lock_guard guard(m_dockerMutex);
	auto containerId = std::move(m_containerId);
	m_containerId.clear();
	return containerId;
}

bool DockerApiProcess::needsAlwaysExitPoll() const
{
	std::lock_guard guard(m_dockerMutex);
	return !m_containerId.empty() && !m_hostPidVisible.load(std::memory_order_acquire);
}

bool DockerApiProcess::backendLivenessPollDue() const
{
	if (!needsAlwaysExitPoll())
		return false;
	const auto now =
		std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
	return now - m_lastBackendPollMs.load(std::memory_order_acquire) >= CONTAINER_EVENTS_BACKSTOP_MS;
}

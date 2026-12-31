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
	constexpr long PULL_REQUEST_TIMEOUT_MARGIN_SECONDS = 15;

	constexpr const char *const CONTAINER_SERVICE_BASE = "/appmesh/container";

	bool isDaemonOnlyDockerEnv(const std::string &name)
	{
		return name == ENV_APPMESH_DOCKER_REGISTRY_SERVER || name == ENV_APPMESH_DOCKER_REGISTRY_USER ||
			   name == ENV_APPMESH_DOCKER_REGISTRY_PASSWORD;
	}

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
			const auto text = Utility::strTolower(opt.asString());
			if (text.find("unconfined") != std::string::npos || text.find("label=disable") == 0 ||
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

std::string DockerApiProcess::namespacedContainerName(const std::string &appName)
{
	return "appmesh-" + dockerNodeIdentity() + "-" + appName;
}

namespace
{
	std::atomic<int64_t> g_containerEventsAliveMs{0};
	constexpr int64_t CONTAINER_EVENTS_FRESH_MS = 90 * 1000;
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

	try
	{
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

	const int maxAttempts = (mtd == web::http::methods::GET) ? 2 : 1;
	const auto requestStart = std::chrono::steady_clock::now();
	for (int attempt = 1; attempt <= maxAttempts; attempt++)
	{
		try
		{
			const auto ssl = dockerAgentSslConfig();
			response = RestClient::request(restURL, mtd, wrapperPath, bodyContent, header, query, effectiveTimeout,
										   ssl ? &*ssl : nullptr);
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
	if (response->statusCode == 0)
	{
		response->statusCode = web::http::status_codes::ServiceUnavailable;
		response->text = "connection to the agent container service failed";
	}
	LOG_DBG << fname << path << " status <" << response->statusCode << "> took <"
			<< std::chrono::duration<double>(std::chrono::steady_clock::now() - requestStart).count() << "s>";
	return response;
}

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

const std::string DockerApiProcess::getOutputMsg(long *position, int maxSize, bool readLine)
{
	const auto containerId = this->containerId();
	if (!containerId.empty())
	{
		std::map<std::string, std::string> query{{"tail", readLine ? "1" : "all"}};
		if (position && *position > 0)
			query["sinceNs"] = std::to_string(*position);
		auto resp = requestDockerAgent(web::http::methods::GET, Utility::stringFormat("/%s/logs", containerId.c_str()),
									   std::move(query), nullptr);
		if (resp->statusCode != web::http::status_codes::OK)
		{
			LOG_WAR << "DockerApiProcess::getOutputMsg() log fetch failed <" << resp->statusCode << ">";
			return AppProcess::getOutputMsg(position, maxSize, readLine);
		}

		std::vector<std::tuple<std::string, long, size_t, size_t>> lines;
		const auto parsed = JSON::parse(resp->text, nullptr);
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
		std::string output;
		for (auto &[payload, nanos, start, payloadEnd] : lines)
		{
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
		if (position)
		{
			for (const auto &[payload, nanos, start, payloadEnd] : lines)
			{
				if (nanos < 0 || nanos <= *position)
					continue;
				if (start >= frontCut && payloadEnd <= output.size())
					*position = nanos;
			}
		}
		return output;
	}

	if (const auto archiveFile = this->stdoutArchiveFile(); !archiveFile.empty())
	{
		try
		{
			return Utility::readFileCpp(archiveFile, position, maxSize, readLine);
		}
		catch (const std::invalid_argument &)
		{
			if (position)
				*position = 0;
			return Utility::readFileCpp(archiveFile, position, maxSize, readLine);
		}
	}

	return AppProcess::getOutputMsg(position, maxSize, readLine);
}

std::optional<int> DockerApiProcess::execHealthProbe(const std::string &cmd)
{
	const static char fname[] = "DockerApiProcess::execHealthProbe() ";
	const auto containerId = this->containerId();
	if (containerId.empty() || cmd.empty())
		return std::nullopt;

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

	m_lastBackendPollMs.store(
		std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(),
		std::memory_order_release);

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

	const auto state = this->inspectState(containerId);
	if (!state)
	{
		LOG_WAR << fname << "container inspect failed, marking unhealthy";
		return 1;
	}
	if (!(*state)["running"].asBool())
		return 1;
	if (!HAS_JSON_FIELD(*state, "health"))
		return std::nullopt;

	const auto status = GET_JSON_STR_VALUE(*state, "health");
	if (status == "healthy")
		return 0;
	if (status == "unhealthy")
		return 1;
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
	(void)stdinPipe;
	(void)sandbox;
	{
		std::lock_guard guard(m_dockerMutex);
		m_stdoutFile = stdoutFile;
	}

	if (const auto unavailable = dockerUnavailableReason(); !unavailable.empty())
	{
		LOG_WAR << fname << "cannot start container application: " << unavailable;
		setStartError(unavailable + " — this application runs in a Docker container");
		return INVALID_PID;
	}

	auto resp = requestDockerAgent(web::http::methods::GET, "/image", {{"ref", m_dockerImage}}, nullptr);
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
		auto array = Json::Value(Json::arrayValue);
		for (const auto &[key, value] : envMap)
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

	hostConfig["AutoRemove"] = false;
	Json::Value restartPolicy;
	restartPolicy["Name"] = "no";
	hostConfig["RestartPolicy"] = restartPolicy;
	createBody["HostConfig"] = hostConfig;

	inlineShellScriptCmd(createBody);

	const auto ownerApplication = owner().lock();
	std::string workspaceRoot, hostWorkspaceRoot;
	if (ownerApplication && !ownerApplication->isSystemProtected())
	{
		workspaceRoot = ownerApplication->sandboxWorkdir();
		hostWorkspaceRoot = hostWorkspaceRootFor(workspaceRoot);
	}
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
	runRequest["adoptRunning"] = ownerApplication && !ownerApplication->isOneShot();
	runRequest["graceSeconds"] = stopGraceSeconds();
	runRequest["createBody"] = createBody;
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

	m_pullCancelled.store(true, std::memory_order_release);

	auto containerId = takeContainerId();
	if (containerId.empty())
		return AppProcess::terminateImpl();

	const auto grace = stopGraceSeconds();
	Json::Value stopBody;
	stopBody["graceSeconds"] = grace;
	auto resp = requestDockerAgent(web::http::methods::POST, Utility::stringFormat("/%s/stop", containerId.c_str()), {},
								   &stopBody, grace + DOCKER_REQUEST_TIMEOUT_SECONDS);
	if (resp->statusCode >= web::http::status_codes::BadRequest && resp->statusCode != web::http::status_codes::NotFound)
	{
		LOG_WAR << fname << "Graceful stop of container <" << containerId << "> failed <" << resp->text << ">";
	}

	archiveContainerLogs(containerId);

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
	resolveStart(true, INVALID_PID);

	auto self = std::dynamic_pointer_cast<DockerApiProcess>(shared_from_this());
	std::thread(
		[self = std::move(self), envMap = std::move(envMap), pullTimeoutSeconds, stdoutFile]() mutable
		{
			const static char pullName[] = "DockerApiProcess::imagePullThread ";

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
		auto resp = requestDockerAgent(web::http::methods::GET, Utility::stringFormat("/%s/logs", containerId.c_str()),
									   {{"tail", "2000"}}, nullptr);
		if (resp->statusCode == web::http::status_codes::OK)
		{
			const auto output = joinLogLines(JSON::parse(resp->text, nullptr));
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

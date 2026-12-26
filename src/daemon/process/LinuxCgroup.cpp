// src/daemon/process/LinuxCgroup.cpp
#include "LinuxCgroup.h"

#include <algorithm>
#include <cmath>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <limits>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <vector>

#if defined(__linux__)
#include <mntent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "../../common/Utility.h"
#include "../../common/os/proc.h"

namespace
{
	constexpr const char *CGROUP_APPMESH_DIR = "appmesh";
	constexpr long long DEFAULT_CPU_WEIGHT = 100;
	constexpr long long CGROUP_V1_UNLIMITED_THRESHOLD = 9223372036854771712LL;
	std::mutex cgroupV2ManagementMutex;
#if defined(__linux__)
	// These helpers are only referenced from the __linux__ code paths below;
	// without the guard the non-Linux builds warn about unused symbols.
	constexpr long long MIN_MEMORY_LIMIT_BYTES = 4 * 1024 * 1024; // 4 MB minimum
	std::once_flag cgroupV1MountOnce;
	std::once_flag cgroupV2MountOnce;
#endif // defined(__linux__)

	/// Parse a decimal CPU index; nullopt when it does not fit in int.
	std::optional<int> parseCpuIndex(const std::string &text)
	{
		char *end = nullptr;
		errno = 0;
		const long value = std::strtol(text.c_str(), &end, 10);
		if (errno == ERANGE || end != text.c_str() + text.size() || value < std::numeric_limits<int>::min() ||
			value > std::numeric_limits<int>::max())
			return std::nullopt;
		return static_cast<int>(value);
	}

	/// Parse CPU set string like "0-3,5,7-9" and count CPUs
	int parseCpuSetString(const std::string &cpuSetStr)
	{
		int cpuCount = 0;
		for (const auto &token : Utility::splitString(cpuSetStr, ","))
		{
			const auto dashPos = token.find('-');
			if (dashPos != std::string::npos)
			{
				// Range like "0-3"
				const auto startStr = token.substr(0, dashPos);
				const auto endStr = token.substr(dashPos + 1);
				if (Utility::isNumber(startStr) && Utility::isNumber(endStr))
				{
					const auto start = parseCpuIndex(startStr);
					const auto end = parseCpuIndex(endStr);
					if (start && end && *start >= 0 && *end >= *start)
						cpuCount += (*end - *start + 1);
				}
			}
			else if (Utility::isNumber(token))
			{
				// Single CPU like "5"
				const auto cpu = parseCpuIndex(token);
				if (cpu && *cpu >= 0)
					cpuCount++;
			}
		}
		return cpuCount;
	}

#if defined(__linux__)
	std::string currentCgroupPath(const std::string &controller)
	{
		std::ifstream file("/proc/self/cgroup");
		if (!file)
			return {};
		const std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
		for (const auto &line : Utility::splitString(content, "\n"))
		{
			const auto firstColon = line.find(':');
			const auto secondColon = firstColon == std::string::npos ? std::string::npos : line.find(':', firstColon + 1);
			if (secondColon == std::string::npos)
				continue;

			const auto controllers = line.substr(firstColon + 1, secondColon - firstColon - 1);
			if (controller.empty())
			{
				if (controllers.empty())
					return line.substr(secondColon + 1);
				continue;
			}

			std::istringstream controllerList(controllers);
			std::string item;
			while (std::getline(controllerList, item, ','))
			{
				if (item == controller)
					return line.substr(secondColon + 1);
			}
		}
		return {};
	}

	std::string decodeMountInfoPath(const std::string &value)
	{
		std::string decoded;
		for (std::size_t i = 0; i < value.size(); ++i)
		{
			if (value[i] == '\\' && i + 3 < value.size() && value[i + 1] >= '0' && value[i + 1] <= '7' &&
				value[i + 2] >= '0' && value[i + 2] <= '7' && value[i + 3] >= '0' && value[i + 3] <= '7')
			{
				decoded.push_back(
					static_cast<char>((value[i + 1] - '0') * 64 + (value[i + 2] - '0') * 8 + value[i + 3] - '0'));
				i += 3;
			}
			else
			{
				decoded.push_back(value[i]);
			}
		}
		return decoded;
	}

	std::string cgroupMountRoot(const std::string &mountPoint, const std::string &filesystemType)
	{
		std::ifstream input("/proc/self/mountinfo");
		std::string line;
		while (std::getline(input, line))
		{
			const auto separator = line.find(" - ");
			if (separator == std::string::npos)
				continue;

			std::istringstream left(line.substr(0, separator));
			std::string mountId, parentId, device, root, mountedAt;
			left >> mountId >> parentId >> device >> root >> mountedAt;
			std::istringstream right(line.substr(separator + 3));
			std::string type;
			right >> type;
			if (type == filesystemType && decodeMountInfoPath(mountedAt) == mountPoint)
				return decodeMountInfoPath(root);
		}
		return "/";
	}

	std::string cgroupCandidatePath(const std::string &mountPoint, const std::string &mountRoot,
									const std::string &cgroupPath)
	{
		if (mountPoint.empty() || cgroupPath.empty() || cgroupPath == "/")
			return mountPoint;

		std::string relative = cgroupPath;
		if (!mountRoot.empty() && mountRoot != "/" && (cgroupPath == mountRoot || cgroupPath.find(mountRoot + "/") == 0))
		{
			relative = cgroupPath.substr(mountRoot.size());
		}
		if (relative.empty() || relative == "/")
			return mountPoint;
		return (fs::path(mountPoint) / relative.substr(relative.front() == '/' ? 1 : 0)).string();
	}
#endif // defined(__linux__)

	std::vector<std::string> cgroupHierarchy(const std::string &leafPath, const std::string &mountRoot)
	{
		std::vector<std::string> result;
		if (leafPath.empty() || mountRoot.empty())
			return result;

		fs::path current(leafPath);
		const fs::path root(mountRoot);
		const auto rootPrefix = root.string() + "/";
		if (current != root && current.string().find(rootPrefix) != 0)
			return result;

		while (!current.empty())
		{
			result.push_back(current.string());
			if (current == root)
				break;
			const auto parent = current.parent_path();
			if (parent == current)
				return {};
			current = parent;
		}
		return result;
	}

	template <typename ReadQuota>
	std::optional<int> readCgroupHostCpuCount(const std::string &cgroupRootDir, const std::string &mountRootDir,
											  const std::string &effectiveCpusFileName, const char *fname,
											  const ReadQuota &readQuotaCores)
	{
		int cpuCount = 0;
		for (const auto &path : cgroupHierarchy(cgroupRootDir, mountRootDir))
		{
			std::string cpusetFile = path + "/" + effectiveCpusFileName;
			if (!Utility::isFileExist(cpusetFile))
				cpusetFile = path + "/cpuset.cpus";
			const auto pathCpuCount = parseCpuSetString(Utility::readFile(cpusetFile));
			if (pathCpuCount > 0)
				cpuCount = cpuCount > 0 ? std::min(cpuCount, pathCpuCount) : pathCpuCount;
		}
		const auto quotaCores = readQuotaCores();
		if (quotaCores && *quotaCores > 0)
		{
			const int quotaCount = static_cast<int>(std::ceil(*quotaCores));
			cpuCount = cpuCount > 0 ? std::min(cpuCount, quotaCount) : quotaCount;
		}
		LOG_DBG << fname << "CPU count: " << cpuCount;
		if (cpuCount == 0 && !quotaCores)
			return std::nullopt;
		return cpuCount;
	}

	bool isFiniteV1Limit(long long value) { return value > 0 && value < CGROUP_V1_UNLIMITED_THRESHOLD; }

	bool hasWhitespaceToken(const std::string &value, const std::string &token)
	{
		std::istringstream stream(value);
		std::string item;
		while (stream >> item)
			if (item == token)
				return true;
		return false;
	}

	bool isSafeCgroupComponent(const std::string &value)
	{
		return !value.empty() && std::all_of(value.begin(), value.end(),
											 [](unsigned char ch)
											 {
												 return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
														(ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
											 });
	}

#if defined(__linux__)
	// Iterates /proc/mounts entries; the visitor returns false to stop early.
	template <typename Visitor>
	bool forEachMountEntry(const Visitor &visitor)
	{
		std::unique_ptr<FILE, int (*)(FILE *)> file(fopen("/proc/mounts", "r"), fclose);
		if (!file)
			return false;

		struct mntent entryBuffer;
		char lineBuffer[4096] = {0};
		struct mntent *entry = nullptr;
		while ((entry = getmntent_r(file.get(), &entryBuffer, lineBuffer, sizeof(lineBuffer))) != nullptr)
		{
			if (!visitor(entry))
				break;
		}
		return true;
	}
#endif
} // anonymous namespace

//=============================================================================
// LinuxCgroup - Base class static methods
//=============================================================================

CgroupVersion LinuxCgroup::detectCgroupVersion()
{
#if !defined(__linux__)
	return CgroupVersion::None;
#else
	// Simple and reliable detection:
	// 1. Check if /sys/fs/cgroup/cgroup.controllers exists (v2 unified hierarchy)
	// 2. Check if /sys/fs/cgroup/memory exists (v1 memory controller)
	// 3. Otherwise, no cgroup support

	// Check for cgroup v2 (unified hierarchy)
	// The presence of cgroup.controllers in root indicates v2
	if (Utility::isFileExist("/sys/fs/cgroup/cgroup.controllers"))
	{
		return CgroupVersion::V2;
	}

	// Check for cgroup v1 (legacy hierarchy)
	// The presence of /sys/fs/cgroup/memory indicates v1 memory controller
	if (Utility::isDirExist("/sys/fs/cgroup/memory"))
	{
		return CgroupVersion::V1;
	}

	// Fallback: parse /proc/mounts to detect cgroup type
	CgroupVersion version = CgroupVersion::None;
	forEachMountEntry(
		[&version](const struct mntent *entry)
		{
			if (std::string(entry->mnt_type) == "cgroup2")
				version = CgroupVersion::V2;
			else if (std::string(entry->mnt_type) == "cgroup")
				version = CgroupVersion::V1;
			return version == CgroupVersion::None;
		});
	return version;
#endif
}

void LinuxCgroup::initializeApplicationCgroups()
{
#if defined(__linux__)
	if (detectCgroupVersion() != CgroupVersion::V2)
		return;
	try
	{
		LinuxCgroupV2 bootstrap(MIN_MEMORY_LIMIT_BYTES, 0, 1);
		bootstrap.initializeManagement();
	}
	catch (const std::exception &ex)
	{
		LOG_WAR << "Cgroup v2 application delegation unavailable: " << ex.what();
	}
#endif
}

bool LinuxCgroup::isApplicationLimitEnforceable()
{
#if !defined(__linux__)
	return false;
#else
	// v2 relies on the delegated application root prepared at startup; v1 applies
	// limits directly under its controller mounts and keeps the start-time checks.
	const auto version = detectCgroupVersion();
	return version == CgroupVersion::V1 || (version == CgroupVersion::V2 && LinuxCgroupV2::managementInitialized());
#endif
}

std::unique_ptr<LinuxCgroup> LinuxCgroup::create(long long memoryLimitBytes, long long memorySwapBytes, long long cpuShares,
												 bool swapLimitSpecified)
{
	const static char fname[] = "LinuxCgroup::create() ";

	// If no limits requested, return null handler
	if (memoryLimitBytes <= 0 && !swapLimitSpecified && cpuShares <= 0)
	{
		LOG_DBG << fname << "No cgroup limits requested, using null handler";
		return std::make_unique<LinuxCgroupNull>();
	}

#if !defined(__linux__)
	LOG_DBG << fname << "Not on Linux, cgroup not supported";
	return std::make_unique<LinuxCgroupNull>(true);
#else
	CgroupVersion version = detectCgroupVersion();

	switch (version)
	{
	case CgroupVersion::V2:
		LOG_DBG << fname << "Detected cgroup v2, creating V2 handler";
		return std::make_unique<LinuxCgroupV2>(memoryLimitBytes, memorySwapBytes, cpuShares, swapLimitSpecified);

	case CgroupVersion::V1:
		LOG_DBG << fname << "Detected cgroup v1, creating V1 handler";
		return std::make_unique<LinuxCgroupV1>(memoryLimitBytes, memorySwapBytes, cpuShares, swapLimitSpecified);

	default:
		LOG_WAR << fname << "No cgroup support detected";
		return std::make_unique<LinuxCgroupNull>(true);
	}
#endif
}

int LinuxCgroup::hostCpuCount()
{
#if !defined(__linux__)
	return 0;
#else
	// Resolved once: the limits cannot change while the daemon runs. cpuShares is
	// non-zero so create() returns a real handler instead of the null one.
	static const int count = []()
	{
		static auto cgroup = LinuxCgroup::create(0, 0, 100);
		const auto effective = cgroup ? cgroup->readHostCpuCount() : std::optional<int>();
		return effective && *effective > 0 ? *effective : 0;
	}();
	return count;
#endif
}

bool LinuxCgroup::writeValueToFile(const std::string &filePath, long long value)
{
	const static char fname[] = "LinuxCgroup::writeValueToFile() ";
	FILE *fp = fopen(filePath.c_str(), "w");
	if (!fp)
	{
		LOG_ERR << fname << "Failed to open file <" << filePath << ">: " << std::strerror(errno);
		return false;
	}

	const bool written = fprintf(fp, "%lld", value) >= 0 && fflush(fp) == 0;
	const int closeResult = fclose(fp);
	if (!written || closeResult != 0)
	{
		LOG_ERR << fname << "Failed to write <" << value << "> to file <" << filePath << ">: " << std::strerror(errno);
		return false;
	}

	LOG_DBG << fname << "Wrote <" << value << "> to file <" << filePath << ">";
	return true;
}

std::optional<long long> LinuxCgroup::readValueFromFile(const std::string &filePath)
{
	const static char fname[] = "LinuxCgroup::readValueFromFile() ";
	std::ifstream input(filePath);
	if (!input.is_open())
	{
		LOG_ERR << fname << "Failed to open file <" << filePath << ">: " << std::strerror(errno);
		return std::nullopt;
	}

	std::string rawValue;
	input >> rawValue;
	if (rawValue == "max")
	{
		return std::numeric_limits<long long>::max();
	}

	long long value = 0;
	try
	{
		value = std::stoll(rawValue);
	}
	catch (const std::exception &)
	{
		LOG_ERR << fname << "Invalid integer <" << rawValue << "> in file <" << filePath << ">";
		return std::nullopt;
	}
	LOG_DBG << fname << "Read <" << value << "> from file <" << filePath << ">";
	return value;
}

bool LinuxCgroup::addProcessToCgroup(const std::string &cgroupPath, int pid, const std::string &procsFileName)
{
	std::string procsFile = cgroupPath + "/" + procsFileName;
	return writeValueToFile(procsFile, pid);
}

//=============================================================================
// LinuxCgroupV1 - Cgroup v1 implementation
//=============================================================================

std::string LinuxCgroupV1::s_memoryRootDir;
std::string LinuxCgroupV1::s_cpuRootDir;
std::string LinuxCgroupV1::s_cpusetRootDir;
std::string LinuxCgroupV1::s_memoryMountRootDir;
std::string LinuxCgroupV1::s_cpuMountRootDir;
std::string LinuxCgroupV1::s_cpusetMountRootDir;

LinuxCgroupV1::LinuxCgroupV1(long long memoryLimitBytes, long long memorySwapBytes, long long cpuShares,
							 bool swapLimitSpecified)
	: m_memoryLimitBytes(memoryLimitBytes), m_memorySwapBytes(memorySwapBytes), m_swapLimitSpecified(swapLimitSpecified),
	  m_cpuShares(cpuShares), m_enabled(false), m_swapLimitSupported(true)
{
#if defined(__linux__)
	const static char fname[] = "LinuxCgroupV1::LinuxCgroupV1() ";

	// Validate and adjust memory limit
	if (m_memoryLimitBytes > 0 && m_memoryLimitBytes < MIN_MEMORY_LIMIT_BYTES)
	{
		LOG_WAR << fname << "Memory limit <" << m_memoryLimitBytes << "> below minimum, increased to <"
				<< MIN_MEMORY_LIMIT_BYTES << "> bytes";
		m_memoryLimitBytes = MIN_MEMORY_LIMIT_BYTES;
	}

	// The public value is swap-only; cgroup v1 writes memory+swap to memsw.
	if (m_swapLimitSpecified)
	{
		if (m_memoryLimitBytes <= 0)
			throw std::invalid_argument("cgroup v1 swap limit requires a memory limit");
		if (m_memorySwapBytes > std::numeric_limits<long long>::max() - m_memoryLimitBytes)
			throw std::overflow_error("cgroup v1 memory+swap limit overflow");
		m_memorySwapBytes += m_memoryLimitBytes;
	}

	m_enabled = (m_memoryLimitBytes > 0 || m_swapLimitSpecified || m_cpuShares > 0);

	if (m_enabled)
	{
		std::call_once(cgroupV1MountOnce, [this]() { discoverMountPoints(); });

		// Check swap support
		if (!s_memoryRootDir.empty())
		{
			std::string swapLimitFile = s_memoryRootDir + "/memory.memsw.limit_in_bytes";
			if (!Utility::isFileExist(swapLimitFile))
			{
				m_swapLimitSupported = false;
				if (m_swapLimitSpecified)
				{
					LOG_WAR << fname << "Kernel does not support swap limit or cgroup not mounted properly";
				}
			}
		}
	}

#endif
}

LinuxCgroupV1::~LinuxCgroupV1() { cleanup(); }

void LinuxCgroupV1::cleanup()
{
	if (!m_enabled)
		return;

	const static char fname[] = "LinuxCgroupV1::cleanup() ";

	// Force memory reclaim before removing cgroup
	if (!m_cgroupMemoryPath.empty() && Utility::isDirExist(m_cgroupMemoryPath))
	{
		std::string forceEmptyFile = m_cgroupMemoryPath + "/memory.force_empty";
		writeValueToFile(forceEmptyFile, 0);
		std::error_code ec;
		if (!fs::remove(m_cgroupMemoryPath, ec) && ec)
			LOG_WAR << fname << "Failed to remove memory cgroup <" << m_cgroupMemoryPath << ">: " << ec.message();
	}

	if (!m_cgroupCpuPath.empty() && Utility::isDirExist(m_cgroupCpuPath))
	{
		std::error_code ec;
		if (!fs::remove(m_cgroupCpuPath, ec) && ec)
			LOG_WAR << fname << "Failed to remove CPU cgroup <" << m_cgroupCpuPath << ">: " << ec.message();
	}
}

void LinuxCgroupV1::discoverMountPoints()
{
#if defined(__linux__)
	const static char fname[] = "LinuxCgroupV1::discoverMountPoints() ";

	const bool mountsOpened = forEachMountEntry(
		[](const struct mntent *entry)
		{
			if (std::string(entry->mnt_type) != "cgroup")
				return true;

			// Check for memory controller
			if (hasmntopt(entry, "memory"))
			{
				s_memoryRootDir = s_memoryMountRootDir = entry->mnt_dir;
				LOG_DBG << fname << "Memory cgroup mount: " << s_memoryRootDir;
			}

			// Check for cpuset controller
			if (hasmntopt(entry, "cpuset"))
			{
				s_cpusetRootDir = s_cpusetMountRootDir = entry->mnt_dir;
				LOG_DBG << fname << "Cpuset cgroup mount: " << s_cpusetRootDir;
			}

			// Check for cpu controller
			if (hasmntopt(entry, "cpu"))
			{
				// Keep the actual combined-controller mount path.
				s_cpuRootDir = s_cpuMountRootDir = entry->mnt_dir;
				LOG_DBG << fname << "CPU cgroup mount: " << s_cpuRootDir;
			}
			return true;
		});
	if (!mountsOpened)
	{
		LOG_ERR << fname << "Failed to open /proc/mounts: " << std::strerror(errno);
		return;
	}

	const auto memoryCandidate =
		cgroupCandidatePath(s_memoryRootDir, cgroupMountRoot(s_memoryRootDir, "cgroup"), currentCgroupPath("memory"));
	if (Utility::isFileExist(memoryCandidate + "/memory.limit_in_bytes"))
		s_memoryRootDir = memoryCandidate;
	const auto cpuCandidate =
		cgroupCandidatePath(s_cpuRootDir, cgroupMountRoot(s_cpuRootDir, "cgroup"), currentCgroupPath("cpu"));
	if (Utility::isFileExist(cpuCandidate + "/cpu.shares"))
		s_cpuRootDir = cpuCandidate;
	const auto cpusetCandidate =
		cgroupCandidatePath(s_cpusetRootDir, cgroupMountRoot(s_cpusetRootDir, "cgroup"), currentCgroupPath("cpuset"));
	if (Utility::isFileExist(cpusetCandidate + "/cpuset.cpus"))
		s_cpusetRootDir = cpusetCandidate;
#endif
}

void LinuxCgroupV1::prepareGroup(const std::string &appName, int index)
{
	const static char fname[] = "LinuxCgroupV1::prepareGroup() ";

	if (!m_enabled)
		return;
	if (!isSafeCgroupComponent(appName) || index < 0)
		throw std::invalid_argument("unsafe cgroup application component");

	bool applied = true;

	// Build cgroup paths
	const auto leafName = appName + "-" + std::to_string(index);
	m_cgroupMemoryPath =
		s_memoryRootDir.empty() ? std::string() : (fs::path(s_memoryRootDir) / CGROUP_APPMESH_DIR / leafName).string();
	m_cgroupCpuPath =
		s_cpuRootDir.empty() ? std::string() : (fs::path(s_cpuRootDir) / CGROUP_APPMESH_DIR / leafName).string();

	const auto perm = fs::perms::owner_all | fs::perms::group_exec | fs::perms::others_exec;

	m_procsPaths.clear();

	// Apply memory limits
	if (m_memoryLimitBytes > 0)
	{
		if (s_memoryRootDir.empty())
			applied = false;
		else if (Utility::createRecursiveDirectory(m_cgroupMemoryPath, perm))
		{
			applied = applyMemoryLimit(m_cgroupMemoryPath) && applied;
			if (m_swapLimitSpecified)
				applied = m_swapLimitSupported && applySwapLimit(m_cgroupMemoryPath) && applied;
			m_procsPaths.push_back(m_cgroupMemoryPath + "/tasks");
		}
		else
		{
			LOG_ERR << fname << "Failed to create memory cgroup directory: " << m_cgroupMemoryPath;
			applied = false;
		}
	}

	// Apply CPU shares
	if (m_cpuShares > 0)
	{
		if (s_cpuRootDir.empty())
			applied = false;
		else if (Utility::createRecursiveDirectory(m_cgroupCpuPath, perm))
		{
			applied = applyCpuShares(m_cgroupCpuPath) && applied;
			m_procsPaths.push_back(m_cgroupCpuPath + "/tasks");
		}
		else
		{
			LOG_ERR << fname << "Failed to create CPU cgroup directory: " << m_cgroupCpuPath;
			applied = false;
		}
	}
	if (!applied)
		throw std::runtime_error("failed to apply cgroup v1 limits");

	LOG_DBG << fname << "Prepared cgroup v1 group for app <" << appName << "> index <" << index << ">";
}

std::vector<std::string> LinuxCgroupV1::procsFilePaths() const { return m_procsPaths; }

bool LinuxCgroupV1::attachPid(int pid)
{
	bool attached = !m_procsPaths.empty();
	for (const auto &path : m_procsPaths)
		attached = writeValueToFile(path, pid) && attached;
	return attached;
}

bool LinuxCgroupV1::applyMemoryLimit(const std::string &cgroupPath)
{
	std::string limitFile = cgroupPath + "/memory.limit_in_bytes";
	return writeValueToFile(limitFile, m_memoryLimitBytes);
}

bool LinuxCgroupV1::applySwapLimit(const std::string &cgroupPath)
{
	// In v1, memsw includes memory+swap, so it must be >= memory.limit_in_bytes
	std::string swapLimitFile = cgroupPath + "/memory.memsw.limit_in_bytes";
	return writeValueToFile(swapLimitFile, m_memorySwapBytes);
}

bool LinuxCgroupV1::applyCpuShares(const std::string &cgroupPath)
{
	std::string sharesFile = cgroupPath + "/cpu.shares";
	return writeValueToFile(sharesFile, m_cpuShares);
}

std::optional<long long> LinuxCgroupV1::readHostMemoryValue(const std::string &cgroupFileName)
{
	if (s_memoryRootDir.empty())
		return std::nullopt;

	const bool isLimit = cgroupFileName == "memory.limit_in_bytes" || cgroupFileName == "memory.memsw.limit_in_bytes";
	if (!isLimit)
		return readValueFromFile(s_memoryRootDir + "/" + cgroupFileName);

	std::optional<long long> effective;
	for (const auto &path : cgroupHierarchy(s_memoryRootDir, s_memoryMountRootDir))
	{
		const auto value = readValueFromFile(path + "/" + cgroupFileName);
		if (!value)
			return std::nullopt;
		if (!effective || *value < *effective)
			effective = *value;
	}
	return effective;
}

std::optional<long long> LinuxCgroupV1::readHostMemoryAvailableValue(const std::string &limitFileName,
																	 const std::string &currentFileName)
{
	std::optional<long long> available;
	for (const auto &path : cgroupHierarchy(s_memoryRootDir, s_memoryMountRootDir))
	{
		const auto limit = readValueFromFile(path + "/" + limitFileName);
		const auto current = readValueFromFile(path + "/" + currentFileName);
		if (!limit || !current)
			return std::nullopt;
		if (!isFiniteV1Limit(*limit))
			continue;
		const auto headroom = std::max(0LL, *limit - std::max(0LL, *current));
		if (!available || headroom < *available)
			available = headroom;
	}
	return available ? available : std::optional<long long>(std::numeric_limits<long long>::max());
}

std::optional<CgroupSwapStats> LinuxCgroupV1::readHostSwapStats()
{
	CgroupSwapStats stats;
	bool leaf = true;
	for (const auto &path : cgroupHierarchy(s_memoryRootDir, s_memoryMountRootDir))
	{
		const auto memoryLimit = readValueFromFile(path + "/memory.limit_in_bytes");
		const auto memoryCurrent = readValueFromFile(path + "/memory.usage_in_bytes");
		const auto memswLimit = readValueFromFile(path + "/memory.memsw.limit_in_bytes");
		const auto memswCurrent = readValueFromFile(path + "/memory.memsw.usage_in_bytes");
		if (!memoryLimit || !memoryCurrent || !memswLimit || !memswCurrent)
			return std::nullopt;

		if (leaf)
		{
			stats.currentBytes = std::max(0LL, *memswCurrent - std::max(0LL, *memoryCurrent));
			leaf = false;
		}
		if (isFiniteV1Limit(*memoryLimit) && isFiniteV1Limit(*memswLimit))
		{
			const auto levelLimit = std::max(0LL, *memswLimit - *memoryLimit);
			stats.limitBytes = stats.limitBytes ? std::min(*stats.limitBytes, levelLimit) : levelLimit;
		}
		if (isFiniteV1Limit(*memswLimit))
		{
			const auto levelHeadroom = std::max(0LL, *memswLimit - std::max(0LL, *memswCurrent));
			stats.headroomBytes = stats.headroomBytes ? std::min(*stats.headroomBytes, levelHeadroom) : levelHeadroom;
		}
	}
	return leaf ? std::nullopt : std::optional<CgroupSwapStats>(stats);
}

std::optional<int> LinuxCgroupV1::readHostCpuCount()
{
	const static char fname[] = "LinuxCgroupV1::readHostCpuCount() ";

	if (s_cpusetRootDir.empty())
		LOG_WAR << fname << "Cpuset root directory not discovered; using CPU quota if available";
	return readCgroupHostCpuCount(s_cpusetRootDir, s_cpusetMountRootDir, "cpuset.effective_cpus", fname,
								  [this]() { return readHostCpuQuotaCores(); });
}

std::optional<double> LinuxCgroupV1::readHostCpuQuotaCores()
{
	if (s_cpuRootDir.empty() || s_cpuMountRootDir.empty())
		return std::nullopt;

	std::optional<double> effective;
	for (const auto &path : cgroupHierarchy(s_cpuRootDir, s_cpuMountRootDir))
	{
		const auto quota = readValueFromFile(path + "/cpu.cfs_quota_us");
		const auto period = readValueFromFile(path + "/cpu.cfs_period_us");
		if (!quota || !period || *period <= 0)
			return std::nullopt;
		if (*quota <= 0)
			continue;
		const double cores = static_cast<double>(*quota) / static_cast<double>(*period);
		if (!effective || cores < *effective)
			effective = cores;
	}
	return effective ? effective : std::optional<double>(0.0);
}

bool LinuxCgroupV1::isSwapLimitSupported() const { return m_swapLimitSupported; }

bool LinuxCgroupV1::isEnabled() const { return m_enabled; }

//=============================================================================
// LinuxCgroupV2 - Cgroup v2 (unified) implementation
//=============================================================================

std::string LinuxCgroupV2::s_cgroupRootDir;
std::string LinuxCgroupV2::s_cgroupMountRootDir;
std::string LinuxCgroupV2::s_cgroupManagementRootDir;

LinuxCgroupV2::LinuxCgroupV2(long long memoryLimitBytes, long long memorySwapBytes, long long cpuShares,
							 bool swapLimitSpecified)
	: m_memoryLimitBytes(memoryLimitBytes), m_memorySwapBytes(memorySwapBytes), m_swapLimitSpecified(swapLimitSpecified),
	  m_cpuShares(cpuShares), m_enabled(false), m_swapLimitSupported(true)
{
#if defined(__linux__)
	const static char fname[] = "LinuxCgroupV2::LinuxCgroupV2() ";

	// Validate and adjust memory limit
	if (m_memoryLimitBytes > 0 && m_memoryLimitBytes < MIN_MEMORY_LIMIT_BYTES)
	{
		LOG_WAR << fname << "Memory limit <" << m_memoryLimitBytes << "> below minimum, increased to <"
				<< MIN_MEMORY_LIMIT_BYTES << "> bytes";
		m_memoryLimitBytes = MIN_MEMORY_LIMIT_BYTES;
	}

	m_enabled = (m_memoryLimitBytes > 0 || m_swapLimitSpecified || m_cpuShares > 0);

	if (m_enabled)
	{
		std::call_once(cgroupV2MountOnce, [this]() { discoverMountPoint(); });

		// Check swap support in v2
		if (!s_cgroupRootDir.empty())
		{
			// In cgroup v2, check if memory.swap.max is available
			std::string swapFile = s_cgroupRootDir + "/memory.swap.max";
			if (!Utility::isFileExist(swapFile))
			{
				m_swapLimitSupported = false;
				// Try checking in a subdirectory or cgroup.controllers
				std::string controllersFile = s_cgroupRootDir + "/cgroup.controllers";
				std::string controllers = Utility::readFile(controllersFile);
				if (controllers.find("memory") == std::string::npos)
				{
					LOG_WAR << fname << "Memory controller not available in cgroup v2";
				}
			}
		}
	}
#endif
}

LinuxCgroupV2::~LinuxCgroupV2() { cleanup(); }

void LinuxCgroupV2::cleanup()
{
	if (!m_enabled || m_cgroupPath.empty())
		return;

	const static char fname[] = "LinuxCgroupV2::cleanup() ";
	std::lock_guard managementGuard(cgroupV2ManagementMutex);
	if (Utility::isDirExist(m_cgroupPath))
	{
		std::error_code ec;
		if (!fs::remove(m_cgroupPath, ec) && ec)
			LOG_WAR << fname << "Failed to remove cgroup <" << m_cgroupPath << ">: " << ec.message();
	}
}

void LinuxCgroupV2::discoverMountPoint()
{
#if defined(__linux__)
	const static char fname[] = "LinuxCgroupV2::discoverMountPoint() ";

	// Default location for cgroup v2
	const std::string defaultPath = "/sys/fs/cgroup";

	if (Utility::isFileExist(defaultPath + "/cgroup.controllers"))
	{
		s_cgroupRootDir = s_cgroupMountRootDir = defaultPath;
	}
	else
	{
		// Parse /proc/mounts as fallback
		const bool mountsOpened = forEachMountEntry(
			[](const struct mntent *entry)
			{
				if (std::string(entry->mnt_type) != "cgroup2")
					return true;
				s_cgroupRootDir = s_cgroupMountRootDir = entry->mnt_dir;
				return false;
			});
		if (!mountsOpened)
		{
			LOG_ERR << fname << "Failed to open /proc/mounts: " << std::strerror(errno);
			return;
		}
	}

	if (s_cgroupRootDir.empty())
	{
		LOG_WAR << fname << "Cgroup v2 mount point not found";
		return;
	}

	const auto candidate =
		cgroupCandidatePath(s_cgroupRootDir, cgroupMountRoot(s_cgroupRootDir, "cgroup2"), currentCgroupPath(""));
	if (Utility::isFileExist(candidate + "/cgroup.procs"))
		s_cgroupRootDir = candidate;
	LOG_DBG << fname << "Cgroup v2 path: " << s_cgroupRootDir;
#endif
}

long long LinuxCgroupV2::sharesToWeight(long long shares)
{
	// Convert v1 cpu.shares to v2 cpu.weight
	// V1: shares range 2-262144, default 1024
	// V2: weight range 1-10000, default 100
	// Formula: weight = 1 + ((shares - 2) * 9999) / 262142

	if (shares <= 0)
		return DEFAULT_CPU_WEIGHT;

	const auto clamped = std::max(2LL, std::min(262144LL, shares));
	return 1 + ((clamped - 2) * 9999) / 262142;
}

bool LinuxCgroupV2::enableControllers(const std::string &cgroupPath)
{
	fs::path path(cgroupPath);
	fs::path root(s_cgroupRootDir);

	// Walk from root to our target, enabling controllers at each level
	std::vector<std::string> pathComponents;
	fs::path current = std::move(path);
	while (current != root && !current.empty())
	{
		pathComponents.push_back(current.string());
		current = current.parent_path();
	}
	if (current != root)
		return false;

	// Enable controllers from root down (reverse order)
	std::reverse(pathComponents.begin(), pathComponents.end());

	for (const auto &component : pathComponents)
	{
		const auto parentPath = fs::path(component).parent_path().string();
		const auto controllers = Utility::readFile(parentPath + "/cgroup.controllers");
		std::string requested;
		if (m_memoryLimitBytes > 0 || m_swapLimitSpecified)
		{
			if (!hasWhitespaceToken(controllers, "memory"))
				return false;
			requested += "+memory ";
		}
		if (m_cpuShares > 0)
		{
			if (!hasWhitespaceToken(controllers, "cpu"))
				return false;
			requested += "+cpu ";
		}
		std::ofstream output(parentPath + "/cgroup.subtree_control");
		if (!output.is_open())
			return false;
		output << requested;
		output.flush();
		if (output.fail())
			return false;
		output.close();
		if (output.fail())
			return false;
		const auto enabled = Utility::readFile(parentPath + "/cgroup.subtree_control");
		if ((m_memoryLimitBytes > 0 || m_swapLimitSpecified) && !hasWhitespaceToken(enabled, "memory"))
			return false;
		if (m_cpuShares > 0 && !hasWhitespaceToken(enabled, "cpu"))
			return false;
	}

	return true;
}

// Reads the init flag under the management mutex: initializeManagement() publishes
// it from an arbitrary start/attach thread.
bool LinuxCgroupV2::managementInitialized()
{
	std::lock_guard managementGuard(cgroupV2ManagementMutex);
	return !s_cgroupManagementRootDir.empty();
}

void LinuxCgroupV2::initializeManagement()
{
	const auto perm = fs::perms::owner_all | fs::perms::group_exec | fs::perms::others_exec;
	std::lock_guard managementGuard(cgroupV2ManagementMutex);
	if (!s_cgroupManagementRootDir.empty())
		return;
	if (s_cgroupRootDir.empty())
		throw std::runtime_error("cgroup v2 resource root is unavailable");
	const auto daemonPid = static_cast<int>(os::getpid());
	const auto daemonLeaf = (fs::path(s_cgroupRootDir) / "appmesh-daemon").string();
	const auto applicationsRoot = (fs::path(s_cgroupRootDir) / CGROUP_APPMESH_DIR).string();
	if (!Utility::createRecursiveDirectory(daemonLeaf, perm) || !addProcessToCgroup(daemonLeaf, daemonPid, "cgroup.procs"))
		throw std::runtime_error("failed to move the daemon into its cgroup v2 leaf");
	if (!Utility::stdStringTrim(Utility::readFile(s_cgroupRootDir + "/cgroup.procs")).empty())
		throw std::runtime_error("cgroup v2 resource root contains unmanaged processes");
	if (!Utility::createRecursiveDirectory(applicationsRoot, perm) || !enableControllers(applicationsRoot))
		throw std::runtime_error("failed to initialize delegated cgroup v2 controllers");
	s_cgroupManagementRootDir = applicationsRoot;
}

void LinuxCgroupV2::prepareGroup(const std::string &appName, int index)
{
	const static char fname[] = "LinuxCgroupV2::prepareGroup() ";

	if (!m_enabled)
		return;
	if (!isSafeCgroupComponent(appName) || index < 0)
		throw std::invalid_argument("unsafe cgroup application component");

	// Move the daemon into its leaf BEFORE the fork: the forked child then
	// inherits the leaf and joins the application leaf itself at exec time.
	initializeManagement();
	std::lock_guard managementGuard(cgroupV2ManagementMutex);
	const auto perm = fs::perms::owner_all | fs::perms::group_exec | fs::perms::others_exec;

	m_cgroupPath = (fs::path(s_cgroupManagementRootDir) / (appName + "-" + std::to_string(index))).string();

	if (!Utility::createRecursiveDirectory(m_cgroupPath, perm))
	{
		LOG_ERR << fname << "Failed to create cgroup directory: " << m_cgroupPath;
		throw std::runtime_error("failed to create cgroup v2 application directory");
	}

	// Enable controllers in parent directories
	if (!enableControllers(m_cgroupPath))
		throw std::runtime_error("failed to enable cgroup v2 controllers");

	if ((m_memoryLimitBytes > 0 || m_swapLimitSpecified) && !applyMemoryLimit(m_cgroupPath))
		throw std::runtime_error("failed to apply cgroup v2 memory limits");
	if (m_cpuShares > 0 && !applyCpuWeight(m_cgroupPath))
		throw std::runtime_error("failed to apply cgroup v2 CPU weight");

	m_procsPaths.assign({m_cgroupPath + "/cgroup.procs"});

	LOG_DBG << fname << "Prepared cgroup v2 group for app <" << appName << "> index <" << index << ">";
}

std::vector<std::string> LinuxCgroupV2::procsFilePaths() const { return m_procsPaths; }

bool LinuxCgroupV2::attachPid(int pid)
{
	bool attached = !m_procsPaths.empty();
	for (const auto &path : m_procsPaths)
		attached = writeValueToFile(path, pid) && attached;
	return attached;
}

bool LinuxCgroupV2::applyMemoryLimit(const std::string &cgroupPath)
{
	const static char fname[] = "LinuxCgroupV2::applyMemoryLimit() ";

	// In cgroup v2, use memory.max for memory limit
	if (m_memoryLimitBytes > 0)
	{
		std::string memMaxFile = cgroupPath + "/memory.max";
		if (!writeValueToFile(memMaxFile, m_memoryLimitBytes))
			return false;
	}

	// In cgroup v2, memory.swap.max is separate (not combined like v1)
	if (m_swapLimitSpecified)
	{
		std::string swapMaxFile = cgroupPath + "/memory.swap.max";
		if (Utility::isFileExist(swapMaxFile))
		{
			if (!writeValueToFile(swapMaxFile, m_memorySwapBytes))
				return false;
		}
		else
		{
			m_swapLimitSupported = false;
			LOG_WAR << fname << "Swap limit not supported (memory.swap.max not available)";
			return false;
		}
	}
	return true;
}

bool LinuxCgroupV2::applyCpuWeight(const std::string &cgroupPath)
{
	// Convert shares to weight
	long long weight = sharesToWeight(m_cpuShares);

	std::string weightFile = cgroupPath + "/cpu.weight";
	return writeValueToFile(weightFile, weight);
}

// Map a cgroup v1 memory file name to its v2 equivalent; unknown names pass through.
static std::string mapV1MemoryNameToV2(const std::string &name)
{
	if (name == "memory.limit_in_bytes")
		return "memory.max";
	if (name == "memory.memsw.limit_in_bytes")
		return "memory.swap.max";
	if (name == "memory.usage_in_bytes")
		return "memory.current";
	if (name == "memory.memsw.usage_in_bytes")
		return "memory.swap.current";
	return name;
}

std::optional<long long> LinuxCgroupV2::readHostMemoryValue(const std::string &cgroupFileName)
{
	if (s_cgroupRootDir.empty())
		return std::nullopt;

	const std::string v2FileName = mapV1MemoryNameToV2(cgroupFileName);
	const bool isLimit = v2FileName == "memory.max" || v2FileName == "memory.swap.max";
	if (!isLimit)
		return readValueFromFile(s_cgroupRootDir + "/" + v2FileName);

	std::optional<long long> effective;
	for (const auto &path : cgroupHierarchy(s_cgroupRootDir, s_cgroupMountRootDir))
	{
		const auto value = readValueFromFile(path + "/" + v2FileName);
		if (!value)
			return std::nullopt;
		if (!effective || *value < *effective)
			effective = *value;
	}
	return effective;
}

std::optional<long long> LinuxCgroupV2::readHostMemoryAvailableValue(const std::string &limitFileName,
																	 const std::string &currentFileName)
{
	const std::string limitName = mapV1MemoryNameToV2(limitFileName);
	const std::string currentName = mapV1MemoryNameToV2(currentFileName);
	std::optional<long long> available;
	for (const auto &path : cgroupHierarchy(s_cgroupRootDir, s_cgroupMountRootDir))
	{
		const auto limit = readValueFromFile(path + "/" + limitName);
		const auto current = readValueFromFile(path + "/" + currentName);
		if (!limit || !current)
			return std::nullopt;
		if (*limit == std::numeric_limits<long long>::max())
			continue;
		const auto headroom = std::max(0LL, *limit - std::max(0LL, *current));
		if (!available || headroom < *available)
			available = headroom;
	}
	return available ? available : std::optional<long long>(std::numeric_limits<long long>::max());
}

std::optional<CgroupSwapStats> LinuxCgroupV2::readHostSwapStats()
{
	CgroupSwapStats stats;
	bool leaf = true;
	for (const auto &path : cgroupHierarchy(s_cgroupRootDir, s_cgroupMountRootDir))
	{
		const auto limit = readValueFromFile(path + "/memory.swap.max");
		const auto current = readValueFromFile(path + "/memory.swap.current");
		if (!limit || !current)
			return std::nullopt;
		if (leaf)
		{
			stats.currentBytes = std::max(0LL, *current);
			leaf = false;
		}
		if (*limit != std::numeric_limits<long long>::max())
		{
			stats.limitBytes = stats.limitBytes ? std::min(*stats.limitBytes, *limit) : *limit;
			const auto headroom = std::max(0LL, *limit - std::max(0LL, *current));
			stats.headroomBytes = stats.headroomBytes ? std::min(*stats.headroomBytes, headroom) : headroom;
		}
	}
	return leaf ? std::nullopt : std::optional<CgroupSwapStats>(stats);
}

std::optional<int> LinuxCgroupV2::readHostCpuCount()
{
	const static char fname[] = "LinuxCgroupV2::readHostCpuCount() ";

	if (s_cgroupRootDir.empty())
	{
		LOG_WAR << fname << "Cgroup root directory not discovered";
		return std::nullopt;
	}
	// In cgroup v2, cpuset is unified
	return readCgroupHostCpuCount(s_cgroupRootDir, s_cgroupMountRootDir, "cpuset.cpus.effective", fname,
								  [this]() { return readHostCpuQuotaCores(); });
}

std::optional<double> LinuxCgroupV2::readHostCpuQuotaCores()
{
	if (s_cgroupRootDir.empty())
		return std::nullopt;

	std::optional<double> effective;
	for (const auto &path : cgroupHierarchy(s_cgroupRootDir, s_cgroupMountRootDir))
	{
		std::istringstream cpuMax(Utility::readFile(path + "/cpu.max"));
		std::string quotaValue;
		long long period = 0;
		cpuMax >> quotaValue >> period;
		if (quotaValue.empty() || period <= 0)
			return std::nullopt;
		if (quotaValue == "max")
			continue;
		try
		{
			const auto quota = std::stoll(quotaValue);
			if (quota <= 0)
				return std::nullopt;
			const double cores = static_cast<double>(quota) / static_cast<double>(period);
			if (!effective || cores < *effective)
				effective = cores;
		}
		catch (const std::exception &)
		{
			return std::nullopt;
		}
	}
	return effective ? effective : std::optional<double>(0.0);
}

bool LinuxCgroupV2::isSwapLimitSupported() const { return m_swapLimitSupported; }

bool LinuxCgroupV2::isEnabled() const { return m_enabled; }

//=============================================================================
// LinuxCgroupNull - Null implementation
//=============================================================================

void LinuxCgroupNull::prepareGroup(const std::string &appName, int index)
{
	(void)appName;
	(void)index;
	if (m_limitsRequested)
		throw std::runtime_error("resource limits requested but cgroup is unavailable");
}

std::vector<std::string> LinuxCgroupNull::procsFilePaths() const { return {}; }

bool LinuxCgroupNull::attachPid(int pid)
{
	(void)pid;
	return false;
}

std::optional<long long> LinuxCgroupNull::readHostMemoryValue(const std::string &cgroupFileName)
{
	(void)cgroupFileName;
	return std::nullopt;
}

std::optional<long long> LinuxCgroupNull::readHostMemoryAvailableValue(const std::string &limitFileName,
																	   const std::string &currentFileName)
{
	(void)limitFileName;
	(void)currentFileName;
	return std::nullopt;
}

std::optional<CgroupSwapStats> LinuxCgroupNull::readHostSwapStats() { return std::nullopt; }

std::optional<int> LinuxCgroupNull::readHostCpuCount() { return std::nullopt; }

std::optional<double> LinuxCgroupNull::readHostCpuQuotaCores() { return std::nullopt; }

bool LinuxCgroupNull::isSwapLimitSupported() const { return false; }

bool LinuxCgroupNull::isEnabled() const { return false; }

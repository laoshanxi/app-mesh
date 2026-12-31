#pragma once

#include <memory>
#include <optional>
#include <string>
#include <vector>

enum class CgroupVersion
{
	None,
	V1,
	V2
};

struct CgroupSwapStats
{
	std::optional<long long> limitBytes; // none means unlimited
	long long currentBytes = 0;
	std::optional<long long> headroomBytes; // none means unlimited
};

class LinuxCgroup
{
public:
	virtual ~LinuxCgroup() = default;

	/// Create a cgroup; memoryLimitBytes 0 = no limit, memorySwapBytes swap-only with explicit zero disabling swap, cpuCores 0 = no CPU quota.
	static std::unique_ptr<LinuxCgroup> create(long long memoryLimitBytes, long long memorySwapBytes, long long cpuShares,
											   bool swapLimitSpecified = false, double cpuCores = 0.0);
	static CgroupVersion detectCgroupVersion();
	/// Logical CPUs this process may actually use (cgroup cpuset/quota aware); 0 when undetermined.
	static int hostCpuCount();
	/// Prepare a delegated cgroup v2 domain before application processes start.
	static void initializeApplicationCgroups();
	/// True when app-level memory/cpu limits can be enforced.
	static bool isApplicationLimitEnforceable();

	/// Create the cgroup leaves and write limits before the child forks.
	virtual void prepareGroup(const std::string &appName, int index) = 0;
	/// Absolute procs/tasks file paths the child writes "0" into at exec time.
	virtual std::vector<std::string> procsFilePaths() const = 0;
	/// Parent-side fallback attach, best effort.
	virtual bool attachPid(int pid) = 0;
	virtual std::optional<long long> readHostMemoryValue(const std::string &cgroupFileName) = 0;
	/// Effective headroom across the current cgroup and all ancestors.
	virtual std::optional<long long> readHostMemoryAvailableValue(const std::string &limitFileName,
																  const std::string &currentFileName) = 0;
	virtual std::optional<CgroupSwapStats> readHostSwapStats() = 0;
	/// CPUs available in the cpuset and CPU quota; an unlimited quota is ignored.
	virtual std::optional<int> readHostCpuCount() = 0;
	/// Quota in cores; 0 when unlimited, no value on failure.
	virtual std::optional<double> readHostCpuQuotaCores() = 0;
	virtual bool isSwapLimitSupported() const = 0;
	virtual bool isEnabled() const = 0;
	/// OOM kill count of this leaf (memory.events / memory.oom_control); no value when unavailable.
	virtual std::optional<long long> readOomKillCount() = 0;

protected:
	LinuxCgroup() = default;

	static bool writeValueToFile(const std::string &filePath, long long value);
	static bool writeStringToFile(const std::string &filePath, const std::string &value);
	/// Value read from the file, or no value on I/O/parse failure.
	static std::optional<long long> readValueFromFile(const std::string &filePath);
	/// Scan the "oom_kill <n>" field of memory.events / memory.oom_control; no value when absent or unparseable.
	static std::optional<long long> readOomKillCountFromFile(const std::string &filePath);
	static bool addProcessToCgroup(const std::string &cgroupPath, int pid, const std::string &procsFileName);
	/// Process-group kill misses setsid escapees; SIGKILL leftovers in the retired leaf, then remove it (EBUSY retry).
	static void killResidualsAndRemove(const std::string &leafPath, const char *procsFileName, const char *killFileName = nullptr);
	static int sweepResidualLeavesIn(const std::string &root, const char *procsFileName, const char *killFileName = nullptr);
};

class LinuxCgroupV1 : public LinuxCgroup
{
public:
	LinuxCgroupV1(long long memoryLimitBytes, long long memorySwapBytes, long long cpuShares,
				  bool swapLimitSpecified = false, double cpuCores = 0.0);
	~LinuxCgroupV1() override;

	void prepareGroup(const std::string &appName, int index) override;
	std::vector<std::string> procsFilePaths() const override;
	bool attachPid(int pid) override;
	std::optional<long long> readHostMemoryValue(const std::string &cgroupFileName) override;
	std::optional<long long> readHostMemoryAvailableValue(const std::string &limitFileName,
														  const std::string &currentFileName) override;
	std::optional<CgroupSwapStats> readHostSwapStats() override;
	std::optional<int> readHostCpuCount() override;
	std::optional<double> readHostCpuQuotaCores() override;
	bool isSwapLimitSupported() const override;
	bool isEnabled() const override;
	std::optional<long long> readOomKillCount() override;
	/// Kill residual application leaves left from a previous run (startup sweep).
	void sweepResidualLeaves();

private:
	void discoverMountPoints();
	bool applyMemoryLimit(const std::string &cgroupPath);
	bool applySwapLimit(const std::string &cgroupPath);
	bool applyCpuShares(const std::string &cgroupPath);
	bool applyCpuQuota(const std::string &cgroupPath);
	void cleanup();

	long long m_memoryLimitBytes;
	long long m_memorySwapBytes;
	bool m_swapLimitSpecified;
	long long m_cpuShares;
	double m_cpuCores;

	std::vector<std::string> m_procsPaths;
	std::string m_cgroupMemoryPath;
	std::string m_cgroupCpuPath;
	bool m_enabled;
	bool m_swapLimitSupported;

	// Mount points (discovered once, shared across instances)
	static std::string s_memoryRootDir;
	static std::string s_cpuRootDir;
	static std::string s_cpusetRootDir;
	static std::string s_memoryMountRootDir;
	static std::string s_cpuMountRootDir;
	static std::string s_cpusetMountRootDir;
};

class LinuxCgroupV2 : public LinuxCgroup
{
public:
	LinuxCgroupV2(long long memoryLimitBytes, long long memorySwapBytes, long long cpuShares,
				  bool swapLimitSpecified = false, double cpuCores = 0.0);
	~LinuxCgroupV2() override;

	void prepareGroup(const std::string &appName, int index) override;
	std::vector<std::string> procsFilePaths() const override;
	bool attachPid(int pid) override;
	std::optional<long long> readHostMemoryValue(const std::string &cgroupFileName) override;
	std::optional<long long> readHostMemoryAvailableValue(const std::string &limitFileName,
														  const std::string &currentFileName) override;
	std::optional<CgroupSwapStats> readHostSwapStats() override;
	std::optional<int> readHostCpuCount() override;
	std::optional<double> readHostCpuQuotaCores() override;
	bool isSwapLimitSupported() const override;
	bool isEnabled() const override;
	std::optional<long long> readOomKillCount() override;
	/// Kill residual application leaves left from a previous run (startup sweep).
	void sweepResidualLeaves();
	void initializeManagement();
	/// True once the delegated v2 application root exists (startup init done).
	static bool managementInitialized();

private:
	void discoverMountPoint();
	bool enableControllers(const std::string &cgroupPath);
	/// Set memory limits (memory.max and memory.swap.max).
	bool applyMemoryLimit(const std::string &cgroupPath);
	/// Set CPU weight (replaces cpu.shares in v2).
	bool applyCpuWeight(const std::string &cgroupPath);
	bool applyCpuQuota(const std::string &cgroupPath);
	void cleanup();
	/// Convert v1 CPU shares (2-262144) to v2 weight (1-10000).
	static long long sharesToWeight(long long shares);

	long long m_memoryLimitBytes;
	long long m_memorySwapBytes;
	bool m_swapLimitSpecified;
	long long m_cpuShares;
	double m_cpuCores;

	std::vector<std::string> m_procsPaths;
	std::string m_cgroupPath;
	bool m_enabled;
	bool m_swapLimitSupported;

	// Mount point (discovered once, shared across instances)
	static std::string s_cgroupRootDir;
	static std::string s_cgroupMountRootDir;
	static std::string s_cgroupManagementRootDir;
};

class LinuxCgroupNull : public LinuxCgroup
{
public:
	explicit LinuxCgroupNull(bool limitsRequested = false) : m_limitsRequested(limitsRequested) {}
	~LinuxCgroupNull() override = default;

	void prepareGroup(const std::string &appName, int index) override;
	std::vector<std::string> procsFilePaths() const override;
	bool attachPid(int pid) override;
	std::optional<long long> readHostMemoryValue(const std::string &cgroupFileName) override;
	std::optional<long long> readHostMemoryAvailableValue(const std::string &limitFileName,
														  const std::string &currentFileName) override;
	std::optional<CgroupSwapStats> readHostSwapStats() override;
	std::optional<int> readHostCpuCount() override;
	std::optional<double> readHostCpuQuotaCores() override;
	bool isSwapLimitSupported() const override;
	bool isEnabled() const override;
	std::optional<long long> readOomKillCount() override;

private:
	bool m_limitsRequested;
};

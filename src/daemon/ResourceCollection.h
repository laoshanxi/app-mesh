#pragma once

#include <chrono>
#include <list>
#include <memory>
#include <string>
#include <vector>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#include <json/json.h>

#include "../common/os/models.h"

struct HostNetInterface
{
	std::string name;
	bool ipv6;
	std::string address;
};

// Host name of the machine this daemon runs on
#define MY_HOST_NAME ResourceCollection::instance()->getHostName()

struct HostResource
{
	std::size_t m_cores = 0;
	std::size_t m_sockets = 0;
	std::size_t m_processors = 0;
	std::size_t m_effectiveProcessors = 0;
	double m_cpuQuotaCores = 0.0;
	uint64_t m_total_bytes = 0;
	uint64_t m_available_bytes = 0;
	uint64_t m_current_bytes = 0;
	uint64_t m_total_swap_bytes = 0;
	uint64_t m_free_swap_bytes = 0;
	uint64_t m_current_swap_bytes = 0;
	bool m_inContainer = false;
	std::string m_cpuSource = "host";
	std::string m_memorySource = "host";
	std::string m_swapSource = "host";
	std::string m_cgroupVersion = "none";
	std::vector<std::string> m_collectorErrors;
	std::list<HostNetInterface> m_ipaddress;
};

class ResourceCollection
{
public:
	ResourceCollection();
	~ResourceCollection() = default;
	// Internal Singleton.
	static std::unique_ptr<ResourceCollection> &instance();

	std::string getHostName() const;
	// Return a snapshot rather than exposing the mutable collector state.
	HostResource getHostResource();
	pid_t getPid();

	void dump(const HostResource &resources);

	Json::Value AsJson();

private:
	const std::chrono::system_clock::time_point m_appmeshStartTime;
};

#pragma once

#include <cstdint>
#include <list>
#include <memory>
#include <ostream>

namespace os
{
	struct Memory
	{
		Memory();
		uint64_t total_bytes;
		uint64_t free_bytes;
		uint64_t available_bytes;
		uint64_t total_swap_bytes;
		uint64_t free_swap_bytes;
		bool swap_available;
	};

	std::ostream &operator<<(std::ostream &stream, const Memory &mem);

	std::shared_ptr<Memory> memory();

	struct CPU
	{
		CPU(unsigned int _id, unsigned int _core, unsigned int _socket);
		unsigned int id;
		unsigned int core;
		unsigned int socket;
	};

	std::ostream &operator<<(std::ostream &stream, const CPU &cpu);

	std::list<CPU> cpus();

	struct Load
	{
		double one;
		double five;
		double fifteen;
	};

	std::shared_ptr<Load> loadavg();

}

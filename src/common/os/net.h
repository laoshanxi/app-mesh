#pragma once

#include <list>
#include <string>
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif

namespace net
{
	struct NetworkInterfaceInfo
	{
		std::string name;    ///< Name of the network interface (ifname on POSIX, FriendlyName on Windows)
		bool ipv6;
		std::string address; ///< IP address as string (numeric form)
	};

	// Fully Qualified Domain Name (FQDN) of the host; the short hostname until the background lookup settles
	std::string hostname();

	std::string sockaddrToString(const struct sockaddr *storage);

	// Retrieves active physical and virtual network interfaces, excluding loopback.
	std::list<NetworkInterfaceInfo> getNetworkLinks();

}

#pragma once

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <pcapplusplus/PcapLiveDevice.h>

#include <packet.hxx>

namespace wirewatch {
	
	std::vector<std::pair<std::string, std::string>> listDevices();

	// Name of the first non-loopback device with an IPv4 address and a default gateway,
	// or nullopt when no device qualifies.
	std::optional<std::string> defaultDevice();

	bool capturePackets(const std::string devName, int maxPackets, int timeoutSeconds);

	bool capturePackets(pcpp::PcapLiveDevice* dev, int maxPackets, int timeoutSeconds);

} // namespace wirewatch
#include "devices.hxx"

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <pcapplusplus/IpAddress.h>
#include <pcapplusplus/PcapLiveDevice.h>
#include <pcapplusplus/PcapLiveDeviceList.h>

namespace wirewatch {

	std::vector<std::pair<std::string, std::string>> listDevices() {
		std::vector<std::pair<std::string, std::string>> devices{};

		for (const auto *dev: pcpp::PcapLiveDeviceList::getInstance().getPcapLiveDevicesList()) {
			devices.emplace_back(dev->getName(), dev->getDesc());
		}

		return devices;
	}

	// Windows lists idle adapters (WAN Miniport, Wi-Fi Direct) first, so the first device
	// is rarely the one carrying traffic. An adapter with both an address and a gateway is.
	std::optional<std::string> defaultDevice() {
		for (const auto *dev: pcpp::PcapLiveDeviceList::getInstance().getPcapLiveDevicesList()) {
			if (dev->getLoopback()) {
				continue;
			}
			if (dev->getIPv4Address() != pcpp::IPv4Address::Zero && dev->getDefaultGateway() != pcpp::IPv4Address::Zero) {
				return dev->getName();
			}
		}
		return std::nullopt;
	}

} // namespace wirewatch

#pragma once

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace wirewatch {

	std::vector<std::pair<std::string, std::string>> listDevices();

	// Name of the first non-loopback device with an IPv4 address and a default gateway,
	// or nullopt when no device qualifies.
	std::optional<std::string> defaultDevice();

} // namespace wirewatch

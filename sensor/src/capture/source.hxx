#pragma once

#include <functional>
#include <string>
#include <string_view>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	// Runs on the capture thread for a live capture and on the caller's thread for a file.
	using PacketHandler = std::function<void(pcpp::RawPacket &)>;

	struct CaptureError {
		std::string message;
	};

	inline constexpr std::string_view CAPTURE_FILTER = "tcp";

} // namespace wirewatch

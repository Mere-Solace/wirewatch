#pragma once

#include <functional>
#include <string>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	// Runs on the capture thread for a live capture and on the caller's thread for a file.
	using PacketHandler = std::function<void(pcpp::RawPacket &)>;

	struct CaptureError {
		std::string message;
	};

} // namespace wirewatch

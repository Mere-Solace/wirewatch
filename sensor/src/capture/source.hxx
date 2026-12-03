#pragma once

#include <functional>
#include <string>

#include <stats.hxx>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	// Runs on the capture thread for a live capture and on the caller's thread for a file.
	using PacketHandler = std::function<void(pcpp::RawPacket &)>;

	// Runs on the caller's thread of a live capture, a few times a second: nowTs is the wall clock in epoch seconds
	// and drops the capture library's running totals.
	using TickHandler = std::function<void(double nowTs, const DropCounters &drops)>;

	struct CaptureError {
		std::string message;
	};

} // namespace wirewatch

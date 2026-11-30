#pragma once

#include <atomic>
#include <filesystem>
#include <optional>

#include "source.hxx"

namespace wirewatch {

	// Reads a .pcapng file as pcapng and any other extension as pcap. Returns early once stop is set.
	[[nodiscard]] std::optional<CaptureError> replayPcap(
		const std::filesystem::path &path, const PacketHandler &onPacket, const std::atomic<bool> &stop);

} // namespace wirewatch

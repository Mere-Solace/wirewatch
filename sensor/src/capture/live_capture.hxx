#pragma once

#include <atomic>
#include <optional>
#include <string>

#include "source.hxx"

namespace wirewatch {

	// Blocks until stop is set. onPacket runs on the capture library's thread and onTick on the caller's, so the two
	// can run at once. Neither is called after this returns. filter is a BPF expression; empty passes every packet.
	[[nodiscard]] std::optional<CaptureError> captureLive(const std::string &interfaceName, const std::string &filter,
		const PacketHandler &onPacket, const TickHandler &onTick, const std::atomic<bool> &stop);

} // namespace wirewatch

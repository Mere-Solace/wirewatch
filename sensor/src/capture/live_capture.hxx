#pragma once

#include <atomic>
#include <optional>
#include <string>

#include "source.hxx"

namespace wirewatch {

	// Blocks until stop is set. onPacket is not called after this returns.
	[[nodiscard]] std::optional<CaptureError> captureLive(
		const std::string &interfaceName, const PacketHandler &onPacket, const std::atomic<bool> &stop);

} // namespace wirewatch

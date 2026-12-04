#pragma once

#include <chrono>

namespace wirewatch {

	// Maps a capture file's packet times onto a steady clock: the first packet is due at start, and each later packet
	// its timestamp's offset from the first packet after start. A plain value; copy freely.
	class ReplayClock {
	public:
		using TimePoint = std::chrono::steady_clock::time_point;

		ReplayClock(double firstPacketTs, TimePoint start);

		// Zero or negative when the packet is already due, including one timestamped before the first packet.
		[[nodiscard]] std::chrono::nanoseconds untilDue(double packetTs, TimePoint now) const;

		// The packet time, in epoch seconds, that is due at now.
		[[nodiscard]] double replayTs(TimePoint now) const;

	private:
		double firstPacketTs_;
		TimePoint start_;
	};

} // namespace wirewatch

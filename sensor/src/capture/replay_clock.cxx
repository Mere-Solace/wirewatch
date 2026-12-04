#include "replay_clock.hxx"

#include <chrono>

namespace wirewatch {

	ReplayClock::ReplayClock(const double firstPacketTs, const TimePoint start)
		: firstPacketTs_{firstPacketTs}, start_{start} {}

	std::chrono::nanoseconds ReplayClock::untilDue(const double packetTs, const TimePoint now) const {
		const auto offset = std::chrono::duration_cast<std::chrono::nanoseconds>(
			std::chrono::duration<double>{packetTs - firstPacketTs_});
		return (start_ + offset) - now;
	}

	double ReplayClock::replayTs(const TimePoint now) const {
		return firstPacketTs_ + std::chrono::duration<double>{now - start_}.count();
	}

} // namespace wirewatch

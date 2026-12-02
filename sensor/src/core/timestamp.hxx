#pragma once

#include <ctime>

namespace wirewatch {

	inline constexpr double NANOSECONDS_PER_SECOND = 1e9;

	// The capture time as epoch seconds, the unit of every wire record's ts.
	[[nodiscard]] constexpr double epochSeconds(const timespec &time) {
		return static_cast<double>(time.tv_sec) + static_cast<double>(time.tv_nsec) / NANOSECONDS_PER_SECOND;
	}

} // namespace wirewatch

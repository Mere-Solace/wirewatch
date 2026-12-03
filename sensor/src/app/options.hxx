#pragma once

#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <variant>

namespace wirewatch {

	struct LiveSource {
		std::string interfaceName;
	};

	struct ReplaySource {
		std::filesystem::path path;
	};

	struct SensorOptions {
		std::variant<LiveSource, ReplaySource> source;
		double statsIntervalSeconds{}; // within [MIN_STATS_INTERVAL_SECONDS, MAX_STATS_INTERVAL_SECONDS]
	};

	inline constexpr double DEFAULT_STATS_INTERVAL_SECONDS = 1.0;
	inline constexpr double MIN_STATS_INTERVAL_SECONDS = 0.1; // below this the stats records outnumber the packets
	inline constexpr double MAX_STATS_INTERVAL_SECONDS = 3600.0;

	struct HelpRequested {};

	struct UsageError {
		std::string message;
	};

	using ParseResult = std::variant<SensorOptions, HelpRequested, UsageError>;

	// args excludes the program name.
	[[nodiscard]] ParseResult parseOptions(std::span<const std::string_view> args);

	[[nodiscard]] std::string_view usage();

} // namespace wirewatch

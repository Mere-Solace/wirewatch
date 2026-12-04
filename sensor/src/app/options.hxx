#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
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
		std::uint32_t sampleEvery{}; // within [1, MAX_SAMPLE_EVERY]
		bool realtime{}; // only with ReplaySource: replay at the pace the file was captured
		std::string filter; // BPF capture filter for either source; empty passes every packet
		std::optional<std::filesystem::path> writePath; // also save every packet that passes filter here; ends in .pcap
	};

	inline constexpr double DEFAULT_STATS_INTERVAL_SECONDS = 1.0;
	inline constexpr double MIN_STATS_INTERVAL_SECONDS = 0.1; // below this the stats records outnumber the packets
	inline constexpr double MAX_STATS_INTERVAL_SECONDS = 3600.0;
	inline constexpr std::uint32_t DEFAULT_SAMPLE_EVERY = 1; // every packet record, as issue #33 asks
	inline constexpr std::uint32_t MAX_SAMPLE_EVERY = 1'000'000;

	struct HelpRequested {};

	struct UsageError {
		std::string message;
	};

	using ParseResult = std::variant<SensorOptions, HelpRequested, UsageError>;

	// args excludes the program name.
	[[nodiscard]] ParseResult parseOptions(std::span<const std::string_view> args);

	[[nodiscard]] std::string_view usage();

} // namespace wirewatch

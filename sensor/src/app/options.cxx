#include "options.hxx"

#include <cmath>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace wirewatch {

	namespace {

		constexpr std::string_view USAGE =
			"usage: sensor --interface NAME [--stats-interval SECONDS]\n"
			"       sensor --read PATH [--stats-interval SECONDS]\n"
			"\n"
			"  --interface NAME          capture on NAME until stdin closes or Ctrl+C\n"
			"  --read PATH               emit every packet in a pcap or pcapng file, then exit\n"
			"  --stats-interval SECONDS  write a stats record every SECONDS, 0.1 to 3600 (default 1)\n"
			"  -h, --help                show this message\n";

		constexpr bool isValueFlag(const std::string_view arg) {
			return arg == "--interface" || arg == "--read" || arg == "--stats-interval";
		}

		constexpr bool isMissingValue(const std::string_view value) {
			return value.empty() || value.starts_with("--");
		}

		// Whole text must be a number in range; "1s", "nan" and "inf" are rejected.
		std::optional<double> parseInterval(const std::string_view text) {
			const std::string owned{text};
			char *end = nullptr;
			const double value = std::strtod(owned.c_str(), &end);
			if (end != owned.c_str() + owned.size() || !std::isfinite(value) || value < MIN_STATS_INTERVAL_SECONDS
				|| value > MAX_STATS_INTERVAL_SECONDS) {
				return std::nullopt;
			}
			return value;
		}

	} // namespace

	std::string_view usage() {
		return USAGE;
	}

	ParseResult parseOptions(const std::span<const std::string_view> args) {
		std::optional<std::string> interfaceName;
		std::optional<std::filesystem::path> readPath;
		std::optional<double> statsInterval;

		for (std::size_t i = 0; i < args.size(); ++i) {
			const std::string_view flag = args[i];
			if (flag == "-h" || flag == "--help") {
				return HelpRequested{};
			}
			if (!isValueFlag(flag)) {
				return UsageError{"unknown argument '" + std::string{flag} + "'"};
			}
			if (i + 1 == args.size() || isMissingValue(args[i + 1])) {
				return UsageError{std::string{flag} + " needs a value"};
			}
			++i;
			const std::string_view value = args[i];

			if (flag == "--stats-interval") {
				if (statsInterval) {
					return UsageError{"--stats-interval given more than once"};
				}
				statsInterval = parseInterval(value);
				if (!statsInterval) {
					return UsageError{"--stats-interval needs a number of seconds from 0.1 to 3600, got '" + std::string{value} + "'"};
				}
			} else if (flag == "--interface") {
				if (interfaceName) {
					return UsageError{"--interface given more than once"};
				}
				interfaceName = std::string{value};
			} else {
				if (readPath) {
					return UsageError{"--read given more than once"};
				}
				readPath = std::filesystem::path{value};
			}
		}

		if (interfaceName.has_value() == readPath.has_value()) {
			return UsageError{"pass exactly one of --interface or --read"};
		}
		const double interval = statsInterval.value_or(DEFAULT_STATS_INTERVAL_SECONDS);
		if (interfaceName) {
			return SensorOptions{LiveSource{*interfaceName}, interval};
		}
		return SensorOptions{ReplaySource{*readPath}, interval};
	}

} // namespace wirewatch

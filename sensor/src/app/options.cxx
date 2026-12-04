#include "options.hxx"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace wirewatch {

	namespace {

		constexpr std::string_view USAGE =
			"usage: sensor --interface NAME [--filter EXPR] [--write FILE] [--stats-interval SECONDS] [--sample N]\n"
			"       sensor --read PATH [--realtime] [--filter EXPR] [--write FILE] [--stats-interval SECONDS] [--sample N]\n"
			"\n"
			"  --interface NAME          capture on NAME until stdin closes or Ctrl+C\n"
			"  --read PATH               emit every packet in a pcap or pcapng file, then exit\n"
			"  --realtime                with --read, replay at the pace the file was captured;\n"
			"                            also stops when stdin closes\n"
			"  --filter EXPR             only see packets matching the BPF filter EXPR, e.g. 'tcp port 443'\n"
			"  --write FILE              also save every packet that passes --filter to FILE, a pcap ending in .pcap\n"
			"  --stats-interval SECONDS  write a stats record every SECONDS, 0.1 to 3600 (default 1)\n"
			"  --sample N                write a packet record for 1 in N packets, 1 to 1000000 (default 1);\n"
			"                            flows, dns, arp and stats still see every packet\n"
			"  -h, --help                show this message\n";

		constexpr bool isValueFlag(const std::string_view arg) {
			return arg == "--interface" || arg == "--read" || arg == "--stats-interval" || arg == "--sample"
				|| arg == "--filter" || arg == "--write";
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

		// Whole text must be digits forming a number in range; "+2", "2.0" and "-1" are rejected.
		std::optional<std::uint32_t> parseSampleEvery(const std::string_view text) {
			if (text.empty() || text.size() > 7) { // MAX_SAMPLE_EVERY has 7 digits
				return std::nullopt;
			}
			std::uint32_t value = 0;
			for (const char digit : text) {
				if (digit < '0' || digit > '9') {
					return std::nullopt;
				}
				value = value * 10 + static_cast<std::uint32_t>(digit - '0');
			}
			if (value < 1 || value > MAX_SAMPLE_EVERY) {
				return std::nullopt;
			}
			return value;
		}

		struct Parsed {
			std::optional<std::string> interfaceName;
			std::optional<std::filesystem::path> readPath;
			std::optional<double> statsInterval;
			std::optional<std::uint32_t> sampleEvery;
			std::optional<std::string> filter;
			std::optional<std::filesystem::path> writePath;
			bool realtime{};
		};

		constexpr std::string_view PCAP_EXTENSION = ".pcap";

		std::optional<UsageError> once(const std::string_view flag, const bool alreadySet) {
			if (alreadySet) {
				return UsageError{std::string{flag} + " given more than once"};
			}
			return std::nullopt;
		}

		// Stores the value of a flag that takes text: --interface, --read, --filter or --write.
		std::optional<UsageError> applyText(const std::string_view flag, const std::string_view value, Parsed &parsed) {
			if (flag == "--interface") {
				if (auto error = once(flag, parsed.interfaceName.has_value())) {
					return error;
				}
				parsed.interfaceName = std::string{value};
			} else if (flag == "--read") {
				if (auto error = once(flag, parsed.readPath.has_value())) {
					return error;
				}
				parsed.readPath = std::filesystem::path{value};
			} else if (flag == "--filter") {
				if (auto error = once(flag, parsed.filter.has_value())) {
					return error;
				}
				parsed.filter = std::string{value};
			} else {
				if (auto error = once(flag, parsed.writePath.has_value())) {
					return error;
				}
				// pcapng would need a writer per link type; a classic pcap takes the first packet's
				if (!value.ends_with(PCAP_EXTENSION)) {
					return UsageError{"--write saves a classic pcap, so FILE must end in .pcap, got '" + std::string{value} + "'"};
				}
				parsed.writePath = std::filesystem::path{value};
			}
			return std::nullopt;
		}

		// Stores one flag's value in parsed, or says why it can't.
		std::optional<UsageError> apply(const std::string_view flag, const std::string_view value, Parsed &parsed) {
			if (flag == "--stats-interval") {
				if (auto error = once(flag, parsed.statsInterval.has_value())) {
					return error;
				}
				parsed.statsInterval = parseInterval(value);
				if (!parsed.statsInterval) {
					return UsageError{"--stats-interval needs a number of seconds from 0.1 to 3600, got '" + std::string{value} + "'"};
				}
			} else if (flag == "--sample") {
				if (auto error = once(flag, parsed.sampleEvery.has_value())) {
					return error;
				}
				parsed.sampleEvery = parseSampleEvery(value);
				if (!parsed.sampleEvery) {
					return UsageError{"--sample needs a whole number from 1 to 1000000, got '" + std::string{value} + "'"};
				}
			} else {
				return applyText(flag, value, parsed);
			}
			return std::nullopt;
		}

	} // namespace

	std::string_view usage() {
		return USAGE;
	}

	ParseResult parseOptions(const std::span<const std::string_view> args) {
		Parsed parsed;
		for (std::size_t i = 0; i < args.size(); ++i) {
			const std::string_view flag = args[i];
			if (flag == "-h" || flag == "--help") {
				return HelpRequested{};
			}
			if (flag == "--realtime") {
				if (parsed.realtime) {
					return UsageError{"--realtime given more than once"};
				}
				parsed.realtime = true;
				continue;
			}
			if (!isValueFlag(flag)) {
				return UsageError{"unknown argument '" + std::string{flag} + "'"};
			}
			if (i + 1 == args.size() || isMissingValue(args[i + 1])) {
				return UsageError{std::string{flag} + " needs a value"};
			}
			++i;
			if (std::optional<UsageError> error = apply(flag, args[i], parsed)) {
				return *error;
			}
		}

		if (parsed.interfaceName.has_value() == parsed.readPath.has_value()) {
			return UsageError{"pass exactly one of --interface or --read"};
		}
		if (parsed.readPath && parsed.writePath && parsed.readPath->lexically_normal() == parsed.writePath->lexically_normal()) {
			return UsageError{"--write names the file --read is replaying, which would erase it. Save to a different file"};
		}
		const double interval = parsed.statsInterval.value_or(DEFAULT_STATS_INTERVAL_SECONDS);
		const std::uint32_t sampleEvery = parsed.sampleEvery.value_or(DEFAULT_SAMPLE_EVERY);
		if (parsed.interfaceName) {
			if (parsed.realtime) {
				return UsageError{"--realtime only applies to --read: a live capture is already in real time. Drop --realtime, or replay a file with --read"};
			}
			return SensorOptions{LiveSource{*parsed.interfaceName}, interval, sampleEvery, false,
				parsed.filter.value_or(""), parsed.writePath};
		}
		return SensorOptions{ReplaySource{*parsed.readPath}, interval, sampleEvery, parsed.realtime,
			parsed.filter.value_or(""), parsed.writePath};
	}

} // namespace wirewatch

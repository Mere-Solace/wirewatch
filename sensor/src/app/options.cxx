#include "options.hxx"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace wirewatch {

	namespace {

		constexpr std::string_view USAGE =
			"usage: sensor --interface NAME\n"
			"       sensor --read PATH\n"
			"\n"
			"  --interface NAME  capture on NAME until stdin closes or Ctrl+C\n"
			"  --read PATH       emit every packet in a pcap or pcapng file, then exit\n"
			"  -h, --help        show this message\n";

		constexpr bool isValueFlag(const std::string_view arg) {
			return arg == "--interface" || arg == "--read";
		}

		constexpr bool isMissingValue(const std::string_view value) {
			return value.empty() || value.starts_with("--");
		}

	} // namespace

	std::string_view usage() {
		return USAGE;
	}

	ParseResult parseOptions(const std::span<const std::string_view> args) {
		std::optional<std::string> interfaceName;
		std::optional<std::filesystem::path> readPath;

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

			if (flag == "--interface") {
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
		if (interfaceName) {
			return SensorOptions{LiveSource{*interfaceName}};
		}
		return SensorOptions{ReplaySource{*readPath}};
	}

} // namespace wirewatch

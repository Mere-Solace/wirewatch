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
	};

	struct HelpRequested {};

	struct UsageError {
		std::string message;
	};

	using ParseResult = std::variant<SensorOptions, HelpRequested, UsageError>;

	// args excludes the program name.
	[[nodiscard]] ParseResult parseOptions(std::span<const std::string_view> args);

	[[nodiscard]] std::string_view usage();

} // namespace wirewatch

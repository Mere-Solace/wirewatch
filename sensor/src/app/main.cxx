#include <atomic>
#include <cstddef>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>
#include <variant>
#include <vector>

#include <pcapplusplus/RawPacket.h>

#include <live_capture.hxx>
#include <pcap_replay.hxx>
#include <record_emitter.hxx>
#include <source.hxx>

#include "options.hxx"
#include "stop_signal.hxx"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
// Npcap installs to System32\Npcap, which isn't on the DLL search path
// unless it was installed in WinPcap-compatible mode.
static bool loadNpcap() {
	char dir[MAX_PATH];
	const UINT len = GetSystemDirectoryA(dir, MAX_PATH);
	if (len == 0 || len >= MAX_PATH) {
		return false;
	}
	strcat_s(dir, "\\Npcap");
	SetDllDirectoryA(dir);
	return LoadLibraryA("wpcap.dll") != nullptr;
}
#endif

namespace {

	constexpr int EXIT_RUNTIME_ERROR = 1;
	constexpr int EXIT_USAGE_ERROR = 2;

	int exitCode(const std::optional<wirewatch::CaptureError> &error) {
		if (!error) {
			return 0;
		}
		std::cerr << "sensor: " << error->message << '\n';
		return EXIT_RUNTIME_ERROR;
	}

} // namespace

int main(int argc, char *argv[]) {
	const std::span<char *> argSpan{argv, static_cast<std::size_t>(argc)};
	const std::vector<std::string_view> args(argSpan.begin() + 1, argSpan.end());

	// parse arguments and handle malformed input
	const wirewatch::ParseResult parsed = wirewatch::parseOptions(args);
	if (std::holds_alternative<wirewatch::HelpRequested>(parsed)) {
		std::cerr << wirewatch::usage();
		return 0;
	}
	if (const auto *error = std::get_if<wirewatch::UsageError>(&parsed)) {
		std::cerr << "sensor: " << error->message << "\n\n" << wirewatch::usage();
		return EXIT_USAGE_ERROR;
	}
	const auto &options = std::get<wirewatch::SensorOptions>(parsed);

#ifdef _WIN32
	if (!loadNpcap()) {
		std::cerr << "sensor: Npcap not found. The sensor needs it for live capture and for reading pcap files. Install it from https://npcap.com\n";
		return EXIT_RUNTIME_ERROR;
	}
#endif

	// allow for termination/interruption 
	const std::atomic<bool> &stop = wirewatch::installStopHandlers();

	const auto *live = std::get_if<wirewatch::LiveSource>(&options.source);
	wirewatch::RecordEmitter emitter{std::cout, options.statsIntervalSeconds,
		live != nullptr ? wirewatch::StatsClock::Ticks : wirewatch::StatsClock::PacketTime};
	const wirewatch::PacketHandler onPacket = [&emitter](pcpp::RawPacket &raw) { emitter.onPacket(raw); };

	std::optional<wirewatch::CaptureError> error;
	if (live != nullptr) {
		wirewatch::stopOnStdinClose();
		const wirewatch::TickHandler onTick
			= [&emitter](const double nowTs, const wirewatch::DropCounters &drops) { emitter.onTick(nowTs, drops); };
		error = wirewatch::captureLive(live->interfaceName, onPacket, onTick, stop);
	} else {
		error = wirewatch::replayPcap(std::get<wirewatch::ReplaySource>(options.source).path, onPacket, stop);
	}
	emitter.finish();
	return exitCode(error);
}

#include <atomic>
#include <cstddef>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <pcapplusplus/Logger.h>
#include <pcapplusplus/RawPacket.h>

#include <live_capture.hxx>
#include <pcap_replay.hxx>
#include <pcap_saver.hxx>
#include <record_emitter.hxx>
#include <record_writer.hxx>
#include <source.hxx>

#include "options.hxx"
#include "stop_signal.hxx"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <fcntl.h>
#include <io.h>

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

// Text mode would turn each record's '\n' into "\r\n" on the way to the backend.
static void binaryStdout() {
	_setmode(_fileno(stdout), _O_BINARY);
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

	// PcapPlusPlus parses every TCP segment on port 53 as a whole DNS message. A client that sends the 2-byte length
	// prefix in its own segment, as seen from Windows, makes it read the next segment 2 bytes off, and it logs "more
	// than 300 resources" for each lookup. The sensor decodes DNS itself (core/dns_decode), so those logs are noise.
	pcpp::Logger::getInstance().setLogLevel(pcpp::PacketLogModuleDnsLayer, pcpp::LogLevel::Off);

#ifdef _WIN32
	if (!loadNpcap()) {
		std::cerr << "sensor: Npcap not found. The sensor needs it for live capture and for reading pcap files. Install it from https://npcap.com\n";
		return EXIT_RUNTIME_ERROR;
	}
	binaryStdout();
#endif

	// allow for termination/interruption 
	const std::atomic<bool> &stop = wirewatch::installStopHandlers();

	const auto *live = std::get_if<wirewatch::LiveSource>(&options.source);
	// Live: the capture callback must never wait on the backend, so records are dropped and counted instead.
	// File: nothing is lost by waiting, so replay slows to the backend's pace and stays complete.
	wirewatch::RecordWriter writer{std::cout, live != nullptr ? wirewatch::WhenFull::Drop : wirewatch::WhenFull::Wait};
	// Ticks close stats intervals and idle flows during gaps between packets, which only live and paced replay have.
	const bool ticks = live != nullptr || options.realtime;
	wirewatch::RecordEmitter emitter{writer, options.statsIntervalSeconds,
		ticks ? wirewatch::StatsClock::Ticks : wirewatch::StatsClock::PacketTime, options.sampleEvery};
	std::optional<wirewatch::PcapSaver> saver;
	if (options.writePath) {
		auto created = wirewatch::PcapSaver::create(*options.writePath);
		if (const auto *error = std::get_if<wirewatch::CaptureError>(&created)) {
			return exitCode(*error);
		}
		saver.emplace(std::move(std::get<wirewatch::PcapSaver>(created)));
	}
	const wirewatch::PacketHandler onPacket = [&emitter, &saver](pcpp::RawPacket &raw) {
		if (saver) {
			saver->write(raw);
		}
		emitter.onPacket(raw);
	};
	const wirewatch::TickHandler onTick
		= [&emitter](const double nowTs, const wirewatch::DropCounters &drops) { emitter.onTick(nowTs, drops); };

	std::optional<wirewatch::CaptureError> error;
	if (live != nullptr) {
		wirewatch::stopOnStdinClose();
		error = wirewatch::captureLive(live->interfaceName, options.filter, onPacket, onTick, stop);
	} else if (options.realtime) {
		wirewatch::stopOnStdinClose();
		error = wirewatch::replayPcapRealtime(
			std::get<wirewatch::ReplaySource>(options.source).path, options.filter, onPacket, onTick, stop);
	} else {
		error = wirewatch::replayPcap(
			std::get<wirewatch::ReplaySource>(options.source).path, options.filter, onPacket, stop);
	}
	emitter.finish();
	writer.stop();
	if (saver) {
		std::cerr << "sensor: " << saver->summary() << '\n';
	}
	return exitCode(error);
}

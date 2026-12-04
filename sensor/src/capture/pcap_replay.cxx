#include "pcap_replay.hxx"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <variant>

#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/RawPacket.h>

#include <stats.hxx>
#include <timestamp.hxx>

#include "replay_clock.hxx"
#include "source.hxx"

namespace wirewatch {

	namespace {

		// The stop flag can be set from a signal handler, which can't wake a waiting thread, so a wait for the next
		// packet sleeps in slices this long. Also how often onTick runs during a wait, so a stats interval with no
		// packets ends at most this late.
		constexpr auto STOP_POLL_INTERVAL = std::chrono::milliseconds{100};

		using Reader = std::unique_ptr<pcpp::IFileReaderDevice>;

		std::variant<Reader, CaptureError> openReader(const std::filesystem::path &path, const std::string &filter) {
			std::error_code ec;
			if (!std::filesystem::is_regular_file(path, ec)) {
				return CaptureError{"No pcap file at '" + path.string()
					+ "': the path does not exist or is not a file. Check the path passed to --read."};
			}
			Reader reader{pcpp::IFileReaderDevice::getReader(path.string())};
			if (!reader || !reader->open()) {
				return CaptureError{"Cannot read '" + path.string()
					+ "': it is not a pcap or pcapng file, or it can't be opened. Check that the file is a capture and is readable."};
			}
			if (!filter.empty() && !reader->setFilter(filter)) {
				return CaptureError{"Capture filter '" + filter
					+ "' is not valid BPF (libpcap's reason is above). Fix the expression, e.g. 'tcp port 443' or 'host 10.0.0.5', or drop --filter."};
			}
			return reader;
		}

		// Ticks and sleeps until the packet at packetTs is due. False if stop was set first.
		bool waitUntilDue(const ReplayClock &clock, const double packetTs, const TickHandler &onTick,
			const std::atomic<bool> &stop) {
			while (!stop.load()) {
				const auto now = std::chrono::steady_clock::now();
				const std::chrono::nanoseconds wait = clock.untilDue(packetTs, now);
				if (wait <= std::chrono::nanoseconds::zero()) {
					return true;
				}
				onTick(clock.replayTs(now), DropCounters{});
				std::this_thread::sleep_for(std::min<std::chrono::nanoseconds>(wait, STOP_POLL_INTERVAL));
			}
			return false;
		}

	} // namespace

	std::optional<CaptureError> replayPcap(const std::filesystem::path &path, const std::string &filter,
		const PacketHandler &onPacket, const std::atomic<bool> &stop) {
		auto opened = openReader(path, filter);
		if (auto *error = std::get_if<CaptureError>(&opened)) {
			return *error;
		}
		const Reader &reader = std::get<Reader>(opened);

		pcpp::RawPacket raw;
		while (!stop.load() && reader->getNextPacket(raw)) {
			onPacket(raw);
		}
		return std::nullopt;
	}

	std::optional<CaptureError> replayPcapRealtime(const std::filesystem::path &path, const std::string &filter,
		const PacketHandler &onPacket, const TickHandler &onTick, const std::atomic<bool> &stop) {
		auto opened = openReader(path, filter);
		if (auto *error = std::get_if<CaptureError>(&opened)) {
			return *error;
		}
		const Reader &reader = std::get<Reader>(opened);

		std::optional<ReplayClock> clock;
		pcpp::RawPacket raw;
		while (!stop.load() && reader->getNextPacket(raw)) {
			const double ts = epochSeconds(raw.getPacketTimeStamp());
			if (!clock) {
				clock.emplace(ts, std::chrono::steady_clock::now());
			}
			if (!waitUntilDue(*clock, ts, onTick, stop)) {
				break;
			}
			// Also when the packet was due before the loop got to it, so stats intervals close while replay runs behind.
			onTick(ts, DropCounters{});
			onPacket(raw);
		}
		return std::nullopt;
	}

} // namespace wirewatch

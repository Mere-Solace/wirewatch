#include "pcap_replay.hxx"

#include <atomic>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <system_error>

#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/RawPacket.h>

#include "source.hxx"

namespace wirewatch {

	std::optional<CaptureError> replayPcap(
		const std::filesystem::path &path, const PacketHandler &onPacket, const std::atomic<bool> &stop) {
		std::error_code ec;
		if (!std::filesystem::is_regular_file(path, ec)) {
			return CaptureError{"No pcap file at '" + path.string()
				+ "': the path does not exist or is not a file. Check the path passed to --read."};
		}

		const std::unique_ptr<pcpp::IFileReaderDevice> reader{pcpp::IFileReaderDevice::getReader(path.string())};
		if (!reader || !reader->open()) {
			return CaptureError{"Cannot read '" + path.string()
				+ "': it is not a pcap or pcapng file, or it can't be opened. Check that the file is a capture and is readable."};
		}

		if (!reader->setFilter(std::string{CAPTURE_FILTER})) {
			return CaptureError{"Cannot apply the capture filter to '" + path.string()
				+ "': libpcap rejected it (see the message above). This is a sensor bug; report it with that message."};
		}

		pcpp::RawPacket raw;
		while (!stop.load() && reader->getNextPacket(raw)) {
			onPacket(raw);
		}
		return std::nullopt;
	}

} // namespace wirewatch

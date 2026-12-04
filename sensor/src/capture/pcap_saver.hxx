#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <variant>

#include <pcapplusplus/RawPacket.h>

#include "source.hxx"

namespace pcpp {
	class PcapFileWriterDevice;
}

namespace wirewatch {

	// Saves packets to a classic pcap file, for --write. Owns the open file and closes it when destroyed, so destroy it
	// only after the capture that calls write has stopped. Not thread-safe: call write from one thread at a time.
	class PcapSaver {
	public:
		// Creates path, emptying a file already there, so a path that can't be written fails before capture starts.
		[[nodiscard]] static std::variant<PcapSaver, CaptureError> create(const std::filesystem::path &path);

		PcapSaver(const PcapSaver &) = delete;
		PcapSaver &operator=(const PcapSaver &) = delete;
		PcapSaver(PcapSaver &&) noexcept;
		PcapSaver &operator=(PcapSaver &&) noexcept;
		~PcapSaver();

		// The file takes the link type of the first packet. A packet with another link type, or any packet after the
		// file failed to open, is not saved and counts as skipped.
		void write(const pcpp::RawPacket &raw);

		[[nodiscard]] std::uint64_t saved() const { return saved_; }
		[[nodiscard]] std::uint64_t skipped() const { return skipped_; }
		// One line for the end of a run: where the packets went, and why any were skipped.
		[[nodiscard]] std::string summary() const;

	private:
		explicit PcapSaver(std::filesystem::path path);

		std::filesystem::path path_;
		std::unique_ptr<pcpp::PcapFileWriterDevice> writer_;
		pcpp::LinkLayerType linkType_{pcpp::LINKTYPE_ETHERNET};
		bool openFailed_{};
		std::uint64_t saved_{};
		std::uint64_t skipped_{};
	};

} // namespace wirewatch

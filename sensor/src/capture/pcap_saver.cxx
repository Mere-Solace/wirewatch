#include "pcap_saver.hxx"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <utility>
#include <variant>

#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/RawPacket.h>

#include "source.hxx"

namespace wirewatch {

	PcapSaver::PcapSaver(std::filesystem::path path) : path_{std::move(path)} {}

	PcapSaver::PcapSaver(PcapSaver &&) noexcept = default;
	PcapSaver &PcapSaver::operator=(PcapSaver &&) noexcept = default;
	PcapSaver::~PcapSaver() = default; // PcapFileWriterDevice's destructor closes the file

	std::variant<PcapSaver, CaptureError> PcapSaver::create(const std::filesystem::path &path) {
		// The pcap writer can only open once it knows the link type, which comes with the first packet. Creating the
		// file now reports a bad directory or a missing permission at startup instead of after the first packet.
		const std::ofstream probe{path, std::ios::binary | std::ios::trunc};
		if (!probe) {
			return CaptureError{"Cannot create '" + path.string()
				+ "' for --write: the folder does not exist or is not writable. Pick a path in a folder you can write to."};
		}
		return PcapSaver{path};
	}

	void PcapSaver::write(const pcpp::RawPacket &raw) {
		if (!writer_ && !openFailed_) {
			linkType_ = raw.getLinkLayerType();
			writer_ = std::make_unique<pcpp::PcapFileWriterDevice>(path_.string(), linkType_);
			if (!writer_->open()) {
				writer_.reset();
				openFailed_ = true;
			}
		}
		// checked here because the writer logs an error for every packet of another link type
		if (!writer_ || raw.getLinkLayerType() != linkType_ || !writer_->writePacket(raw)) {
			++skipped_;
			return;
		}
		++saved_;
	}

	std::string PcapSaver::summary() const {
		std::string line
			= "saved " + std::to_string(saved_) + (saved_ == 1 ? " packet" : " packets") + " to " + path_.string();
		if (openFailed_) {
			line += "; the file could not be opened for writing once capture started, so " + std::to_string(skipped_)
				+ " packets were not saved. Check the disk has room and the file is not locked";
		} else if (skipped_ > 0) {
			line += "; skipped " + std::to_string(skipped_)
				+ " with a different link type from the first packet, which a single pcap can't hold";
		}
		return line;
	}

} // namespace wirewatch

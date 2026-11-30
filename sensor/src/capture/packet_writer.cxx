#include "packet_writer.hxx"

#include <ostream>

#include <nlohmann/json.hpp>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

namespace wirewatch {

	void writePacket(pcpp::RawPacket &raw, std::ostream &out) {
		const pcpp::Packet packet{&raw};

		const auto *const ipv4 = packet.getLayerOfType<pcpp::IPv4Layer>();
		if (ipv4 == nullptr) {
			return;
		}

		nlohmann::json record{};
		record["src"] = ipv4->getSrcIPAddress().toString();
		record["dst"] = ipv4->getDstIPAddress().toString();
		record["frame_len"] = raw.getFrameLength();
		record["cap_len"] = raw.getRawDataLen();
		record["tv_sec"] = raw.getPacketTimeStamp().tv_sec;
		record["tv_nsec"] = raw.getPacketTimeStamp().tv_nsec;

		out << record.dump() << std::endl;
	}

} // namespace wirewatch

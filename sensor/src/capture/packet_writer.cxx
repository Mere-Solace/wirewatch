#include "packet_writer.hxx"

#include <optional>
#include <ostream>

#include <nlohmann/json.hpp>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <packet.hxx>
#include <packet_decode.hxx>

namespace wirewatch {

	void writePacket(pcpp::RawPacket &raw, std::ostream &out) {
		const pcpp::Packet packet{&raw};

		const std::optional<PacketRecord> record = decodePacket(packet);
		if (!record) {
			return;
		}

		// Flush every line: the backend reads records as they arrive, not when a buffer fills.
		out << nlohmann::json(*record).dump() << std::endl;
	}

} // namespace wirewatch

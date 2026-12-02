#include "record_emitter.hxx"

#include <optional>
#include <ostream>

#include <nlohmann/json.hpp>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <arp.hxx>
#include <arp_decode.hxx>
#include <dns.hxx>
#include <dns_decode.hxx>
#include <dns_tracker.hxx>
#include <packet.hxx>
#include <packet_decode.hxx>
#include <timestamp.hxx>

namespace wirewatch {

	namespace {

		template <typename Record> void write(std::ostream &out, const Record &record) {
			const nlohmann::json json = record;
			// DNS names come straight off the wire; replace keeps hostile bytes from throwing out of dump().
			// Flush every line: the backend reads records as they arrive, not when a buffer fills.
			out << json.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << std::endl;
		}

	} // namespace

	RecordEmitter::RecordEmitter(std::ostream &out) : out_{out} {}

	void RecordEmitter::onPacket(pcpp::RawPacket &raw) {
		const pcpp::Packet packet{&raw};

		if (const std::optional<PacketRecord> record = decodePacket(packet)) {
			write(out_, *record);
		}
		if (const std::optional<ArpRecord> record = decodeArp(packet)) {
			write(out_, *record);
		}
		if (const std::optional<DnsMessage> message = decodeDns(packet)) {
			if (const std::optional<DnsRecord> record = dns_.update(*message)) {
				write(out_, *record);
			}
		}
		for (const DnsRecord &unanswered : dns_.expire(epochSeconds(raw.getPacketTimeStamp()))) {
			write(out_, unanswered);
		}
	}

} // namespace wirewatch

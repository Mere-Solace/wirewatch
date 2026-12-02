#include "arp_decode.hxx"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include <pcapplusplus/ArpLayer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include "timestamp.hxx"

namespace wirewatch {

	namespace {

		constexpr std::uint16_t HARDWARE_ETHERNET = 1;
		constexpr std::size_t HARDWARE_TYPE_OFFSET = 0;
		constexpr std::size_t PROTOCOL_TYPE_OFFSET = 2;
		constexpr std::size_t HARDWARE_SIZE_OFFSET = 4;
		constexpr std::size_t PROTOCOL_SIZE_OFFSET = 5;
		constexpr std::uint16_t PROTOCOL_IPV4 = 0x0800;
		constexpr std::uint8_t MAC_LEN = 6;
		constexpr std::uint8_t IPV4_LEN = 4;

		std::uint16_t readBigEndian16(std::span<const std::uint8_t> bytes, std::size_t offset) {
			return static_cast<std::uint16_t>((bytes[offset] << 8U) | bytes[offset + 1]);
		}

		// pcpp::arphdr assumes 6-byte hardware and 4-byte protocol addresses; anything else would be read at the
		// wrong offsets. PcapPlusPlus only builds an ArpLayer when the full fixed header is present.
		bool isEthernetIpv4(std::span<const std::uint8_t> header) {
			return readBigEndian16(header, HARDWARE_TYPE_OFFSET) == HARDWARE_ETHERNET
				&& readBigEndian16(header, PROTOCOL_TYPE_OFFSET) == PROTOCOL_IPV4
				&& header[HARDWARE_SIZE_OFFSET] == MAC_LEN && header[PROTOCOL_SIZE_OFFSET] == IPV4_LEN;
		}

	} // namespace

	std::optional<ArpRecord> decodeArp(const pcpp::Packet &packet) {
		const auto *const arp = packet.getLayerOfType<pcpp::ArpLayer>();
		const pcpp::RawPacket *const raw = packet.getRawPacketReadOnly();
		if (arp == nullptr || raw == nullptr || !isEthernetIpv4({arp->getData(), arp->getDataLen()})) {
			return std::nullopt;
		}

		ArpRecord record;
		if (arp->isRequest()) {
			record.op = ArpOp::Request;
		} else if (arp->isReply()) {
			record.op = ArpOp::Reply;
		} else {
			return std::nullopt;
		}
		record.ts = epochSeconds(raw->getPacketTimeStamp());
		record.senderMac = arp->getSenderMacAddress().toString();
		record.senderIp = arp->getSenderIpAddr().toString();
		record.targetMac = arp->getTargetMacAddress().toString();
		record.targetIp = arp->getTargetIpAddr().toString();
		return record;
	}

} // namespace wirewatch

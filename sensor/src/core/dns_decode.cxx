#include "dns_decode.hxx"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <pcapplusplus/DnsLayer.h>
#include <pcapplusplus/DnsResource.h>
#include <pcapplusplus/DnsResourceData.h>
#include <pcapplusplus/IPLayer.h>
#include <pcapplusplus/Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>
#include <pcapplusplus/UdpLayer.h>

#include "timestamp.hxx"

namespace wirewatch {

	namespace {

		constexpr std::uint16_t DNS_PORT = 53;

		// RFC 1035 section 4.1.1 header layout, read from the bytes so byte order is explicit.
		constexpr std::size_t TXID_OFFSET = 0;
		constexpr std::size_t FLAGS_OFFSET = 2;
		constexpr std::size_t QDCOUNT_OFFSET = 4;
		constexpr std::uint16_t QR_BIT = 0x8000;
		constexpr std::uint16_t OPCODE_MASK = 0x7800;
		constexpr std::uint16_t RCODE_MASK = 0x000F;

		constexpr std::size_t IPV4_DATA_LEN = 4;
		constexpr std::size_t IPV6_DATA_LEN = 16;

		constexpr std::array<std::pair<std::uint16_t, const char *>, 13> TYPE_NAMES{{
			{1, "A"},
			{2, "NS"},
			{5, "CNAME"},
			{6, "SOA"},
			{12, "PTR"},
			{15, "MX"},
			{16, "TXT"},
			{28, "AAAA"},
			{33, "SRV"},
			{64, "SVCB"},
			{65, "HTTPS"},
			{255, "ANY"},
			{257, "CAA"},
		}};

		constexpr std::array<const char *, 6> RCODE_NAMES{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};

		std::uint16_t readBigEndian16(std::span<const std::uint8_t> bytes, std::size_t offset) {
			return static_cast<std::uint16_t>((bytes[offset] << 8U) | bytes[offset + 1]);
		}

		// RFC 3597 spells an unnamed type as TYPE<n>.
		std::string typeName(std::uint16_t type) {
			for (const auto &[number, name] : TYPE_NAMES) {
				if (number == type) {
					return name;
				}
			}
			return "TYPE" + std::to_string(type);
		}

		std::string rcodeName(std::uint16_t rcode) {
			return rcode < RCODE_NAMES.size() ? RCODE_NAMES.at(rcode) : "RCODE" + std::to_string(rcode);
		}

		std::string withoutTrailingDot(std::string name) {
			if (!name.empty() && name.back() == '.') {
				name.pop_back();
			}
			return name;
		}

		// Only answers PcapPlusPlus parsed in bounds are walked; the header's answer count is not trusted.
		std::vector<std::string> readAnswers(pcpp::DnsLayer &dns) {
			std::vector<std::string> answers;
			for (pcpp::DnsResource *answer = dns.getFirstAnswer(); answer != nullptr && answers.size() < MAX_DNS_ANSWERS;
				answer = dns.getNextAnswer(answer)) {
				const pcpp::DnsType type = answer->getDnsType();
				const std::size_t length = answer->getDataLength();
				const bool wellFormed = (type == pcpp::DNS_TYPE_A && length == IPV4_DATA_LEN)
					|| (type == pcpp::DNS_TYPE_AAAA && length == IPV6_DATA_LEN) || type == pcpp::DNS_TYPE_CNAME;
				if (wellFormed) {
					const pcpp::DnsResourceDataPtr data = answer->getData();
					if (data) {
						answers.push_back(withoutTrailingDot(data->toString()));
					}
				}
			}
			return answers;
		}

	} // namespace

	std::optional<DnsMessage> decodeDns(const pcpp::Packet &packet) {
		auto *const dns = packet.getLayerOfType<pcpp::DnsLayer>();
		if (dns == nullptr) {
			return std::nullopt;
		}
		const auto *const udp = dynamic_cast<const pcpp::UdpLayer *>(dns->getPrevLayer());
		const auto *const ip = udp != nullptr ? dynamic_cast<const pcpp::IPLayer *>(udp->getPrevLayer()) : nullptr;
		const pcpp::RawPacket *const raw = packet.getRawPacketReadOnly();
		if (ip == nullptr || raw == nullptr) {
			return std::nullopt;
		}

		// PcapPlusPlus only builds a DnsLayer when the 12-byte header is present.
		const std::span<const std::uint8_t> header{dns->getData(), dns->getDataLen()};
		const std::uint16_t flags = readBigEndian16(header, FLAGS_OFFSET);
		const bool isResponse = (flags & QR_BIT) != 0;
		const bool standardQuery = (flags & OPCODE_MASK) == 0;
		const bool toOrFromPort53 = isResponse ? udp->getSrcPort() == DNS_PORT : udp->getDstPort() == DNS_PORT;
		const pcpp::DnsQuery *const question = dns->getFirstQuery();
		if (!standardQuery || !toOrFromPort53 || readBigEndian16(header, QDCOUNT_OFFSET) != 1 || question == nullptr) {
			return std::nullopt;
		}

		DnsMessage message;
		message.ts = epochSeconds(raw->getPacketTimeStamp());
		message.srcIp = ip->getSrcIPAddress().toString();
		message.dstIp = ip->getDstIPAddress().toString();
		message.srcPort = udp->getSrcPort();
		message.dstPort = udp->getDstPort();
		message.txid = readBigEndian16(header, TXID_OFFSET);
		message.isResponse = isResponse;
		message.qname = withoutTrailingDot(question->getName());
		message.qtype = typeName(static_cast<std::uint16_t>(question->getDnsType()));
		message.rcode = rcodeName(flags & RCODE_MASK);
		if (isResponse) {
			message.answers = readAnswers(*dns);
		}
		return message;
	}

} // namespace wirewatch

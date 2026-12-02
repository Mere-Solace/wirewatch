#include "frames.hxx"

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string_view>
#include <vector>

namespace frames {

	Bytes concat(std::initializer_list<Bytes> parts) {
		Bytes out;
		for (const Bytes &part : parts) {
			out.insert(out.end(), part.begin(), part.end());
		}
		return out;
	}

	std::uint8_t high(std::uint16_t value) {
		return static_cast<std::uint8_t>(value >> 8U);
	}

	std::uint8_t low(std::uint16_t value) {
		return static_cast<std::uint8_t>(value & 0xFFU);
	}

	Bytes ethernet(std::uint16_t etherType) {
		return {0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, high(etherType), low(etherType)};
	}

	Bytes ipv4(std::uint8_t protocol, std::size_t payloadLen, const Ipv4Options &options) {
		const auto totalLen = static_cast<std::uint16_t>(IPV4_HEADER_LEN + payloadLen);
		const Ipv4Address &src = options.src;
		const Ipv4Address &dst = options.dst;
		return {0x45, 0, high(totalLen), low(totalLen), 0, 1, high(options.flagsAndOffset), low(options.flagsAndOffset),
			64, protocol, 0, 0, src[0], src[1], src[2], src[3], dst[0], dst[1], dst[2], dst[3]};
	}

	Bytes ipv6(std::uint8_t nextHeader, std::size_t payloadLen) {
		const auto len = static_cast<std::uint16_t>(payloadLen);
		Bytes header{0x60, 0, 0, 0, high(len), low(len), nextHeader, 64};
		const std::array<std::uint8_t, 16> src{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
		std::array<std::uint8_t, 16> dst = src;
		dst.back() = 2;
		header.insert(header.end(), src.begin(), src.end());
		header.insert(header.end(), dst.begin(), dst.end());
		return header;
	}

	Bytes tcp(std::uint16_t srcPort, std::uint16_t dstPort, std::uint8_t flags) {
		return {high(srcPort), low(srcPort), high(dstPort), low(dstPort), 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xFF,
			0xFF, 0, 0, 0, 0};
	}

	Bytes udp(std::uint16_t srcPort, std::uint16_t dstPort, std::size_t payloadLen) {
		const auto len = static_cast<std::uint16_t>(UDP_HEADER_LEN + payloadLen);
		return {high(srcPort), low(srcPort), high(dstPort), low(dstPort), high(len), low(len), 0, 0};
	}

	Bytes icmpEchoRequest() {
		return {8, 0, 0, 0, 0, 1, 0, 1};
	}

	Bytes icmpv6EchoRequest() {
		return {128, 0, 0, 0, 0, 1, 0, 1};
	}

	Bytes dnsName(std::string_view name) {
		Bytes out;
		while (!name.empty()) {
			const std::size_t dot = name.find('.');
			const std::string_view label = name.substr(0, dot);
			out.push_back(static_cast<std::uint8_t>(label.size()));
			out.insert(out.end(), label.begin(), label.end());
			name = dot == std::string_view::npos ? std::string_view{} : name.substr(dot + 1);
		}
		out.push_back(0);
		return out;
	}

	Bytes dnsMessage(std::uint16_t txid, std::uint16_t flags, std::string_view name, std::uint16_t qtype,
		const std::vector<DnsAnswer> &answers) {
		const auto answerCount = static_cast<std::uint16_t>(answers.size());
		Bytes out{high(txid), low(txid), high(flags), low(flags), 0, 1, high(answerCount), low(answerCount), 0, 0, 0, 0};
		const Bytes question = dnsName(name);
		out.insert(out.end(), question.begin(), question.end());
		out.insert(out.end(), {high(qtype), low(qtype), 0, 1});
		constexpr std::uint8_t POINTER_TO_QUESTION_NAME[] = {0xC0, 12};
		for (const auto &[type, data] : answers) {
			const auto dataLen = static_cast<std::uint16_t>(data.size());
			out.insert(out.end(), std::begin(POINTER_TO_QUESTION_NAME), std::end(POINTER_TO_QUESTION_NAME));
			out.insert(out.end(), {high(type), low(type), 0, 1, 0, 0, 0x0E, 0x10, high(dataLen), low(dataLen)});
			out.insert(out.end(), data.begin(), data.end());
		}
		return out;
	}

	Bytes arpRequest() {
		return {0, 1, 0x08, 0, 6, 4, 0, ARP_REQUEST, 0x02, 0, 0, 0, 0, 0x01, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2};
	}

	Bytes arpReply() {
		return {0, 1, 0x08, 0, 6, 4, 0, ARP_REPLY, 0x02, 0, 0, 0, 0, 0x02, 10, 0, 0, 2, 0x02, 0, 0, 0, 0, 0x01, 10, 0, 0,
			1};
	}

} // namespace frames

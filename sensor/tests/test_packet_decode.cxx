#include <array>
#include <cstdint>
#include <ctime>
#include <initializer_list>
#include <optional>
#include <vector>

#include <doctest/doctest.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <packet_decode.hxx>

using wirewatch::PacketRecord;
using wirewatch::Proto;

namespace {

	using Bytes = std::vector<std::uint8_t>;

	constexpr std::uint16_t ETHERTYPE_IPV4 = 0x0800;
	constexpr std::uint16_t ETHERTYPE_IPV6 = 0x86DD;
	constexpr std::uint16_t ETHERTYPE_ARP = 0x0806;

	constexpr std::uint8_t IPPROTO_ICMP_ = 1;
	constexpr std::uint8_t IPPROTO_TCP_ = 6;
	constexpr std::uint8_t IPPROTO_UDP_ = 17;
	constexpr std::uint8_t IPPROTO_IPV6_ = 41;
	constexpr std::uint8_t IPPROTO_ICMPV6_ = 58;

	constexpr std::uint16_t DONT_FRAGMENT = 0x4000;
	constexpr std::uint16_t MORE_FRAGMENTS = 0x2000;

	constexpr std::uint8_t FIN = 0x01;
	constexpr std::uint8_t SYN = 0x02;
	constexpr std::uint8_t ACK = 0x10;
	constexpr std::uint8_t ALL_FLAGS = 0xFF;

	constexpr std::size_t IPV4_HEADER_LEN = 20;
	constexpr std::size_t TCP_HEADER_LEN = 20;

	constexpr timespec CAPTURE_TIME{1764547200, 500000000};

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

	// 10.0.0.1 -> 10.0.0.2; the checksum is left zero, which the decoder doesn't check.
	Bytes ipv4(std::uint8_t protocol, std::size_t payloadLen, std::uint16_t flagsAndOffset = DONT_FRAGMENT) {
		const auto totalLen = static_cast<std::uint16_t>(IPV4_HEADER_LEN + payloadLen);
		return {0x45, 0, high(totalLen), low(totalLen), 0, 1, high(flagsAndOffset), low(flagsAndOffset), 64, protocol,
			0, 0, 10, 0, 0, 1, 10, 0, 0, 2};
	}

	// 2001:db8::1 -> 2001:db8::2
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

	Bytes udp(std::uint16_t srcPort, std::uint16_t dstPort) {
		return {high(srcPort), low(srcPort), high(dstPort), low(dstPort), 0, 8, 0, 0};
	}

	Bytes icmpEchoRequest() {
		return {8, 0, 0, 0, 0, 1, 0, 1};
	}

	Bytes icmpv6EchoRequest() {
		return {128, 0, 0, 0, 0, 1, 0, 1};
	}

	Bytes arpRequest() {
		return {0, 1, 0x08, 0, 6, 4, 0, 1, 0x02, 0, 0, 0, 0, 0x01, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2};
	}

	// frameLength -1 means the whole frame was captured.
	std::optional<PacketRecord> decode(const Bytes &frame, int frameLength = -1) {
		const int capLen = static_cast<int>(frame.size());
		pcpp::RawPacket raw{frame.data(), capLen, CAPTURE_TIME, false};
		raw.setRawData(frame.data(), capLen, CAPTURE_TIME, pcpp::LINKTYPE_ETHERNET, frameLength);
		const pcpp::Packet packet{&raw};
		return wirewatch::decodePacket(packet);
	}

	Bytes ipv4Tcp(std::uint8_t flags) {
		return concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN), tcp(51234, 443, flags)});
	}

} // namespace

TEST_CASE("an IPv4 TCP SYN fills every field") {
	const Bytes frame = ipv4Tcp(SYN);
	const auto record = decode(frame);
	REQUIRE(record.has_value());
	CHECK(record->ts == doctest::Approx(1764547200.5));
	CHECK(record->srcIp == "10.0.0.1");
	CHECK(record->dstIp == "10.0.0.2");
	CHECK(record->proto == Proto::Tcp);
	CHECK(record->srcPort == 51234);
	CHECK(record->dstPort == 443);
	CHECK(record->tcpFlags == "S");
	CHECK(record->frameLen == frame.size());
	CHECK(record->capLen == frame.size());
}

TEST_CASE("TCP flags are letters in FSRPAUEC order") {
	CHECK(decode(ipv4Tcp(SYN | ACK))->tcpFlags == "SA");
	CHECK(decode(ipv4Tcp(FIN | ACK))->tcpFlags == "FA");
	CHECK(decode(ipv4Tcp(ALL_FLAGS))->tcpFlags == "FSRPAUEC");
	CHECK(decode(ipv4Tcp(0))->tcpFlags == "");
}

TEST_CASE("an IPv4 UDP datagram has ports and no TCP flags") {
	const auto record = decode(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_UDP_, 8), udp(5353, 53)}));
	REQUIRE(record.has_value());
	CHECK(record->proto == Proto::Udp);
	CHECK(record->srcPort == 5353);
	CHECK(record->dstPort == 53);
	CHECK_FALSE(record->tcpFlags.has_value());
}

TEST_CASE("ICMP has no ports and no TCP flags") {
	const auto record = decode(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()}));
	REQUIRE(record.has_value());
	CHECK(record->proto == Proto::Icmp);
	CHECK_FALSE(record->srcPort.has_value());
	CHECK_FALSE(record->dstPort.has_value());
	CHECK_FALSE(record->tcpFlags.has_value());
}

TEST_CASE("an IPv6 TCP packet uses compressed IPv6 text") {
	const auto record = decode(
		concat({ethernet(ETHERTYPE_IPV6), ipv6(IPPROTO_TCP_, TCP_HEADER_LEN), tcp(40000, 22, SYN | ACK)}));
	REQUIRE(record.has_value());
	CHECK(record->srcIp == "2001:db8::1");
	CHECK(record->dstIp == "2001:db8::2");
	CHECK(record->proto == Proto::Tcp);
	CHECK(record->dstPort == 22);
	CHECK(record->tcpFlags == "SA");
}

TEST_CASE("ICMPv6 has no ports and no TCP flags") {
	const auto record = decode(concat({ethernet(ETHERTYPE_IPV6), ipv6(IPPROTO_ICMPV6_, 8), icmpv6EchoRequest()}));
	REQUIRE(record.has_value());
	CHECK(record->proto == Proto::Icmpv6);
	CHECK_FALSE(record->srcPort.has_value());
	CHECK_FALSE(record->tcpFlags.has_value());
}

TEST_CASE("a frame without IP is skipped") {
	CHECK_FALSE(decode(concat({ethernet(ETHERTYPE_ARP), arpRequest()})).has_value());
}

TEST_CASE("a truncated TCP header gives other with no ports, and keeps frame and capture lengths apart") {
	const Bytes full = ipv4Tcp(SYN);
	const Bytes captured(full.begin(), full.end() - 10);
	const auto record = decode(captured, static_cast<int>(full.size()));
	REQUIRE(record.has_value());
	CHECK(record->proto == Proto::Other);
	CHECK_FALSE(record->srcPort.has_value());
	CHECK_FALSE(record->tcpFlags.has_value());
	CHECK(record->frameLen == full.size());
	CHECK(record->capLen == captured.size());
}

TEST_CASE("an IPv4 fragment gives other with no ports") {
	const auto record = decode(
		concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN, MORE_FRAGMENTS), tcp(51234, 443, SYN)}));
	REQUIRE(record.has_value());
	CHECK(record->proto == Proto::Other);
	CHECK_FALSE(record->srcPort.has_value());
}

TEST_CASE("a tunneled packet reports the outer IP header") {
	const Bytes inner = concat({ipv6(IPPROTO_TCP_, TCP_HEADER_LEN), tcp(40000, 22, SYN)});
	const auto record = decode(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_IPV6_, inner.size()), inner}));
	REQUIRE(record.has_value());
	CHECK(record->srcIp == "10.0.0.1");
	CHECK(record->proto == Proto::Other);
	CHECK_FALSE(record->srcPort.has_value());
}

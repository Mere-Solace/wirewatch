#include <cstddef>
#include <cstdint>
#include <optional>

#include <doctest/doctest.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <packet_decode.hxx>

#include "frames.hxx"

using wirewatch::PacketRecord;
using wirewatch::Proto;
using namespace frames;

namespace {

	// frameLength -1 means the whole frame was captured.
	std::optional<PacketRecord> decode(const Bytes &frame, int frameLength = -1) {
		const int capLen = static_cast<int>(frame.size());
		pcpp::RawPacket raw{frame.data(), capLen, CAPTURE_TIME, false};
		raw.setRawData(frame.data(), capLen, CAPTURE_TIME, pcpp::LINKTYPE_ETHERNET, frameLength);
		const pcpp::Packet packet{&raw};
		const std::optional<wirewatch::ParsedPacket> parsed = wirewatch::parsePacket(packet);
		return parsed ? std::optional{parsed->record} : std::nullopt;
	}

	std::optional<wirewatch::ParsedPacket> parse(const Bytes &frame, int frameLength = -1) {
		const int capLen = static_cast<int>(frame.size());
		pcpp::RawPacket raw{frame.data(), capLen, CAPTURE_TIME, false};
		raw.setRawData(frame.data(), capLen, CAPTURE_TIME, pcpp::LINKTYPE_ETHERNET, frameLength);
		const pcpp::Packet packet{&raw};
		return wirewatch::parsePacket(packet);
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
		concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN, {.flagsAndOffset = MORE_FRAGMENTS}), tcp(51234, 443, SYN)}));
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

TEST_CASE("a TCP packet carries its sequence number, payload length and flags for flow tracking") {
	constexpr std::size_t PAYLOAD = 10;
	const Bytes frame = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN + PAYLOAD),
		tcp(51234, 443, SYN | ACK), Bytes(PAYLOAD, 0)});
	const auto parsed = parse(frame);
	REQUIRE(parsed.has_value());
	REQUIRE(parsed->tcp.has_value());
	CHECK(parsed->tcp->seq == 1); // what frames::tcp writes
	CHECK(parsed->tcp->payloadLen == PAYLOAD);
	CHECK(parsed->tcp->syn);
	CHECK(parsed->tcp->ack);
	CHECK_FALSE(parsed->tcp->fin);
	CHECK_FALSE(parsed->tcp->rst);
}

TEST_CASE("TCP payload length comes from the IP header, so a frame captured short still reports it") {
	constexpr std::size_t PAYLOAD = 1000;
	const Bytes headers = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN + PAYLOAD),
		tcp(51234, 443, ACK)});
	const auto parsed = parse(headers, static_cast<int>(headers.size() + PAYLOAD)); // only the headers captured
	REQUIRE(parsed.has_value());
	REQUIRE(parsed->tcp.has_value());
	CHECK(parsed->tcp->payloadLen == PAYLOAD);
}

TEST_CASE("only TCP packets carry a TCP segment") {
	const auto parsed = parse(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_UDP_, 8), udp(5353, 53)}));
	REQUIRE(parsed.has_value());
	CHECK_FALSE(parsed->tcp.has_value());
}

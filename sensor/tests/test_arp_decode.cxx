#include <cstddef>
#include <optional>
#include <utility>

#include <doctest/doctest.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <arp_decode.hxx>

#include "frames.hxx"

using wirewatch::ArpOp;
using wirewatch::ArpRecord;
using namespace frames;

namespace {

	constexpr std::size_t OPCODE_LOW_BYTE = 7;
	constexpr std::size_t HARDWARE_TYPE_LOW_BYTE = 1;
	constexpr std::size_t PROTOCOL_SIZE = 5;

	std::optional<ArpRecord> decode(const Bytes &frame) {
		pcpp::RawPacket raw{frame.data(), static_cast<int>(frame.size()), CAPTURE_TIME, false};
		const pcpp::Packet packet{&raw};
		return wirewatch::decodeArp(packet);
	}

	Bytes arpFrame(Bytes body) {
		return concat({ethernet(ETHERTYPE_ARP), std::move(body)});
	}

} // namespace

TEST_CASE("an ARP request fills every field") {
	const auto record = decode(arpFrame(arpRequest()));
	REQUIRE(record.has_value());
	CHECK(record->ts == doctest::Approx(1764547200.5));
	CHECK(record->op == ArpOp::Request);
	CHECK(record->senderMac == "02:00:00:00:00:01");
	CHECK(record->senderIp == "10.0.0.1");
	CHECK(record->targetMac == "00:00:00:00:00:00");
	CHECK(record->targetIp == "10.0.0.2");
}

TEST_CASE("an ARP reply names the answering MAC") {
	const auto record = decode(arpFrame(arpReply()));
	REQUIRE(record.has_value());
	CHECK(record->op == ArpOp::Reply);
	CHECK(record->senderMac == "02:00:00:00:00:02");
	CHECK(record->senderIp == "10.0.0.2");
	CHECK(record->targetMac == "02:00:00:00:00:01");
}

TEST_CASE("ARP that is not an IPv4-over-Ethernet request or reply is skipped") {
	Bytes body = arpRequest();
	SUBCASE("RARP opcode") {
		body[OPCODE_LOW_BYTE] = 3;
	}
	SUBCASE("hardware type other than Ethernet") {
		body[HARDWARE_TYPE_LOW_BYTE] = 6;
	}
	SUBCASE("protocol address size other than 4") {
		body[PROTOCOL_SIZE] = 16;
	}
	SUBCASE("truncated before the target addresses") {
		body.resize(20);
	}
	CHECK_FALSE(decode(arpFrame(body)).has_value());
}

TEST_CASE("a frame without ARP gives nothing") {
	CHECK_FALSE(
		decode(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()})).has_value());
}

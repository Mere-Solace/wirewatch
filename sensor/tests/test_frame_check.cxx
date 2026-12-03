#include <cstddef>

#include <doctest/doctest.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <frame_check.hxx>

#include "frames.hxx"

using namespace frames;

namespace {

	bool malformed(const Bytes &frame) {
		pcpp::RawPacket raw{frame.data(), static_cast<int>(frame.size()), CAPTURE_TIME, false};
		const pcpp::Packet packet{&raw};
		return wirewatch::isMalformedFrame(packet);
	}

	Bytes cut(Bytes frame, const std::size_t keep) {
		frame.resize(keep);
		return frame;
	}

	constexpr std::size_t ETHERNET_HEADER_LEN = 14;

} // namespace

TEST_CASE("complete frames are not decode errors") {
	CHECK_FALSE(malformed(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN), tcp(50000, 443, SYN)})));
	CHECK_FALSE(malformed(concat({ethernet(ETHERTYPE_IPV6), ipv6(IPPROTO_UDP_, UDP_HEADER_LEN), udp(50000, 53)})));
	CHECK_FALSE(malformed(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()})));
	CHECK_FALSE(malformed(concat({ethernet(ETHERTYPE_ARP), arpReply()})));
}

TEST_CASE("a protocol the sensor does not decode is not a decode error") {
	CHECK_FALSE(malformed(concat({ethernet(0x88CC), Bytes(46, 0)}))); // LLDP
}

TEST_CASE("an IPv4 fragment without a transport header is not a decode error") {
	const Ipv4Options fragment{.flagsAndOffset = MORE_FRAGMENTS};
	CHECK_FALSE(malformed(concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, 4, fragment), Bytes(4, 0)})));
}

TEST_CASE("a frame shorter than an Ethernet header is a decode error") {
	CHECK(malformed(Bytes(10, 0)));
}

TEST_CASE("an Ethernet type of IPv4, IPv6 or ARP with that header cut short is a decode error") {
	const Bytes tcpFrame = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN), tcp(50000, 443, SYN)});
	CHECK(malformed(cut(tcpFrame, ETHERNET_HEADER_LEN)));
	CHECK(malformed(cut(tcpFrame, ETHERNET_HEADER_LEN + 10)));
	CHECK(malformed(concat({ethernet(ETHERTYPE_IPV6), Bytes(20, 0)})));
	CHECK(malformed(cut(concat({ethernet(ETHERTYPE_ARP), arpReply()}), ETHERNET_HEADER_LEN + 8)));
}

TEST_CASE("an unfragmented IP packet naming TCP or UDP with that header cut short is a decode error") {
	const Bytes tcpFrame = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN), tcp(50000, 443, SYN)});
	CHECK(malformed(cut(tcpFrame, ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + 6)));
	const Bytes udpFrame = concat({ethernet(ETHERTYPE_IPV6), ipv6(IPPROTO_UDP_, UDP_HEADER_LEN), udp(50000, 53)});
	CHECK(malformed(cut(udpFrame, udpFrame.size() - 4)));
}

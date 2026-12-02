#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <initializer_list>
#include <string_view>
#include <vector>

// Builders for test frames, header by header. Checksums are left zero; nothing in the sensor checks them.
namespace frames {

	using Bytes = std::vector<std::uint8_t>;
	using Ipv4Address = std::array<std::uint8_t, 4>;

	inline constexpr std::uint16_t ETHERTYPE_IPV4 = 0x0800;
	inline constexpr std::uint16_t ETHERTYPE_IPV6 = 0x86DD;
	inline constexpr std::uint16_t ETHERTYPE_ARP = 0x0806;

	inline constexpr std::uint8_t IPPROTO_ICMP_ = 1;
	inline constexpr std::uint8_t IPPROTO_TCP_ = 6;
	inline constexpr std::uint8_t IPPROTO_UDP_ = 17;
	inline constexpr std::uint8_t IPPROTO_IPV6_ = 41;
	inline constexpr std::uint8_t IPPROTO_ICMPV6_ = 58;

	inline constexpr std::uint16_t DONT_FRAGMENT = 0x4000;
	inline constexpr std::uint16_t MORE_FRAGMENTS = 0x2000;

	inline constexpr std::uint8_t FIN = 0x01;
	inline constexpr std::uint8_t SYN = 0x02;
	inline constexpr std::uint8_t ACK = 0x10;
	inline constexpr std::uint8_t ALL_FLAGS = 0xFF;

	inline constexpr std::size_t IPV4_HEADER_LEN = 20;
	inline constexpr std::size_t TCP_HEADER_LEN = 20;
	inline constexpr std::size_t UDP_HEADER_LEN = 8;

	inline constexpr std::uint16_t ARP_REQUEST = 1;
	inline constexpr std::uint16_t ARP_REPLY = 2;

	// 1764547200.5 in epoch seconds.
	inline constexpr timespec CAPTURE_TIME{1764547200, 500000000};

	inline constexpr Ipv4Address CLIENT_IPV4{10, 0, 0, 1};
	inline constexpr Ipv4Address SERVER_IPV4{10, 0, 0, 2};

	inline constexpr std::uint16_t DNS_TYPE_A = 1;
	inline constexpr std::uint16_t DNS_TYPE_CNAME = 5;
	inline constexpr std::uint16_t DNS_TYPE_AAAA = 28;
	inline constexpr std::uint16_t DNS_RESPONSE = 0x8180; // QR, RD and RA set, opcode QUERY, rcode NOERROR
	inline constexpr std::uint16_t DNS_QUERY = 0x0100; // RD set, opcode QUERY

	struct DnsAnswer {
		std::uint16_t type;
		Bytes data; // rdata as sent: 4 bytes for A, 16 for AAAA, an encoded name for CNAME
	};

	struct Ipv4Options {
		std::uint16_t flagsAndOffset = DONT_FRAGMENT;
		Ipv4Address src = CLIENT_IPV4;
		Ipv4Address dst = SERVER_IPV4;
	};

	Bytes concat(std::initializer_list<Bytes> parts);
	std::uint8_t high(std::uint16_t value);
	std::uint8_t low(std::uint16_t value);

	// 02:00:00:00:00:01 -> 02:00:00:00:00:02
	Bytes ethernet(std::uint16_t etherType);
	Bytes ipv4(std::uint8_t protocol, std::size_t payloadLen, const Ipv4Options &options = {});
	// 2001:db8::1 -> 2001:db8::2
	Bytes ipv6(std::uint8_t nextHeader, std::size_t payloadLen);
	Bytes tcp(std::uint16_t srcPort, std::uint16_t dstPort, std::uint8_t flags);
	Bytes udp(std::uint16_t srcPort, std::uint16_t dstPort, std::size_t payloadLen = 0);
	Bytes icmpEchoRequest();
	Bytes icmpv6EchoRequest();
	// A name in DNS wire form: length-prefixed labels and a zero byte.
	Bytes dnsName(std::string_view name);
	// One question for name; each answer names the question through a compression pointer.
	Bytes dnsMessage(std::uint16_t txid, std::uint16_t flags, std::string_view name, std::uint16_t qtype,
		const std::vector<DnsAnswer> &answers = {});

	// 02:00:00:00:00:01 at 10.0.0.1 asks who has 10.0.0.2.
	Bytes arpRequest();
	// 02:00:00:00:00:02 at 10.0.0.2 answers 02:00:00:00:00:01 at 10.0.0.1.
	Bytes arpReply();

} // namespace frames

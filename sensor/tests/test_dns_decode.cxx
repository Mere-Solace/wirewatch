#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <dns_decode.hxx>

#include "frames.hxx"

using wirewatch::DnsMessage;
using namespace frames;

namespace {

	constexpr std::uint16_t CLIENT_PORT = 50000;
	constexpr std::uint16_t TXID = 0x1234;
	constexpr std::size_t FLAGS_LOW_BYTE = 3;
	constexpr std::size_t QDCOUNT_LOW_BYTE = 5;

	std::optional<DnsMessage> decode(const Bytes &frame) {
		pcpp::RawPacket raw{frame.data(), static_cast<int>(frame.size()), CAPTURE_TIME, false};
		const pcpp::Packet packet{&raw};
		return wirewatch::decodeDns(packet);
	}

	Bytes overUdp(const Bytes &dns, std::uint16_t srcPort, std::uint16_t dstPort, const Ipv4Options &ip = {}) {
		return concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_UDP_, UDP_HEADER_LEN + dns.size(), ip),
			udp(srcPort, dstPort, dns.size()), dns});
	}

	Bytes query(const Bytes &dns) {
		return overUdp(dns, CLIENT_PORT, 53);
	}

	Bytes response(const Bytes &dns) {
		return overUdp(dns, 53, CLIENT_PORT, {.src = SERVER_IPV4, .dst = CLIENT_IPV4});
	}

	Bytes ipv4Data(std::uint8_t last) {
		return {93, 184, 216, last};
	}

} // namespace

TEST_CASE("a query fills every field and has no answers") {
	const auto message = decode(query(dnsMessage(TXID, DNS_QUERY, "www.example.com", DNS_TYPE_A)));
	REQUIRE(message.has_value());
	CHECK(message->ts == doctest::Approx(1764547200.5));
	CHECK(message->srcIp == "10.0.0.1");
	CHECK(message->dstIp == "10.0.0.2");
	CHECK(message->srcPort == CLIENT_PORT);
	CHECK(message->dstPort == 53);
	CHECK(message->txid == TXID);
	CHECK_FALSE(message->isResponse);
	CHECK(message->qname == "www.example.com");
	CHECK(message->qtype == "A");
	CHECK(message->answers.empty());
}

TEST_CASE("a response keeps A, AAAA and CNAME answers in order, without trailing dots") {
	const Bytes aaaa{0x26, 0x06, 0x28, 0, 0x02, 0x20, 0, 1, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46};
	const auto message = decode(response(dnsMessage(TXID, DNS_RESPONSE, "www.example.com", DNS_TYPE_A,
		{{DNS_TYPE_CNAME, dnsName("example.com")}, {DNS_TYPE_A, ipv4Data(34)}, {DNS_TYPE_AAAA, aaaa}})));
	REQUIRE(message.has_value());
	CHECK(message->isResponse);
	CHECK(message->srcPort == 53);
	CHECK(message->rcode == "NOERROR");
	CHECK(message->answers == std::vector<std::string>{"example.com", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"});
}

TEST_CASE("rcodes and qtypes are named, with RFC 3597 spellings for unnamed ones") {
	Bytes nxdomain = dnsMessage(TXID, DNS_RESPONSE, "nope.example", DNS_TYPE_A);
	nxdomain[FLAGS_LOW_BYTE] |= 3U;
	CHECK(decode(response(nxdomain))->rcode == "NXDOMAIN");

	Bytes notauth = dnsMessage(TXID, DNS_RESPONSE, "example.com", DNS_TYPE_A);
	notauth[FLAGS_LOW_BYTE] |= 9U;
	CHECK(decode(response(notauth))->rcode == "RCODE9");

	CHECK(decode(query(dnsMessage(TXID, DNS_QUERY, "example.com", 65)))->qtype == "HTTPS");
	CHECK(decode(query(dnsMessage(TXID, DNS_QUERY, "example.com", 999)))->qtype == "TYPE999");
}

TEST_CASE("malformed and capped answers") {
	SUBCASE("an A answer that is not 4 bytes is left out") {
		const auto message = decode(response(dnsMessage(TXID, DNS_RESPONSE, "example.com", DNS_TYPE_A,
			{{DNS_TYPE_A, {1, 2, 3}}, {DNS_TYPE_A, ipv4Data(34)}})));
		REQUIRE(message.has_value());
		CHECK(message->answers == std::vector<std::string>{"93.184.216.34"});
	}
	SUBCASE("at most MAX_DNS_ANSWERS answers are kept") {
		std::vector<DnsAnswer> many;
		for (std::uint8_t i = 0; i < 40; ++i) {
			many.push_back({DNS_TYPE_A, ipv4Data(i)});
		}
		const auto message = decode(response(dnsMessage(TXID, DNS_RESPONSE, "example.com", DNS_TYPE_A, many)));
		REQUIRE(message.has_value());
		CHECK(message->answers.size() == wirewatch::MAX_DNS_ANSWERS);
	}
	SUBCASE("answers cut off by the end of the packet are not read") {
		Bytes dns = dnsMessage(TXID, DNS_RESPONSE, "example.com", DNS_TYPE_A,
			{{DNS_TYPE_A, ipv4Data(1)}, {DNS_TYPE_A, ipv4Data(2)}});
		dns.resize(dns.size() - 6);
		const auto message = decode(response(dns));
		REQUIRE(message.has_value());
		CHECK(message->answers == std::vector<std::string>{"93.184.216.1"});
	}
}

TEST_CASE("DNS that does not pair one query with one response is skipped") {
	const Bytes standard = dnsMessage(TXID, DNS_QUERY, "example.com", DNS_TYPE_A);
	SUBCASE("mDNS") {
		CHECK_FALSE(decode(overUdp(standard, 5353, 5353)).has_value());
	}
	SUBCASE("LLMNR") {
		CHECK_FALSE(decode(overUdp(standard, CLIENT_PORT, 5355)).has_value());
	}
	SUBCASE("a query from port 53 rather than to it") {
		CHECK_FALSE(decode(overUdp(standard, 53, CLIENT_PORT)).has_value());
	}
	SUBCASE("two questions") {
		Bytes two = standard;
		two[QDCOUNT_LOW_BYTE] = 2;
		CHECK_FALSE(decode(query(two)).has_value());
	}
	SUBCASE("no question") {
		Bytes none = standard;
		none[QDCOUNT_LOW_BYTE] = 0;
		CHECK_FALSE(decode(query(none)).has_value());
	}
	SUBCASE("opcode other than QUERY") {
		CHECK_FALSE(decode(query(dnsMessage(TXID, 0x2000, "example.com", 6))).has_value()); // NOTIFY
	}
	SUBCASE("DNS over TCP") {
		// RFC 1035 section 4.2.2: a two-byte length prefix before the message.
		const auto len = static_cast<std::uint16_t>(standard.size());
		const Bytes payload = concat({{high(len), low(len)}, standard});
		const Bytes frame = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN + payload.size()),
			tcp(CLIENT_PORT, 53, ACK), payload});
		CHECK_FALSE(decode(frame).has_value());
	}
}

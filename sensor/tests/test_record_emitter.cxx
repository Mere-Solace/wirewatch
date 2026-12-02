#include <atomic>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>
#include <pcapplusplus/RawPacket.h>

#include <pcap_replay.hxx>
#include <record_emitter.hxx>
#include <source.hxx>

#include "frames.hxx"

using namespace frames;

namespace {

	constexpr std::uint16_t CLIENT_PORT = 50000;
	constexpr std::uint16_t TXID = 0x1234;

	std::vector<nlohmann::json> lines(const std::string &text) {
		std::vector<nlohmann::json> records;
		std::istringstream in{text};
		for (std::string line; std::getline(in, line);) {
			records.push_back(nlohmann::json::parse(line));
		}
		return records;
	}

	// Feeds each frame to one emitter at its time and returns the records written.
	std::vector<nlohmann::json> emit(const std::vector<std::pair<timespec, Bytes>> &timedFrames) {
		std::ostringstream out;
		wirewatch::RecordEmitter emitter{out};
		for (const auto &[time, frame] : timedFrames) {
			pcpp::RawPacket raw{frame.data(), static_cast<int>(frame.size()), time, false};
			emitter.onPacket(raw);
		}
		return lines(out.str());
	}

	timespec after(long seconds) {
		return timespec{CAPTURE_TIME.tv_sec + seconds, CAPTURE_TIME.tv_nsec};
	}

	Bytes dnsQueryFrame(std::string_view name) {
		const Bytes dns = dnsMessage(TXID, DNS_QUERY, name, DNS_TYPE_A);
		return concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_UDP_, UDP_HEADER_LEN + dns.size()),
			udp(CLIENT_PORT, 53, dns.size()), dns});
	}

	Bytes dnsResponseFrame(std::string_view name) {
		const Bytes dns = dnsMessage(TXID, DNS_RESPONSE, name, DNS_TYPE_A, {{DNS_TYPE_A, {93, 184, 216, 34}}});
		return concat({ethernet(ETHERTYPE_IPV4),
			ipv4(IPPROTO_UDP_, UDP_HEADER_LEN + dns.size(), {.src = SERVER_IPV4, .dst = CLIENT_IPV4}),
			udp(53, CLIENT_PORT, dns.size()), dns});
	}

} // namespace

TEST_CASE("replaying the handshake fixture writes one packet record per packet, UDP included") {
	const std::filesystem::path fixture = std::filesystem::path{WIREWATCH_TESTDATA_DIR} / "tcp_handshake.pcap";
	std::ostringstream out;
	wirewatch::RecordEmitter emitter{out};
	const std::atomic<bool> stop{false};

	const std::optional<wirewatch::CaptureError> error
		= wirewatch::replayPcap(fixture, [&emitter](pcpp::RawPacket &raw) { emitter.onPacket(raw); }, stop);
	REQUIRE_FALSE(error.has_value());

	// The UDP packet is DNS with no question, so it gives a packet record and no dns record.
	const std::vector<nlohmann::json> records = lines(out.str());
	REQUIRE(records.size() == 5);
	for (const nlohmann::json &record : records) {
		CHECK(record.at("type") == "packet");
	}
	CHECK(records[0].at("tcp_flags") == "S");
	CHECK(records[1].at("tcp_flags") == "SA");
	CHECK(records[2].at("tcp_flags") == "A");
	CHECK(records[4].at("tcp_flags") == "FA");
	CHECK(records[3].at("proto") == "udp");
	CHECK(records[3].at("dst_port") == 53);
	CHECK(records[3].at("tcp_flags").is_null());
}

TEST_CASE("an ARP frame writes one arp record and no packet record") {
	const std::vector<nlohmann::json> records = emit({{CAPTURE_TIME, concat({ethernet(ETHERTYPE_ARP), arpReply()})}});
	REQUIRE(records.size() == 1);
	CHECK(records[0].at("type") == "arp");
	CHECK(records[0].at("op") == "reply");
	CHECK(records[0].at("sender_mac") == "02:00:00:00:00:02");
}

TEST_CASE("a frame with neither IP nor ARP writes nothing") {
	CHECK(emit({{CAPTURE_TIME, concat({ethernet(0x88CC), Bytes(46, 0)})}}).empty()); // LLDP
}

TEST_CASE("a DNS response writes its packet record, then the completed dns record") {
	const std::vector<nlohmann::json> records = emit({
		{CAPTURE_TIME, dnsQueryFrame("www.example.com")},
		{timespec{CAPTURE_TIME.tv_sec, CAPTURE_TIME.tv_nsec + 20'000'000}, dnsResponseFrame("www.example.com")},
	});
	REQUIRE(records.size() == 3);
	CHECK(records[0].at("type") == "packet");
	CHECK(records[1].at("type") == "packet");
	const nlohmann::json &dns = records[2];
	CHECK(dns.at("type") == "dns");
	CHECK(dns.at("client_ip") == "10.0.0.1");
	CHECK(dns.at("server_ip") == "10.0.0.2");
	CHECK(dns.at("qname") == "www.example.com");
	CHECK(dns.at("rcode") == "NOERROR");
	CHECK(dns.at("answers") == nlohmann::json::array({"93.184.216.34"}));
	CHECK(dns.at("response_ms").get<double>() == doctest::Approx(20.0));
}

TEST_CASE("an unanswered query is written when a later frame passes its timeout") {
	const Bytes later = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()});
	const std::vector<nlohmann::json> records = emit({
		{CAPTURE_TIME, dnsQueryFrame("slow.example")},
		{after(1), later},
		{after(6), later},
	});
	REQUIRE(records.size() == 4);
	CHECK(records[2].at("type") == "packet");
	const nlohmann::json &dns = records[3];
	CHECK(dns.at("type") == "dns");
	CHECK(dns.at("qname") == "slow.example");
	CHECK(dns.at("rcode").is_null());
	CHECK(dns.at("response_ms").is_null());
}

TEST_CASE("a name that is not valid UTF-8 is written with replacement characters, not dropped") {
	const std::string hostile = "bad\xff\xfe.example";
	const std::vector<nlohmann::json> records = emit({
		{CAPTURE_TIME, dnsQueryFrame(hostile)},
		{CAPTURE_TIME, dnsResponseFrame(hostile)},
	});
	REQUIRE(records.size() == 3);
	CHECK(records[2].at("qname") == "bad\xef\xbf\xbd\xef\xbf\xbd.example");
}

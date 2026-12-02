#include <array>
#include <atomic>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>
#include <pcapplusplus/RawPacket.h>

#include <packet_writer.hxx>
#include <pcap_replay.hxx>
#include <source.hxx>

namespace {

	std::vector<nlohmann::json> lines(const std::string &text) {
		std::vector<nlohmann::json> records;
		std::istringstream in{text};
		for (std::string line; std::getline(in, line);) {
			records.push_back(nlohmann::json::parse(line));
		}
		return records;
	}

} // namespace

TEST_CASE("replaying the handshake fixture writes one packet record per packet, UDP included") {
	const std::filesystem::path fixture = std::filesystem::path{WIREWATCH_TESTDATA_DIR} / "tcp_handshake.pcap";
	std::ostringstream out;
	const std::atomic<bool> stop{false};

	const std::optional<wirewatch::CaptureError> error
		= wirewatch::replayPcap(fixture, [&out](pcpp::RawPacket &raw) { wirewatch::writePacket(raw, out); }, stop);
	REQUIRE_FALSE(error.has_value());

	const std::vector<nlohmann::json> records = lines(out.str());
	REQUIRE(records.size() == 5);
	for (const nlohmann::json &record : records) {
		CHECK(record.at("type") == "packet");
		CHECK(record.at("src_ip").is_string());
	}

	CHECK(records[0].at("tcp_flags") == "S");
	CHECK(records[1].at("tcp_flags") == "SA");
	CHECK(records[2].at("tcp_flags") == "A");
	CHECK(records[4].at("tcp_flags") == "FA");

	const nlohmann::json &dns = records[3];
	CHECK(dns.at("proto") == "udp");
	CHECK(dns.at("src_port") == 50001);
	CHECK(dns.at("dst_port") == 53);
	CHECK(dns.at("tcp_flags").is_null());
}

TEST_CASE("a frame without IP writes nothing") {
	// Ethernet broadcast carrying an ARP request for 10.0.0.2.
	constexpr std::array<std::uint8_t, 42> arp{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x06, 0,
		1, 0x08, 0, 6, 4, 0, 1, 0x02, 0, 0, 0, 0, 0x01, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2};
	pcpp::RawPacket raw{arp.data(), static_cast<int>(arp.size()), timespec{1, 0}, false};
	std::ostringstream out;

	wirewatch::writePacket(raw, out);
	CHECK(out.str().empty());
}

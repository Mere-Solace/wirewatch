#include <atomic>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <set>
#include <ostream>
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
#include <record_writer.hxx>
#include <source.hxx>

#include "frames.hxx"
#include "gated_stream.hxx"

using namespace frames;

namespace {

	constexpr std::uint16_t CLIENT_PORT = 50000;
	constexpr std::uint16_t TXID = 0x1234;

	constexpr double STATS_INTERVAL_SECONDS = 1.0;

	std::vector<nlohmann::json> lines(const std::string &text) {
		std::vector<nlohmann::json> records;
		std::istringstream in{text};
		for (std::string line; std::getline(in, line);) {
			records.push_back(nlohmann::json::parse(line));
		}
		return records;
	}

	std::vector<nlohmann::json> ofType(const std::vector<nlohmann::json> &records, const std::string_view type) {
		std::vector<nlohmann::json> matching;
		for (const nlohmann::json &record : records) {
			if (record.at("type").get<std::string>() == type) {
				matching.push_back(record);
			}
		}
		return matching;
	}

	std::vector<nlohmann::json> without(const std::vector<nlohmann::json> &records, const std::string_view type) {
		std::vector<nlohmann::json> kept;
		for (const nlohmann::json &record : records) {
			if (record.at("type").get<std::string>() != type) {
				kept.push_back(record);
			}
		}
		return kept;
	}

	// Stats and flows have tests of their own; most tests here look at the other records.
	std::vector<nlohmann::json> withoutStatsOrFlows(const std::vector<nlohmann::json> &records) {
		return without(without(records, "stats"), "flow");
	}

	// Feeds each frame to one emitter at its time, finishes it, and returns every record written.
	std::vector<nlohmann::json> emitAll(const std::vector<std::pair<timespec, Bytes>> &timedFrames) {
		std::ostringstream out;
		wirewatch::RecordWriter writer{out, wirewatch::WhenFull::Wait};
		wirewatch::RecordEmitter emitter{writer, STATS_INTERVAL_SECONDS, wirewatch::StatsClock::PacketTime};
		for (const auto &[time, frame] : timedFrames) {
			pcpp::RawPacket raw{frame.data(), static_cast<int>(frame.size()), time, false};
			emitter.onPacket(raw);
		}
		emitter.finish();
		writer.stop();
		return lines(out.str());
	}

	// The records written, stats and flows left out.
	std::vector<nlohmann::json> emit(const std::vector<std::pair<timespec, Bytes>> &timedFrames) {
		return withoutStatsOrFlows(emitAll(timedFrames));
	}

	std::vector<nlohmann::json> replayFixture(const char *name) {
		const std::filesystem::path fixture = std::filesystem::path{WIREWATCH_TESTDATA_DIR} / name;
		std::ostringstream out;
		wirewatch::RecordWriter writer{out, wirewatch::WhenFull::Wait};
		wirewatch::RecordEmitter emitter{writer, STATS_INTERVAL_SECONDS, wirewatch::StatsClock::PacketTime};
		const std::atomic<bool> stop{false};
		const std::optional<wirewatch::CaptureError> error
			= wirewatch::replayPcap(fixture, "", [&emitter](pcpp::RawPacket &raw) { emitter.onPacket(raw); }, stop);
		REQUIRE_FALSE(error.has_value());
		emitter.finish();
		writer.stop();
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
	// The UDP packet is DNS with no question, so it gives a packet record and no dns record.
	const std::vector<nlohmann::json> records = withoutStatsOrFlows(replayFixture("tcp_handshake.pcap"));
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

TEST_CASE("replaying a file writes stats whose packets add up to every frame in it") {
	const std::vector<nlohmann::json> records = replayFixture("tcp_handshake.pcap");
	const std::vector<nlohmann::json> stats = ofType(records, "stats");
	REQUIRE_FALSE(stats.empty());
	std::uint64_t packets = 0;
	std::uint64_t bytes = 0;
	for (const nlohmann::json &record : stats) {
		packets += record.at("packets").get<std::uint64_t>();
		bytes += record.at("bytes").get<std::uint64_t>();
		CHECK(record.at("drops_kernel") == 0);
		CHECK(record.at("drops_output") == 0); // replay waits for the reader instead of dropping
		CHECK(record.at("decode_errors") == 0);
	}
	CHECK(packets == 5);
	std::uint64_t frameBytes = 0;
	for (const nlohmann::json &packet : ofType(records, "packet")) {
		frameBytes += packet.at("frame_len").get<std::uint64_t>();
	}
	CHECK(bytes == frameBytes);
	CHECK(records.back().at("type") == "stats"); // finish() writes the interval in progress last
}

TEST_CASE("stats intervals follow packet timestamps, with a record for an interval that had none") {
	const Bytes ping = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()});
	const std::vector<nlohmann::json> records = without(emitAll({{CAPTURE_TIME, ping}, {after(2), ping}}), "flow");
	REQUIRE(records.size() == 5);
	CHECK(records[0].at("type") == "packet");
	CHECK(records[1].at("type") == "stats");
	CHECK(records[1].at("packets") == 1);
	CHECK(records[1].at("ts").get<double>() == doctest::Approx(1764547201.5));
	CHECK(records[2].at("type") == "stats");
	CHECK(records[2].at("packets") == 0);
	CHECK(records[3].at("type") == "packet");
	CHECK(records[4].at("type") == "stats");
	CHECK(records[4].at("packets") == 1);
}

TEST_CASE("a frame cut short counts as a decode error and still counts as a packet") {
	const Bytes runt(10, 0);
	const std::vector<nlohmann::json> stats = ofType(emitAll({{CAPTURE_TIME, runt}}), "stats");
	REQUIRE(stats.size() == 1);
	CHECK(stats[0].at("packets") == 1);
	CHECK(stats[0].at("decode_errors") == 1);
}

TEST_CASE("with Ticks, intervals close on ticks and carry the drop increase") {
	std::ostringstream out;
	wirewatch::RecordWriter writer{out, wirewatch::WhenFull::Drop};
	wirewatch::RecordEmitter emitter{writer, STATS_INTERVAL_SECONDS, wirewatch::StatsClock::Ticks};
	const double start = 1764547200.0;
	emitter.onTick(start, {.kernel = 10, .byInterface = 0});
	const Bytes ping = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()});
	pcpp::RawPacket raw{ping.data(), static_cast<int>(ping.size()), after(500), false}; // packet time is ignored
	emitter.onPacket(raw);
	emitter.onTick(start + 1.05, {.kernel = 13, .byInterface = 0});
	writer.stop();

	const std::vector<nlohmann::json> stats = ofType(lines(out.str()), "stats");
	REQUIRE(stats.size() == 1);
	CHECK(stats[0].at("packets") == 1);
	CHECK(stats[0].at("drops_kernel") == 3);
	CHECK(stats[0].at("ts").get<double>() == doctest::Approx(start + 1.0));
}

TEST_CASE("a reader that stops reading raises drops_output while capture keeps running") {
	constexpr std::size_t CAPACITY = 4;
	constexpr std::size_t LOST = 5;
	gated::GatedBuffer buffer;
	std::ostream out{&buffer};
	wirewatch::RecordWriter writer{out, wirewatch::WhenFull::Drop, CAPACITY};
	wirewatch::RecordEmitter emitter{writer, STATS_INTERVAL_SECONDS, wirewatch::StatsClock::Ticks};
	const double start = 1764547200.0;
	emitter.onTick(start, {});

	const Bytes ping = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()});
	pcpp::RawPacket raw{ping.data(), static_cast<int>(ping.size()), CAPTURE_TIME, false};
	emitter.onPacket(raw); // one packet record, which the writer takes and gets stuck on
	buffer.waitUntilBlocked();
	for (std::size_t i = 0; i < CAPACITY + LOST; ++i) {
		emitter.onPacket(raw); // returns at once: the first CAPACITY fill the queue, the rest are dropped
	}
	emitter.onTick(start + 1.05, {});

	buffer.open();
	writer.stop();
	const std::vector<nlohmann::json> records = lines(buffer.str());
	CHECK(ofType(records, "packet").size() == 1 + CAPACITY);
	const std::vector<nlohmann::json> stats = ofType(records, "stats");
	REQUIRE(stats.size() == 1);
	CHECK(stats[0].at("packets") == 1 + CAPACITY + LOST); // every frame is counted, written or not
	CHECK(stats[0].at("drops_output") == LOST);
}

TEST_CASE("replaying the handshake fixture writes one tcp and one udp flow, before the last stats record") {
	const std::vector<nlohmann::json> records = replayFixture("tcp_handshake.pcap");
	const std::vector<nlohmann::json> flows = ofType(records, "flow");
	REQUIRE(flows.size() == 2);
	// Both are still open at the end of the file; flush() lists them by last packet, oldest first.
	const nlohmann::json &dns = flows[0];
	CHECK(dns.at("proto") == "udp");
	CHECK(dns.at("dst_port") == 53);
	CHECK(dns.at("orig_packets") == 1);
	const nlohmann::json &web = flows[1];
	CHECK(web.at("proto") == "tcp");
	CHECK(web.at("src_ip") == "192.0.2.10");
	CHECK(web.at("src_port") == 50000);
	CHECK(web.at("dst_port") == 80);
	CHECK(web.at("orig_packets") == 3);
	CHECK(web.at("resp_packets") == 1);
	CHECK(web.at("handshake_rtt_ms").get<double>() == doctest::Approx(1250.0));
	CHECK(web.at("end_reason") == "shutdown"); // only the client sent a FIN
	CHECK(records.back().at("type") == "stats");
}

TEST_CASE("replaying the same file twice gives identical flow records") {
	CHECK(ofType(replayFixture("tcp_handshake.pcap"), "flow") == ofType(replayFixture("tcp_handshake.pcap"), "flow"));
	CHECK(ofType(replayFixture("pcap/dns_failures.pcap"), "flow") == ofType(replayFixture("pcap/dns_failures.pcap"), "flow"));
}

TEST_CASE("a flow that ends on a packet is written right after that packet's record") {
	const auto segment = [](const std::uint8_t flags, const bool fromClient) {
		const Ipv4Options direction = fromClient ? Ipv4Options{} : Ipv4Options{.src = SERVER_IPV4, .dst = CLIENT_IPV4};
		return concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_TCP_, TCP_HEADER_LEN, direction),
			fromClient ? tcp(CLIENT_PORT, 443, flags) : tcp(443, CLIENT_PORT, flags)});
	};
	constexpr std::uint8_t RST = 0x04;
	const std::vector<nlohmann::json> records = without(emitAll({
		{CAPTURE_TIME, segment(SYN, true)},
		{after(1), segment(RST | ACK, false)},
	}), "stats");
	REQUIRE(records.size() == 3);
	CHECK(records[1].at("type") == "packet");
	CHECK(records[2].at("type") == "flow");
	CHECK(records[2].at("end_reason") == "rst");
	CHECK(records[2].at("resets") == 1);
}

TEST_CASE("sampling writes the first packet record and every Nth after it, and counts the rest") {
	constexpr std::uint32_t SAMPLE_EVERY = 3;
	constexpr std::size_t PINGS = 7;
	std::ostringstream out;
	wirewatch::RecordWriter writer{out, wirewatch::WhenFull::Wait};
	wirewatch::RecordEmitter emitter{writer, STATS_INTERVAL_SECONDS, wirewatch::StatsClock::PacketTime, SAMPLE_EVERY};
	const Bytes ping = concat({ethernet(ETHERTYPE_IPV4), ipv4(IPPROTO_ICMP_, 8), icmpEchoRequest()});
	for (std::size_t i = 0; i < PINGS; ++i) {
		pcpp::RawPacket raw{ping.data(), static_cast<int>(ping.size()), CAPTURE_TIME, false};
		emitter.onPacket(raw);
	}
	emitter.finish();
	writer.stop();

	const std::vector<nlohmann::json> records = lines(out.str());
	CHECK(ofType(records, "packet").size() == 3); // packets 1, 4 and 7
	const std::vector<nlohmann::json> stats = ofType(records, "stats");
	REQUIRE(stats.size() == 1);
	CHECK(stats[0].at("packets") == PINGS);
	CHECK(stats[0].at("sampled_out") == PINGS - 3);
	const std::vector<nlohmann::json> flows = ofType(records, "flow");
	REQUIRE(flows.size() == 1);
	CHECK(flows[0].at("orig_packets") == PINGS); // flows see every packet
}

TEST_CASE("sampling leaves dns and arp records alone") {
	std::ostringstream out;
	wirewatch::RecordWriter writer{out, wirewatch::WhenFull::Wait};
	wirewatch::RecordEmitter emitter{writer, STATS_INTERVAL_SECONDS, wirewatch::StatsClock::PacketTime, 1000};
	const Bytes arp = concat({ethernet(ETHERTYPE_ARP), arpReply()});
	const Bytes query = dnsQueryFrame("www.example.com");
	const Bytes response = dnsResponseFrame("www.example.com");
	for (const Bytes *frame : {&arp, &query, &response}) {
		pcpp::RawPacket raw{frame->data(), static_cast<int>(frame->size()), CAPTURE_TIME, false};
		emitter.onPacket(raw);
	}
	emitter.finish();
	writer.stop();
	const std::vector<nlohmann::json> records = lines(out.str());
	CHECK(ofType(records, "arp").size() == 1);
	CHECK(ofType(records, "dns").size() == 1);
	CHECK(ofType(records, "packet").size() == 1); // the query; the response is sampled out
}

TEST_CASE("sampling picks the same packets on every replay") {
	const auto sampled = [] {
		std::ostringstream out;
		wirewatch::RecordWriter writer{out, wirewatch::WhenFull::Wait};
		wirewatch::RecordEmitter emitter{writer, STATS_INTERVAL_SECONDS, wirewatch::StatsClock::PacketTime, 2};
		const std::filesystem::path fixture = std::filesystem::path{WIREWATCH_TESTDATA_DIR} / "pcap/dns_failures.pcap";
		const std::atomic<bool> stop{false};
		REQUIRE_FALSE(wirewatch::replayPcap(fixture, "", [&emitter](pcpp::RawPacket &raw) { emitter.onPacket(raw); }, stop));
		emitter.finish();
		writer.stop();
		return ofType(lines(out.str()), "packet");
	};
	const std::vector<nlohmann::json> first = sampled();
	CHECK(first.size() == 12); // 24 frames, 1 in 2
	CHECK(first == sampled());
}

TEST_CASE("every packet record names exactly one flow record written in the same replay") {
	for (const char *fixture : {"tcp_handshake.pcap", "pcap/dns_failures.pcap", "pcap/arp_spoof.pcap"}) {
		CAPTURE(fixture);
		const std::vector<nlohmann::json> records = replayFixture(fixture);
		std::multiset<std::string> flowIds;
		for (const nlohmann::json &flow : ofType(records, "flow")) {
			flowIds.insert(flow.at("flow_id").get<std::string>());
		}
		for (const nlohmann::json &packet : ofType(records, "packet")) {
			REQUIRE(packet.at("flow_id").is_string());
			CHECK(flowIds.count(packet.at("flow_id").get<std::string>()) == 1);
		}
	}
}

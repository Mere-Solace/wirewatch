#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <doctest/doctest.h>

#include <flow.hxx>
#include <flow_table.hxx>
#include <packet.hxx>
#include <packet_decode.hxx>

using wirewatch::FlowEndReason;
using wirewatch::FlowRecord;
using wirewatch::FlowTable;
using wirewatch::ParsedPacket;
using wirewatch::Proto;
using wirewatch::TcpSegment;

namespace {

	constexpr double START = 1764547200.0;
	constexpr std::uint32_t FRAME_LEN = 60;
	constexpr std::uint16_t CLIENT_PORT = 50000;
	constexpr std::uint16_t SERVER_PORT = 443;
	constexpr std::uint32_t CLIENT_ISN = 1000;
	constexpr std::uint32_t SERVER_ISN = 9000;

	struct Flags {
		bool syn{};
		bool ack{};
		bool fin{};
		bool rst{};
	};

	// One TCP packet between 10.0.0.1:50000 (client) and 10.0.0.2:443 (server).
	ParsedPacket tcp(const bool fromClient, const double ts, const Flags flags, const std::uint32_t seq = 0,
		const std::uint32_t payloadLen = 0) {
		ParsedPacket packet;
		packet.record.ts = ts;
		packet.record.srcIp = fromClient ? "10.0.0.1" : "10.0.0.2";
		packet.record.dstIp = fromClient ? "10.0.0.2" : "10.0.0.1";
		packet.record.proto = Proto::Tcp;
		packet.record.srcPort = fromClient ? CLIENT_PORT : SERVER_PORT;
		packet.record.dstPort = fromClient ? SERVER_PORT : CLIENT_PORT;
		packet.record.frameLen = FRAME_LEN + payloadLen;
		packet.record.capLen = packet.record.frameLen;
		packet.tcp = TcpSegment{
			.seq = seq, .payloadLen = payloadLen, .syn = flags.syn, .ack = flags.ack, .fin = flags.fin, .rst = flags.rst};
		return packet;
	}

	ParsedPacket udp(const std::string &src, const std::uint16_t srcPort, const std::string &dst,
		const std::uint16_t dstPort, const double ts) {
		ParsedPacket packet;
		packet.record.ts = ts;
		packet.record.srcIp = src;
		packet.record.dstIp = dst;
		packet.record.proto = Proto::Udp;
		packet.record.srcPort = srcPort;
		packet.record.dstPort = dstPort;
		packet.record.frameLen = FRAME_LEN;
		packet.record.capLen = FRAME_LEN;
		return packet;
	}

	ParsedPacket dnsQuery(const double ts) {
		return udp("10.0.0.1", CLIENT_PORT, "10.0.0.53", 53, ts);
	}

	// Feeds every packet and returns all flows that ended, flush() last.
	std::vector<FlowRecord> run(FlowTable &table, const std::vector<ParsedPacket> &packets) {
		std::vector<FlowRecord> ended;
		for (const ParsedPacket &packet : packets) {
			for (FlowRecord &flow : table.update(packet).ended) {
				ended.push_back(flow);
			}
		}
		for (FlowRecord &flow : table.flush()) {
			ended.push_back(flow);
		}
		return ended;
	}

	std::vector<ParsedPacket> handshake() {
		return {
			tcp(true, START, {.syn = true}, CLIENT_ISN),
			tcp(false, START + 0.020, {.syn = true, .ack = true}, SERVER_ISN),
			tcp(true, START + 0.021, {.ack = true}, CLIENT_ISN + 1),
		};
	}

} // namespace

TEST_CASE("both directions of a connection land in one flow, with the SYN sender as originator") {
	FlowTable table;
	std::vector<ParsedPacket> packets = handshake();
	packets.push_back(tcp(false, START + 0.5, {.ack = true}, SERVER_ISN + 1, 100));
	const std::vector<FlowRecord> flows = run(table, packets);
	REQUIRE(flows.size() == 1);
	const FlowRecord &flow = flows[0];
	CHECK(flow.srcIp == "10.0.0.1");
	CHECK(flow.srcPort == CLIENT_PORT);
	CHECK(flow.dstIp == "10.0.0.2");
	CHECK(flow.dstPort == SERVER_PORT);
	CHECK(flow.proto == Proto::Tcp);
	CHECK(flow.origPackets == 2);
	CHECK(flow.origBytes == 2 * FRAME_LEN);
	CHECK(flow.respPackets == 2);
	CHECK(flow.respBytes == 2 * FRAME_LEN + 100);
	CHECK(flow.ts == START);
	CHECK(flow.tsEnd == START + 0.5);
	CHECK(flow.endReason == FlowEndReason::Shutdown);
}

TEST_CASE("handshake RTT is SYN to SYN-ACK, and empty without a SYN") {
	FlowTable table;
	const std::vector<FlowRecord> flows = run(table, handshake());
	REQUIRE(flows.size() == 1);
	REQUIRE(flows[0].handshakeRttMs.has_value());
	CHECK(*flows[0].handshakeRttMs == doctest::Approx(20.0));

	FlowTable midStream;
	const std::vector<FlowRecord> late = run(midStream, {tcp(true, START, {.ack = true}, CLIENT_ISN, 10)});
	REQUIRE(late.size() == 1);
	CHECK_FALSE(late[0].handshakeRttMs.has_value());
}

TEST_CASE("a SYN-ACK seen first makes its destination the originator") {
	FlowTable table;
	const std::vector<FlowRecord> flows = run(table, {tcp(false, START, {.syn = true, .ack = true}, SERVER_ISN)});
	REQUIRE(flows.size() == 1);
	CHECK(flows[0].srcIp == "10.0.0.1");
	CHECK(flows[0].respPackets == 1);
	CHECK(flows[0].origPackets == 0);
}

TEST_CASE("a flow ends with fin once both sides send a FIN, and its last ACK starts nothing new") {
	FlowTable table;
	std::vector<ParsedPacket> packets = handshake();
	packets.push_back(tcp(true, START + 1, {.ack = true, .fin = true}, CLIENT_ISN + 1));
	std::vector<FlowRecord> ended;
	for (const ParsedPacket &packet : packets) {
		CHECK(table.update(packet).ended.empty());
	}
	ended = table.update(tcp(false, START + 1.01, {.ack = true, .fin = true}, SERVER_ISN + 1)).ended;
	REQUIRE(ended.size() == 1);
	CHECK(ended[0].endReason == FlowEndReason::Fin);
	CHECK(ended[0].respPackets == 2); // the closing FIN is counted
	CHECK(table.update(tcp(true, START + 1.02, {.ack = true}, CLIENT_ISN + 2)).ended.empty());
	CHECK(table.openCount() == 0);
}

TEST_CASE("a new SYN on a closed 5-tuple starts a new flow at once, with a new id") {
	FlowTable table;
	std::vector<ParsedPacket> packets = handshake();
	packets.push_back(tcp(true, START + 1, {.rst = true}, CLIENT_ISN + 1));
	packets.push_back(tcp(true, START + 1.5, {.syn = true}, CLIENT_ISN + 5000));
	const std::vector<FlowRecord> flows = run(table, packets);
	REQUIRE(flows.size() == 2);
	CHECK(flows[0].endReason == FlowEndReason::Rst);
	CHECK(flows[1].origPackets == 1);
	CHECK(flows[0].flowId != flows[1].flowId);
}

TEST_CASE("an RST ends the flow with rst and counts as a reset") {
	FlowTable table;
	for (const ParsedPacket &packet : handshake()) {
		CHECK(table.update(packet).ended.empty());
	}
	const std::vector<FlowRecord> ended = table.update(tcp(false, START + 2, {.ack = true, .rst = true}, SERVER_ISN + 1)).ended;
	REQUIRE(ended.size() == 1);
	CHECK(ended[0].endReason == FlowEndReason::Rst);
	CHECK(ended[0].resets == 1);
	CHECK(ended[0].tsEnd == START + 2);
}

TEST_CASE("data at or below the furthest byte already sent counts as a retransmission, per direction") {
	FlowTable table;
	std::vector<ParsedPacket> packets = handshake();
	const std::uint32_t data = CLIENT_ISN + 1;
	packets.push_back(tcp(true, START + 1, {.ack = true}, data, 100));
	packets.push_back(tcp(true, START + 2, {.ack = true}, data, 100)); // the same segment again
	packets.push_back(tcp(true, START + 3, {.ack = true}, data + 100, 100)); // new data
	packets.push_back(tcp(true, START + 4, {.ack = true}, data + 50, 50)); // ends inside data already sent
	packets.push_back(tcp(false, START + 5, {.ack = true}, data, 100)); // other direction: its own sequence space
	packets.push_back(tcp(true, START + 6, {.ack = true}, data + 200, 0)); // pure ACK: no data, never counted
	const std::vector<FlowRecord> flows = run(table, packets);
	REQUIRE(flows.size() == 1);
	CHECK(flows[0].retransmissions == 2);
}

TEST_CASE("retransmission tracking survives the sequence number wrapping around") {
	FlowTable table;
	constexpr std::uint32_t NEAR_WRAP = 0xFFFFFFF0;
	const std::vector<FlowRecord> flows = run(table, {
		tcp(true, START, {.ack = true}, NEAR_WRAP, 100), // ends past 2^32
		tcp(true, START + 1, {.ack = true}, NEAR_WRAP + 100, 100), // new data after the wrap
		tcp(true, START + 2, {.ack = true}, NEAR_WRAP, 100), // the first segment again
	});
	REQUIRE(flows.size() == 1);
	CHECK(flows[0].retransmissions == 1);
}

TEST_CASE("idle flows end on expire, each after its own protocol's timeout") {
	FlowTable table;
	for (const ParsedPacket &packet : handshake()) {
		CHECK(table.update(packet).ended.empty());
	}
	CHECK(table.update(dnsQuery(START)).ended.empty());

	CHECK(table.expire(START + FlowTable::UDP_IDLE_SECONDS - 1).empty());
	const std::vector<FlowRecord> udpEnded = table.expire(START + FlowTable::UDP_IDLE_SECONDS + 1);
	REQUIRE(udpEnded.size() == 1);
	CHECK(udpEnded[0].proto == Proto::Udp);
	CHECK(udpEnded[0].endReason == FlowEndReason::Idle);

	const std::vector<FlowRecord> tcpEnded = table.expire(START + FlowTable::TCP_IDLE_SECONDS + 1);
	REQUIRE(tcpEnded.size() == 1);
	CHECK(tcpEnded[0].proto == Proto::Tcp);
	CHECK(table.openCount() == 0);
}

TEST_CASE("a SYN nobody answers ends after the short unanswered timeout") {
	FlowTable table;
	CHECK(table.update(tcp(true, START, {.syn = true}, CLIENT_ISN)).ended.empty());
	CHECK(table.update(tcp(true, START + 1, {.syn = true}, CLIENT_ISN)).ended.empty()); // the SYN retried
	const std::vector<FlowRecord> ended = table.expire(START + 1 + FlowTable::UNANSWERED_SYN_SECONDS);
	REQUIRE(ended.size() == 1);
	CHECK(ended[0].origPackets == 2);
	CHECK(ended[0].respPackets == 0);
	CHECK_FALSE(ended[0].handshakeRttMs.has_value());
}

TEST_CASE("expire looks at most once per interval") {
	FlowTable table;
	CHECK(table.update(dnsQuery(START)).ended.empty());
	CHECK(table.expire(START + FlowTable::UDP_IDLE_SECONDS - 0.5).empty());
	// due now, but within EXPIRE_INTERVAL_SECONDS of the last look
	CHECK(table.expire(START + FlowTable::UDP_IDLE_SECONDS).empty());
	CHECK(table.expire(START + FlowTable::UDP_IDLE_SECONDS + 0.5).size() == 1);
}

TEST_CASE("a flow reaching the maximum age ends as active and the packet starts its successor") {
	FlowTable table;
	CHECK(table.update(dnsQuery(START)).ended.empty());
	CHECK(table.update(dnsQuery(START + FlowTable::MAX_AGE_SECONDS / 2)).ended.empty());
	const ParsedPacket late = udp("10.0.0.53", 53, "10.0.0.1", CLIENT_PORT, START + FlowTable::MAX_AGE_SECONDS);
	const std::vector<FlowRecord> aged = table.update(late).ended;
	REQUIRE(aged.size() == 1);
	CHECK(aged[0].endReason == FlowEndReason::Active);
	CHECK(aged[0].origPackets == 2);
	CHECK(aged[0].respPackets == 0); // the packet that crossed the limit belongs to the next flow

	const std::vector<FlowRecord> rest = table.flush();
	REQUIRE(rest.size() == 1);
	CHECK(rest[0].srcIp == "10.0.0.1"); // same originator, though the server sent the first packet of this one
	CHECK(rest[0].respPackets == 1);
	CHECK(rest[0].ts == START + FlowTable::MAX_AGE_SECONDS);
	CHECK(rest[0].flowId != aged[0].flowId);
}

TEST_CASE("a full table evicts the flow whose last packet is oldest, as idle") {
	FlowTable table{2};
	CHECK(table.update(udp("10.0.0.1", 1, "10.0.0.9", 9, START)).ended.empty());
	CHECK(table.update(udp("10.0.0.2", 2, "10.0.0.9", 9, START + 1)).ended.empty());
	CHECK(table.update(udp("10.0.0.1", 1, "10.0.0.9", 9, START + 2)).ended.empty()); // the first is now the newest
	const std::vector<FlowRecord> evicted = table.update(udp("10.0.0.3", 3, "10.0.0.9", 9, START + 3)).ended;
	REQUIRE(evicted.size() == 1);
	CHECK(evicted[0].srcIp == "10.0.0.2");
	CHECK(evicted[0].endReason == FlowEndReason::Idle);
	CHECK(table.openCount() == 2);
}

TEST_CASE("flow ids are unique within a run") {
	FlowTable table;
	std::vector<ParsedPacket> packets;
	for (std::uint16_t port = 1; port <= 50; ++port) {
		packets.push_back(udp("10.0.0.1", port, "10.0.0.9", 9, START + port));
	}
	const std::vector<FlowRecord> flows = run(table, packets);
	REQUIRE(flows.size() == 50);
	std::vector<std::string> ids;
	for (const FlowRecord &flow : flows) {
		ids.push_back(flow.flowId);
	}
	std::sort(ids.begin(), ids.end());
	CHECK(std::adjacent_find(ids.begin(), ids.end()) == ids.end());
}

TEST_CASE("flush returns every open flow as shutdown, oldest activity first, and empties the table") {
	FlowTable table;
	CHECK(table.update(udp("10.0.0.1", 1, "10.0.0.9", 9, START + 1)).ended.empty());
	CHECK(table.update(udp("10.0.0.2", 2, "10.0.0.9", 9, START)).ended.empty());
	const std::vector<FlowRecord> flows = table.flush();
	REQUIRE(flows.size() == 2);
	CHECK(flows[0].srcIp == "10.0.0.1"); // updated first
	CHECK(flows[0].endReason == FlowEndReason::Shutdown);
	CHECK(table.openCount() == 0);
	CHECK(table.flush().empty());
}

TEST_CASE("ICMP between two hosts is one flow with no ports") {
	FlowTable table;
	ParsedPacket ping;
	ping.record.ts = START;
	ping.record.srcIp = "10.0.0.1";
	ping.record.dstIp = "10.0.0.2";
	ping.record.proto = Proto::Icmp;
	ping.record.frameLen = FRAME_LEN;
	ParsedPacket reply = ping;
	reply.record.srcIp = "10.0.0.2";
	reply.record.dstIp = "10.0.0.1";
	const std::vector<FlowRecord> flows = run(table, {ping, reply});
	REQUIRE(flows.size() == 1);
	CHECK_FALSE(flows[0].srcPort.has_value());
	CHECK(flows[0].origPackets == 1);
	CHECK(flows[0].respPackets == 1);
}

TEST_CASE("update returns the id of the flow each packet was counted in") {
	FlowTable table;
	std::vector<std::string> ids;
	for (const ParsedPacket &packet : handshake()) {
		const wirewatch::FlowUpdate result = table.update(packet);
		REQUIRE(result.flowId.has_value());
		ids.push_back(*result.flowId);
	}
	CHECK(ids[0] == ids[1]);
	CHECK(ids[1] == ids[2]);

	// the RST is counted in the flow it ends, and the flow record carries the same id
	const wirewatch::FlowUpdate reset = table.update(tcp(false, START + 1, {.rst = true}, SERVER_ISN + 1));
	REQUIRE(reset.ended.size() == 1);
	CHECK(reset.flowId == ids[0]);
	CHECK(reset.ended[0].flowId == ids[0]);

	// a packet trailing the reset connection is ignored and gets no id
	CHECK_FALSE(table.update(tcp(true, START + 1.1, {.ack = true}, CLIENT_ISN + 1)).flowId.has_value());
}

TEST_CASE("the packet that crosses the maximum age gets the successor flow's id") {
	FlowTable table;
	const std::optional<std::string> first = table.update(dnsQuery(START)).flowId;
	const wirewatch::FlowUpdate late = table.update(dnsQuery(START + FlowTable::MAX_AGE_SECONDS));
	REQUIRE(late.ended.size() == 1);
	CHECK(late.ended[0].flowId == first);
	REQUIRE(late.flowId.has_value());
	CHECK(late.flowId != first);
}

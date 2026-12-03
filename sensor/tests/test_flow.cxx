#include <set>
#include <string>

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>

#include <flow.hxx>
#include <packet.hxx>

using wirewatch::FlowEndReason;
using wirewatch::FlowRecord;
using wirewatch::Proto;

namespace {

	// Every field distinct and non-default, so a dropped or swapped field fails the round trip.
	FlowRecord fullRecord() {
		return FlowRecord{
			.flowId = "f-17",
			.ts = 1764547200.25,
			.tsEnd = 1764547203.75,
			.srcIp = "10.0.0.1",
			.dstIp = "2001:db8::2",
			.proto = Proto::Udp,
			.srcPort = 50000,
			.dstPort = 53,
			.origBytes = 1111,
			.origPackets = 11,
			.respBytes = 2222,
			.respPackets = 22,
			.handshakeRttMs = 12.5,
			.retransmissions = 3,
			.resets = 4,
			.endReason = FlowEndReason::Active,
		};
	}

} // namespace

TEST_CASE("a flow record survives a round trip through JSON text") {
	const FlowRecord original = fullRecord();
	const auto back = nlohmann::json::parse(nlohmann::json(original).dump()).get<FlowRecord>();
	CHECK(back == original);
}

TEST_CASE("a flow record has exactly the schema's keys") {
	const nlohmann::json json = fullRecord();
	std::set<std::string> keys;
	for (const auto &[key, value] : json.items()) {
		keys.insert(key);
	}
	const std::set<std::string> schemaKeys{"type", "v", "flow_id", "ts", "ts_end", "src_ip", "dst_ip", "proto",
		"src_port", "dst_port", "orig_bytes", "orig_packets", "resp_bytes", "resp_packets", "handshake_rtt_ms",
		"retransmissions", "resets", "end_reason"};
	CHECK(keys == schemaKeys);
	CHECK(json.at("type") == "flow");
	CHECK(json.at("v") == 1);
}

TEST_CASE("empty optionals are written as null") {
	FlowRecord record = fullRecord();
	record.srcPort.reset();
	record.dstPort.reset();
	record.handshakeRttMs.reset();
	const nlohmann::json json = record;
	CHECK(json.at("src_port").is_null());
	CHECK(json.at("dst_port").is_null());
	CHECK(json.at("handshake_rtt_ms").is_null());
}

TEST_CASE("each end reason is written as the schema spells it") {
	FlowRecord record = fullRecord();
	const auto text = [&record](const FlowEndReason reason) {
		record.endReason = reason;
		return nlohmann::json(record).at("end_reason").get<std::string>();
	};
	CHECK(text(FlowEndReason::Fin) == "fin");
	CHECK(text(FlowEndReason::Rst) == "rst");
	CHECK(text(FlowEndReason::Idle) == "idle");
	CHECK(text(FlowEndReason::Active) == "active");
	CHECK(text(FlowEndReason::Shutdown) == "shutdown");
}

TEST_CASE("a flow record of another type or version is rejected") {
	nlohmann::json json = fullRecord();
	SUBCASE("type") {
		json["type"] = "packet";
	}
	SUBCASE("version") {
		json["v"] = 2;
	}
	CHECK_THROWS_AS(json.get<FlowRecord>(), nlohmann::json::exception);
}

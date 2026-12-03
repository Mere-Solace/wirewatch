#include <set>
#include <string>

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>

#include <packet.hxx>

using wirewatch::PacketRecord;
using wirewatch::Proto;

namespace {

	// Every field distinct and non-default, so a dropped or swapped field fails the round trip.
	PacketRecord fullRecord() {
		PacketRecord record;
		record.ts = 1764547200.123456;
		record.srcIp = "192.168.1.20";
		record.dstIp = "2001:db8::1";
		record.proto = Proto::Tcp;
		record.srcPort = 51234;
		record.dstPort = 443;
		record.tcpFlags = "SA";
		record.frameLen = 1514;
		record.capLen = 96;
		record.flowId = "42";
		return record;
	}

} // namespace

TEST_CASE("a packet record survives a round trip through JSON text") {
	const PacketRecord original = fullRecord();
	const auto back = nlohmann::json::parse(nlohmann::json(original).dump()).get<PacketRecord>();
	CHECK(back == original);
}

TEST_CASE("a packet record has exactly the schema's keys") {
	const nlohmann::json json = fullRecord();
	std::set<std::string> keys;
	for (const auto &[key, value] : json.items()) {
		keys.insert(key);
	}
	const std::set<std::string> schemaKeys{
		"type", "v", "ts", "src_ip", "dst_ip", "proto", "src_port", "dst_port", "tcp_flags", "frame_len", "cap_len",
		"flow_id"};
	CHECK(keys == schemaKeys);
	CHECK(json.at("type") == "packet");
	CHECK(json.at("v") == 1);
}

TEST_CASE("empty optionals are written as null, not left out") {
	PacketRecord record = fullRecord();
	record.proto = Proto::Icmp;
	record.srcPort.reset();
	record.dstPort.reset();
	record.tcpFlags.reset();
	record.flowId.reset();

	const nlohmann::json json = record;
	CHECK(json.at("src_port").is_null());
	CHECK(json.at("dst_port").is_null());
	CHECK(json.at("tcp_flags").is_null());
	CHECK(json.at("flow_id").is_null());
	CHECK(json.get<PacketRecord>() == record);
}

TEST_CASE("proto is written with the schema's spelling") {
	PacketRecord record;
	const auto protoText = [&record](Proto proto) {
		record.proto = proto;
		return nlohmann::json(record).at("proto").get<std::string>();
	};
	CHECK(protoText(Proto::Tcp) == "tcp");
	CHECK(protoText(Proto::Udp) == "udp");
	CHECK(protoText(Proto::Icmp) == "icmp");
	CHECK(protoText(Proto::Icmpv6) == "icmpv6");
	CHECK(protoText(Proto::Other) == "other");
}

TEST_CASE("an unknown proto string reads back as other") {
	nlohmann::json json = fullRecord();
	json["proto"] = "sctp";
	CHECK(json.get<PacketRecord>().proto == Proto::Other);
}

TEST_CASE("a record of another type or version is rejected") {
	nlohmann::json json = fullRecord();
	SUBCASE("type") {
		json["type"] = "flow";
	}
	SUBCASE("version") {
		json["v"] = 2;
	}
	CHECK_THROWS_AS(json.get<PacketRecord>(), nlohmann::json::exception);
}

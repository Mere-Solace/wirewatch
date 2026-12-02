#include <set>
#include <string>

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>

#include <arp.hxx>

using wirewatch::ArpOp;
using wirewatch::ArpRecord;

namespace {

	// Every field distinct and non-default, so a dropped or swapped field fails the round trip.
	ArpRecord fullRecord() {
		ArpRecord record;
		record.ts = 1764547200.25;
		record.op = ArpOp::Reply;
		record.senderMac = "3c:52:82:aa:bb:cc";
		record.senderIp = "192.168.1.1";
		record.targetMac = "02:00:00:00:00:01";
		record.targetIp = "192.168.1.20";
		return record;
	}

} // namespace

TEST_CASE("an arp record survives a round trip through JSON text") {
	const ArpRecord original = fullRecord();
	CHECK(nlohmann::json::parse(nlohmann::json(original).dump()).get<ArpRecord>() == original);
}

TEST_CASE("an arp record has exactly the schema's keys") {
	const nlohmann::json json = fullRecord();
	std::set<std::string> keys;
	for (const auto &[key, value] : json.items()) {
		keys.insert(key);
	}
	CHECK(keys
		== std::set<std::string>{"type", "v", "ts", "op", "sender_mac", "sender_ip", "target_mac", "target_ip"});
	CHECK(json.at("type") == "arp");
	CHECK(json.at("v") == 1);
}

TEST_CASE("op is written with the schema's spelling") {
	ArpRecord record = fullRecord();
	CHECK(nlohmann::json(record).at("op") == "reply");
	record.op = ArpOp::Request;
	CHECK(nlohmann::json(record).at("op") == "request");
}

TEST_CASE("an arp record with an unknown op, type or version is rejected") {
	nlohmann::json json = fullRecord();
	SUBCASE("op") {
		json["op"] = "rarp";
	}
	SUBCASE("type") {
		json["type"] = "packet";
	}
	SUBCASE("version") {
		json["v"] = 2;
	}
	CHECK_THROWS_AS(json.get<ArpRecord>(), nlohmann::json::exception);
}

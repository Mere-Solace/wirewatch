#include <set>
#include <string>

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>

#include <dns.hxx>

using wirewatch::DnsRecord;

namespace {

	// Every field distinct and non-default, so a dropped or swapped field fails the round trip.
	DnsRecord answered() {
		DnsRecord record;
		record.ts = 1764547200.25;
		record.clientIp = "192.168.1.20";
		record.serverIp = "192.168.1.1";
		record.txid = 4660;
		record.qname = "www.example.com";
		record.qtype = "A";
		record.rcode = "NOERROR";
		record.answers = {"example.com", "93.184.216.34"};
		record.responseMs = 12.5;
		return record;
	}

} // namespace

TEST_CASE("a dns record survives a round trip through JSON text") {
	const DnsRecord original = answered();
	CHECK(nlohmann::json::parse(nlohmann::json(original).dump()).get<DnsRecord>() == original);
}

TEST_CASE("a dns record has exactly the schema's keys") {
	const nlohmann::json json = answered();
	std::set<std::string> keys;
	for (const auto &[key, value] : json.items()) {
		keys.insert(key);
	}
	CHECK(keys
		== std::set<std::string>{"type", "v", "ts", "client_ip", "server_ip", "txid", "qname", "qtype", "rcode",
			"answers", "response_ms"});
	CHECK(json.at("type") == "dns");
	CHECK(json.at("v") == 1);
}

TEST_CASE("an unanswered query writes null rcode and response time, and no answers") {
	DnsRecord record = answered();
	record.rcode.reset();
	record.responseMs.reset();
	record.answers.clear();

	const nlohmann::json json = record;
	CHECK(json.at("rcode").is_null());
	CHECK(json.at("response_ms").is_null());
	CHECK(json.at("answers") == nlohmann::json::array());
	CHECK(json.get<DnsRecord>() == record);
}

TEST_CASE("a dns record of another type or version is rejected") {
	nlohmann::json json = answered();
	SUBCASE("type") {
		json["type"] = "arp";
	}
	SUBCASE("version") {
		json["v"] = 2;
	}
	CHECK_THROWS_AS(json.get<DnsRecord>(), nlohmann::json::exception);
}

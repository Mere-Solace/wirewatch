#include "dns.hxx"

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace wirewatch {

	namespace {

		constexpr std::string_view RECORD_TYPE = "dns";
		constexpr int RECORD_VERSION = 1;

	} // namespace

	void to_json(nlohmann::json &json, const DnsRecord &record) {
		json = {
			{"type", RECORD_TYPE},
			{"v", RECORD_VERSION},
			{"ts", record.ts},
			{"client_ip", record.clientIp},
			{"server_ip", record.serverIp},
			{"txid", record.txid},
			{"qname", record.qname},
			{"qtype", record.qtype},
			{"rcode", record.rcode},
			{"answers", record.answers},
			{"response_ms", record.responseMs},
		};
	}

	// Python is the only reader in the app; this exists so the round-trip test can check every field survives.
	void from_json(const nlohmann::json &json, DnsRecord &record) {
		if (json.at("type").get<std::string>() != RECORD_TYPE || json.at("v").get<int>() != RECORD_VERSION) {
			throw nlohmann::json::other_error::create(501, "not a dns record version 1: check \"type\" and \"v\"", &json);
		}
		json.at("ts").get_to(record.ts);
		json.at("client_ip").get_to(record.clientIp);
		json.at("server_ip").get_to(record.serverIp);
		json.at("txid").get_to(record.txid);
		json.at("qname").get_to(record.qname);
		json.at("qtype").get_to(record.qtype);
		json.at("rcode").get_to(record.rcode);
		json.at("answers").get_to(record.answers);
		json.at("response_ms").get_to(record.responseMs);
	}

} // namespace wirewatch

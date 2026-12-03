#include "arp.hxx"

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace wirewatch {

	namespace {

		constexpr std::string_view RECORD_TYPE = "arp";
		constexpr int RECORD_VERSION = 1;

		std::string_view opName(ArpOp op) {
			return op == ArpOp::Reply ? "reply" : "request";
		}

	} // namespace

	void to_json(nlohmann::json &json, const ArpRecord &record) {
		json = {
			{"type", RECORD_TYPE},
			{"v", RECORD_VERSION},
			{"ts", record.ts},
			{"op", opName(record.op)},
			{"sender_mac", record.senderMac},
			{"sender_ip", record.senderIp},
			{"target_mac", record.targetMac},
			{"target_ip", record.targetIp},
		};
	}

	// Python is the only reader in the app; this exists so the round-trip test can check every field survives.
	void from_json(const nlohmann::json &json, ArpRecord &record) {
		if (json.at("type").get<std::string>() != RECORD_TYPE || json.at("v").get<int>() != RECORD_VERSION) {
			throw nlohmann::json::other_error::create(501, "not an arp record version 1: check \"type\" and \"v\"", &json);
		}
		const auto op = json.at("op").get<std::string>();
		if (op != opName(ArpOp::Request) && op != opName(ArpOp::Reply)) {
			throw nlohmann::json::other_error::create(501, "arp \"op\" must be request or reply, got " + op, &json);
		}
		json.at("ts").get_to(record.ts);
		record.op = op == opName(ArpOp::Reply) ? ArpOp::Reply : ArpOp::Request;
		json.at("sender_mac").get_to(record.senderMac);
		json.at("sender_ip").get_to(record.senderIp);
		json.at("target_mac").get_to(record.targetMac);
		json.at("target_ip").get_to(record.targetIp);
	}

} // namespace wirewatch

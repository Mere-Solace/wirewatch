#include "flow.hxx"

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "packet.hxx"

namespace wirewatch {

	namespace {

		constexpr std::string_view RECORD_TYPE = "flow";
		constexpr int RECORD_VERSION = 1;

	} // namespace

	// Shutdown comes last so an unknown string does not read as a real ending; nlohmann decodes it to the first entry.
	NLOHMANN_JSON_SERIALIZE_ENUM(FlowEndReason,
		{
			{FlowEndReason::Shutdown, "shutdown"},
			{FlowEndReason::Fin, "fin"},
			{FlowEndReason::Rst, "rst"},
			{FlowEndReason::Idle, "idle"},
			{FlowEndReason::Active, "active"},
		})

	void to_json(nlohmann::json &json, const FlowRecord &record) {
		json = {
			{"type", RECORD_TYPE},
			{"v", RECORD_VERSION},
			{"flow_id", record.flowId},
			{"ts", record.ts},
			{"ts_end", record.tsEnd},
			{"src_ip", record.srcIp},
			{"dst_ip", record.dstIp},
			{"proto", record.proto},
			{"src_port", record.srcPort},
			{"dst_port", record.dstPort},
			{"orig_bytes", record.origBytes},
			{"orig_packets", record.origPackets},
			{"resp_bytes", record.respBytes},
			{"resp_packets", record.respPackets},
			{"handshake_rtt_ms", record.handshakeRttMs},
			{"retransmissions", record.retransmissions},
			{"resets", record.resets},
			{"end_reason", record.endReason},
		};
	}

	// Python is the only reader in the app; this exists so the round-trip test can check every field survives.
	void from_json(const nlohmann::json &json, FlowRecord &record) {
		if (json.at("type").get<std::string>() != RECORD_TYPE || json.at("v").get<int>() != RECORD_VERSION) {
			throw nlohmann::json::other_error::create(501, "not a flow record version 1: check \"type\" and \"v\"", &json);
		}
		json.at("flow_id").get_to(record.flowId);
		json.at("ts").get_to(record.ts);
		json.at("ts_end").get_to(record.tsEnd);
		json.at("src_ip").get_to(record.srcIp);
		json.at("dst_ip").get_to(record.dstIp);
		json.at("proto").get_to(record.proto);
		json.at("src_port").get_to(record.srcPort);
		json.at("dst_port").get_to(record.dstPort);
		json.at("orig_bytes").get_to(record.origBytes);
		json.at("orig_packets").get_to(record.origPackets);
		json.at("resp_bytes").get_to(record.respBytes);
		json.at("resp_packets").get_to(record.respPackets);
		json.at("handshake_rtt_ms").get_to(record.handshakeRttMs);
		json.at("retransmissions").get_to(record.retransmissions);
		json.at("resets").get_to(record.resets);
		json.at("end_reason").get_to(record.endReason);
	}

} // namespace wirewatch

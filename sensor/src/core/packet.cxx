#include "packet.hxx"

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace wirewatch {

	namespace {

		constexpr std::string_view RECORD_TYPE = "packet";
		constexpr int RECORD_VERSION = 1;

	} // namespace

	// Other comes first: nlohmann decodes an unknown string to the first entry.
	NLOHMANN_JSON_SERIALIZE_ENUM(Proto,
		{
			{Proto::Other, "other"},
			{Proto::Tcp, "tcp"},
			{Proto::Udp, "udp"},
			{Proto::Icmp, "icmp"},
			{Proto::Icmpv6, "icmpv6"},
		})

	void to_json(nlohmann::json &json, const PacketRecord &record) {
		json = {
			{"type", RECORD_TYPE},
			{"v", RECORD_VERSION},
			{"ts", record.ts},
			{"src_ip", record.srcIp},
			{"dst_ip", record.dstIp},
			{"proto", record.proto},
			{"src_port", record.srcPort},
			{"dst_port", record.dstPort},
			{"tcp_flags", record.tcpFlags},
			{"frame_len", record.frameLen},
			{"cap_len", record.capLen},
		};
	}

	// Python is the only reader in the app; this exists so the round-trip test can check every field survives.
	void from_json(const nlohmann::json &json, PacketRecord &record) {
		if (json.at("type").get<std::string>() != RECORD_TYPE || json.at("v").get<int>() != RECORD_VERSION) {
			throw nlohmann::json::other_error::create(
				501, "not a packet record version 1: check \"type\" and \"v\"", &json);
		}
		json.at("ts").get_to(record.ts);
		json.at("src_ip").get_to(record.srcIp);
		json.at("dst_ip").get_to(record.dstIp);
		json.at("proto").get_to(record.proto);
		json.at("src_port").get_to(record.srcPort);
		json.at("dst_port").get_to(record.dstPort);
		json.at("tcp_flags").get_to(record.tcpFlags);
		json.at("frame_len").get_to(record.frameLen);
		json.at("cap_len").get_to(record.capLen);
	}

} // namespace wirewatch

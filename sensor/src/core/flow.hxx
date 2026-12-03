#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <nlohmann/json_fwd.hpp>

#include "packet.hxx"

namespace wirewatch {

	enum class FlowEndReason : std::uint8_t { Fin, Rst, Idle, Active, Shutdown };

	// The wire "flow" record, schemas/wire/flow.schema.json. src_* is the originator, the side that sent the first
	// packet. JSON keys are snake_case versions of the member names.
	struct FlowRecord {
		std::string flowId; // unique within one sensor run
		double ts{}; // first packet, epoch seconds
		double tsEnd{}; // last packet, at least ts
		std::string srcIp;
		std::string dstIp;
		Proto proto{Proto::Other};
		std::optional<std::uint16_t> srcPort; // empty unless proto is Tcp or Udp
		std::optional<std::uint16_t> dstPort;
		std::uint64_t origBytes{}; // sum of frame lengths
		std::uint64_t origPackets{};
		std::uint64_t respBytes{};
		std::uint64_t respPackets{};
		std::optional<double> handshakeRttMs; // SYN to SYN-ACK; empty when not tcp or no handshake was seen
		std::uint64_t retransmissions{};
		std::uint64_t resets{};
		FlowEndReason endReason{FlowEndReason::Shutdown};

		bool operator==(const FlowRecord &) const = default;
	};

	// Writes every schema key; an empty optional is written as null.
	void to_json(nlohmann::json &json, const FlowRecord &record);

	// Throws nlohmann::json::exception on a missing key, a wrong type, or a "type" or "v" other than flow and 1.
	void from_json(const nlohmann::json &json, FlowRecord &record);

} // namespace wirewatch

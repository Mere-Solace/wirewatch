#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <nlohmann/json_fwd.hpp>

namespace wirewatch {

	enum class Proto : std::uint8_t { Other, Tcp, Udp, Icmp, Icmpv6 };

	// "tcp", "udp", "icmp", "icmpv6" or "other"; any other string decodes to Other.
	void to_json(nlohmann::json &json, Proto proto);
	void from_json(const nlohmann::json &json, Proto &proto);

	// The wire "packet" record, schemas/wire/packet.schema.json. JSON keys are snake_case versions of the member names.
	struct PacketRecord {
		double ts{}; // epoch seconds
		std::string srcIp;
		std::string dstIp;
		Proto proto{Proto::Other};
		std::optional<std::uint16_t> srcPort; // empty unless proto is Tcp or Udp
		std::optional<std::uint16_t> dstPort;
		std::optional<std::string> tcpFlags; // set flags in FSRPAUEC order, e.g. "SA"; empty unless proto is Tcp
		std::uint32_t frameLen{}; // bytes on the wire
		std::uint32_t capLen{}; // bytes captured, at most frameLen
		// The flow record this packet is counted in; empty for a packet trailing a connection that already ended
		std::optional<std::string> flowId;

		bool operator==(const PacketRecord &) const = default;
	};

	// Writes every schema key; an empty optional is written as null.
	void to_json(nlohmann::json &json, const PacketRecord &record);

	// Throws nlohmann::json::exception on a missing key, a wrong type, or a "type" or "v" other than packet and 1.
	void from_json(const nlohmann::json &json, PacketRecord &record);

} // namespace wirewatch

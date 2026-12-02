#pragma once

#include <cstdint>
#include <string>

#include <nlohmann/json_fwd.hpp>

namespace wirewatch {

	enum class ArpOp : std::uint8_t { Request, Reply };

	// The wire "arp" record, schemas/wire/arp.schema.json. JSON keys are snake_case versions of the member names.
	struct ArpRecord {
		double ts{}; // epoch seconds
		ArpOp op{ArpOp::Request};
		std::string senderMac; // lowercase, colon-separated
		std::string senderIp;
		std::string targetMac; // 00:00:00:00:00:00 in a request
		std::string targetIp;

		bool operator==(const ArpRecord &) const = default;
	};

	// Writes every schema key.
	void to_json(nlohmann::json &json, const ArpRecord &record);

	// Throws nlohmann::json::exception on a missing key, a wrong type, an unknown op, or a "type" or "v" other than arp
	// and 1.
	void from_json(const nlohmann::json &json, ArpRecord &record);

} // namespace wirewatch

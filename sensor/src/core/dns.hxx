#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace wirewatch {

	// The wire "dns" record, schemas/wire/dns.schema.json: one query and its response, or the query alone if it went
	// unanswered. JSON keys are snake_case versions of the member names.
	struct DnsRecord {
		double ts{}; // query time, epoch seconds
		std::string clientIp;
		std::string serverIp;
		std::uint16_t txid{};
		std::string qname; // no trailing dot
		std::string qtype; // "A", "AAAA", ...; "TYPE<n>" for a type without a name here
		std::optional<std::string> rcode; // "NOERROR", "NXDOMAIN", ...; empty when unanswered
		std::vector<std::string> answers; // A, AAAA and CNAME data as text; empty when unanswered
		std::optional<double> responseMs; // empty when unanswered

		bool operator==(const DnsRecord &) const = default;
	};

	// Writes every schema key; an empty optional is written as null.
	void to_json(nlohmann::json &json, const DnsRecord &record);

	// Throws nlohmann::json::exception on a missing key, a wrong type, or a "type" or "v" other than dns and 1.
	void from_json(const nlohmann::json &json, DnsRecord &record);

} // namespace wirewatch

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pcpp {
	class Packet;
}

namespace wirewatch {

	// One DNS query or response, before it is matched to its other half.
	struct DnsMessage {
		double ts{}; // epoch seconds
		std::string srcIp;
		std::string dstIp;
		std::uint16_t srcPort{};
		std::uint16_t dstPort{};
		std::uint16_t txid{};
		bool isResponse{};
		std::string qname; // no trailing dot
		std::string qtype; // "A", "AAAA", ...; "TYPE<n>" for a type without a name here
		std::string rcode; // "NOERROR", ...; "RCODE<n>" for a code without a name here; NOERROR in a query
		std::vector<std::string> answers; // A, AAAA and CNAME data in a response, at most MAX_DNS_ANSWERS

		bool operator==(const DnsMessage &) const = default;
	};

	inline constexpr std::size_t MAX_DNS_ANSWERS = 16; // starting guess; real responses rarely carry more

	// nullopt unless the frame is a standard DNS query to UDP port 53, or a response from it, with exactly one
	// question. mDNS, LLMNR and DNS over TCP are skipped: their queries don't pair with one response.
	[[nodiscard]] std::optional<DnsMessage> decodeDns(const pcpp::Packet &packet);

} // namespace wirewatch

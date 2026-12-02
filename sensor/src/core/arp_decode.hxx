#pragma once

#include <optional>

#include "arp.hxx"

namespace pcpp {
	class Packet;
}

namespace wirewatch {

	// nullopt unless the frame is an ARP request or reply for IPv4 over Ethernet; other hardware or protocol types,
	// address sizes, and opcodes (RARP, InARP) are skipped.
	[[nodiscard]] std::optional<ArpRecord> decodeArp(const pcpp::Packet &packet);

} // namespace wirewatch

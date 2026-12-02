#pragma once

#include <optional>

#include "packet.hxx"

namespace pcpp {
	class Packet;
}

namespace wirewatch {

	// Fields come from the outermost IPv4 or IPv6 header and the header directly after it, so a tunneled packet
	// reports the tunnel endpoints. nullopt when the frame has no IP layer, e.g. ARP.
	// A truncated transport header, or any IPv4 fragment, gives proto Other with no ports.
	[[nodiscard]] std::optional<PacketRecord> decodePacket(const pcpp::Packet &packet);

} // namespace wirewatch

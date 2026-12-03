#pragma once

#include <cstdint>
#include <optional>

#include "packet.hxx"

namespace pcpp {
	class Packet;
}

namespace wirewatch {

	// What flow tracking needs from a TCP header beyond the wire record.
	struct TcpSegment {
		std::uint32_t seq{};
		std::uint32_t payloadLen{}; // bytes after the TCP header, as the IP length gives them, not as captured
		bool syn{};
		bool ack{};
		bool fin{};
		bool rst{};
	};

	struct ParsedPacket {
		PacketRecord record;
		std::optional<TcpSegment> tcp; // set exactly when record.proto is Tcp
	};

	// Fields come from the outermost IPv4 or IPv6 header and the header directly after it, so a tunneled packet
	// reports the tunnel endpoints. nullopt when the frame has no IP layer, e.g. ARP.
	// A truncated transport header, or any IPv4 fragment, gives proto Other with no ports.
	[[nodiscard]] std::optional<ParsedPacket> parsePacket(const pcpp::Packet &packet);

} // namespace wirewatch

#pragma once

namespace pcpp {
	class Packet;
}

namespace wirewatch {

	// True when a header the frame announces is cut short: no recognizable link layer, an Ethernet type of IPv4, IPv6
	// or ARP without that header, or an unfragmented IP packet naming TCP or UDP without that header. Protocols the
	// sensor does not decode are not errors. Counted as stats decode_errors.
	[[nodiscard]] bool isMalformedFrame(const pcpp::Packet &packet);

} // namespace wirewatch

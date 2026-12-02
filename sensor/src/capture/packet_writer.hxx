#pragma once

#include <iosfwd>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	// Writes one packet record (schemas/wire/packet.schema.json) as a line and flushes. Writes nothing for a frame
	// without an IP layer.
	void writePacket(pcpp::RawPacket &raw, std::ostream &out);

} // namespace wirewatch

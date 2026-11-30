#pragma once

#include <ostream>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	void writePacket(pcpp::RawPacket &raw, std::ostream &out);

} // namespace wirewatch

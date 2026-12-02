#pragma once

#include <iosfwd>

#include <dns_tracker.hxx>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	// Turns captured frames into wire records (packet, arp, dns) and writes each as one flushed line of JSON. Holds
	// DNS queries until their response or timeout, so a dns record is written with the frame that completes it.
	// Not thread-safe: call onPacket from one thread. out must outlive the emitter.
	class RecordEmitter {
	public:
		explicit RecordEmitter(std::ostream &out);

		// Writes nothing for a frame that carries no record, e.g. neither IP nor ARP. Bytes from the frame that are
		// not valid UTF-8 are written as U+FFFD rather than failing the record.
		void onPacket(pcpp::RawPacket &raw);

	private:
		std::ostream &out_;
		DnsTracker dns_;
	};

} // namespace wirewatch

#pragma once

#include <cstdint>
#include <iosfwd>
#include <mutex>

#include <dns_tracker.hxx>
#include <stats.hxx>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	// Where stats intervals get their time: packet timestamps for a file, so replay is deterministic, or onTick
	// for a live capture, so an interval ends even when no packets arrive.
	enum class StatsClock : std::uint8_t { PacketTime, Ticks };

	// Turns captured frames into wire records (packet, arp, dns, stats) and writes each as one flushed line of JSON.
	// Holds DNS queries until their response or timeout, so a dns record is written with the frame that completes it.
	// Safe to call from two threads; lines never interleave. out must outlive the emitter.
	class RecordEmitter {
	public:
		// statsIntervalSeconds must be positive.
		RecordEmitter(std::ostream &out, double statsIntervalSeconds, StatsClock clock);

		// Writes nothing for a frame that carries no record, e.g. neither IP nor ARP. Bytes from the frame that are
		// not valid UTF-8 are written as U+FFFD rather than failing the record. With PacketTime, first writes a stats
		// record for every interval the frame's timestamp closes.
		void onPacket(pcpp::RawPacket &raw);

		// With Ticks, writes a stats record for every interval nowTs closes; with PacketTime, does nothing.
		void onTick(double nowTs, const DropCounters &drops);

		// Writes the stats record for the interval in progress. Call once, after the last onPacket.
		void finish();

	private:
		std::mutex mutex_;
		std::ostream &out_;
		StatsClock clock_;
		DnsTracker dns_;
		StatsCounter stats_;
	};

} // namespace wirewatch

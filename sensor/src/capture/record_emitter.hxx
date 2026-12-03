#pragma once

#include <cstdint>
#include <mutex>

#include <dns_tracker.hxx>
#include <flow_table.hxx>
#include <stats.hxx>

namespace pcpp {
	class RawPacket;
}

namespace wirewatch {

	class RecordWriter;

	// Where stats intervals get their time: packet timestamps for a file, so replay is deterministic, or onTick
	// for a live capture, so an interval ends even when no packets arrive.
	enum class StatsClock : std::uint8_t { PacketTime, Ticks };

	// Turns captured frames into wire records (packet, arp, dns, flow, stats) and pushes each to writer as one line of
	// JSON. Holds DNS queries until their response or timeout, and flows until they end, so each of those is written
	// with the frame or tick that completes it; finish() writes every flow still open.
	// Stats records carry the writer's dropped lines as drops_output. Safe to call from two threads; lines never
	// interleave. writer must outlive the emitter.
	class RecordEmitter {
	public:
		// statsIntervalSeconds and sampleEvery must be positive. Writes a packet record for the first IP packet and
		// every sampleEvery-th after it, and counts the rest as sampled_out; every other record sees every packet.
		RecordEmitter(RecordWriter &writer, double statsIntervalSeconds, StatsClock clock, std::uint32_t sampleEvery = 1);

		// Writes nothing for a frame that carries no record, e.g. neither IP nor ARP. Bytes from the frame that are
		// not valid UTF-8 are written as U+FFFD rather than failing the record. With PacketTime, first writes a stats
		// record for every interval the frame's timestamp closes.
		void onPacket(pcpp::RawPacket &raw);

		// With Ticks, writes the flows idle as of nowTs and a stats record for every interval nowTs closes; with
		// PacketTime, does nothing.
		void onTick(double nowTs, const DropCounters &drops);

		// Writes every flow still open, then the stats record for the interval in progress. Call once, after the last
		// onPacket.
		void finish();

	private:
		std::mutex mutex_;
		RecordWriter &writer_;
		StatsClock clock_;
		std::uint32_t sampleEvery_;
		std::uint64_t ipPackets_{}; // decoded so far; picks which ones get a packet record
		DnsTracker dns_;
		FlowTable flows_;
		StatsCounter stats_;
	};

} // namespace wirewatch

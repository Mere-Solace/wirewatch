#include "record_emitter.hxx"

#include <cstdint>
#include <vector>
#include <mutex>
#include <optional>
#include <utility>
#include <string>

#include <nlohmann/json.hpp>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <arp.hxx>
#include <arp_decode.hxx>
#include <dns.hxx>
#include <dns_decode.hxx>
#include <dns_tracker.hxx>
#include <flow.hxx>
#include <flow_table.hxx>
#include <frame_check.hxx>
#include <packet.hxx>
#include <packet_decode.hxx>
#include <stats.hxx>
#include <timestamp.hxx>

#include "record_writer.hxx"

namespace wirewatch {

	namespace {

		template <typename Record> std::string line(const Record &record) {
			const nlohmann::json json = record;
			// DNS names come straight off the wire; replace keeps hostile bytes from throwing out of dump().
			return json.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
		}

		// A record the writer drops is counted there and reported in a later stats record.
		template <typename Record> void write(RecordWriter &writer, const Record &record) {
			writer.push(line(record));
		}

		// Stats use the writer's reserve: they are what reports the other drops.
		void writeStats(RecordWriter &writer, const StatsRecord &record) {
			writer.pushReserved(line(record));
		}

		void writeFlows(RecordWriter &writer, const std::vector<FlowRecord> &flows) {
			for (const FlowRecord &flow : flows) {
				write(writer, flow);
			}
		}

		void writeClosedIntervals(RecordWriter &writer, StatsCounter &stats, const double nowTs, DropCounters drops) {
			drops.output = writer.dropped();
			while (const std::optional<StatsRecord> record = stats.rollover(nowTs, drops)) {
				writeStats(writer, *record);
			}
		}

	} // namespace

	RecordEmitter::RecordEmitter(
		RecordWriter &writer, const double statsIntervalSeconds, const StatsClock clock, const std::uint32_t sampleEvery)
		: writer_{writer}, clock_{clock}, sampleEvery_{sampleEvery}, stats_{statsIntervalSeconds} {}

	void RecordEmitter::onPacket(pcpp::RawPacket &raw) {
		const std::scoped_lock lock{mutex_};
		const pcpp::Packet packet{&raw};
		const double ts = epochSeconds(raw.getPacketTimeStamp());

		if (clock_ == StatsClock::PacketTime) {
			writeClosedIntervals(writer_, stats_, ts, {}); // a file reports no capture drops
		}
		stats_.onPacket(static_cast<std::uint32_t>(raw.getFrameLength() > 0 ? raw.getFrameLength() : 0));
		if (isMalformedFrame(packet)) {
			stats_.onDecodeError();
		}

		if (std::optional<ParsedPacket> parsed = parsePacket(packet)) {
			FlowUpdate flow = flows_.update(*parsed);
			parsed->record.flowId = std::move(flow.flowId);
			// A counter, not a random draw, so replaying a file samples the same packets every time.
			if (ipPackets_++ % sampleEvery_ == 0) {
				write(writer_, parsed->record);
			} else {
				stats_.onSampledOut();
			}
			writeFlows(writer_, flow.ended);
		}
		if (const std::optional<ArpRecord> record = decodeArp(packet)) {
			write(writer_, *record);
		}
		if (const std::optional<DnsMessage> message = decodeDns(packet)) {
			if (const std::optional<DnsRecord> record = dns_.update(*message)) {
				write(writer_, *record);
			}
		}
		for (const DnsRecord &unanswered : dns_.expire(ts)) {
			write(writer_, unanswered);
		}
		writeFlows(writer_, flows_.expire(ts));
	}

	void RecordEmitter::onTick(const double nowTs, const DropCounters &drops) {
		if (clock_ != StatsClock::Ticks) {
			return;
		}
		const std::scoped_lock lock{mutex_};
		writeFlows(writer_, flows_.expire(nowTs));
		writeClosedIntervals(writer_, stats_, nowTs, drops);
	}

	void RecordEmitter::finish() {
		const std::scoped_lock lock{mutex_};
		writeFlows(writer_, flows_.flush());
		if (const std::optional<StatsRecord> record = stats_.finish()) {
			writeStats(writer_, *record);
		}
	}

} // namespace wirewatch

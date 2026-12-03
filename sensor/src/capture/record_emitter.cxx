#include "record_emitter.hxx"

#include <cstdint>
#include <mutex>
#include <optional>
#include <ostream>

#include <nlohmann/json.hpp>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>

#include <arp.hxx>
#include <arp_decode.hxx>
#include <dns.hxx>
#include <dns_decode.hxx>
#include <dns_tracker.hxx>
#include <frame_check.hxx>
#include <packet.hxx>
#include <packet_decode.hxx>
#include <stats.hxx>
#include <timestamp.hxx>

namespace wirewatch {

	namespace {

		template <typename Record> void write(std::ostream &out, const Record &record) {
			const nlohmann::json json = record;
			// DNS names come straight off the wire; replace keeps hostile bytes from throwing out of dump().
			// Flush every line: the backend reads records as they arrive, not when a buffer fills.
			out << json.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << std::endl;
		}

		void writeClosedIntervals(std::ostream &out, StatsCounter &stats, const double nowTs, const DropCounters &drops) {
			while (const std::optional<StatsRecord> record = stats.rollover(nowTs, drops)) {
				write(out, *record);
			}
		}

	} // namespace

	RecordEmitter::RecordEmitter(std::ostream &out, const double statsIntervalSeconds, const StatsClock clock)
		: out_{out}, clock_{clock}, stats_{statsIntervalSeconds} {}

	void RecordEmitter::onPacket(pcpp::RawPacket &raw) {
		const std::scoped_lock lock{mutex_};
		const pcpp::Packet packet{&raw};
		const double ts = epochSeconds(raw.getPacketTimeStamp());

		if (clock_ == StatsClock::PacketTime) {
			writeClosedIntervals(out_, stats_, ts, {}); // a file reports no drops
		}
		stats_.onPacket(static_cast<std::uint32_t>(raw.getFrameLength() > 0 ? raw.getFrameLength() : 0));
		if (isMalformedFrame(packet)) {
			stats_.onDecodeError();
		}

		if (const std::optional<PacketRecord> record = decodePacket(packet)) {
			write(out_, *record);
		}
		if (const std::optional<ArpRecord> record = decodeArp(packet)) {
			write(out_, *record);
		}
		if (const std::optional<DnsMessage> message = decodeDns(packet)) {
			if (const std::optional<DnsRecord> record = dns_.update(*message)) {
				write(out_, *record);
			}
		}
		for (const DnsRecord &unanswered : dns_.expire(ts)) {
			write(out_, unanswered);
		}
	}

	void RecordEmitter::onTick(const double nowTs, const DropCounters &drops) {
		if (clock_ != StatsClock::Ticks) {
			return;
		}
		const std::scoped_lock lock{mutex_};
		writeClosedIntervals(out_, stats_, nowTs, drops);
	}

	void RecordEmitter::finish() {
		const std::scoped_lock lock{mutex_};
		if (const std::optional<StatsRecord> record = stats_.finish()) {
			write(out_, *record);
		}
	}

} // namespace wirewatch

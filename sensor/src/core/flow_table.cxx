#include "flow_table.hxx"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "flow.hxx"
#include "packet.hxx"
#include "packet_decode.hxx"

namespace wirewatch {

	namespace {

		constexpr std::size_t ORIG = 0;
		constexpr std::size_t RESP = 1;
		constexpr double MS_PER_SECOND = 1000.0;

		// a - b in sequence space, where numbers wrap at 2^32: negative when a comes before b.
		constexpr std::int32_t seqDiff(const std::uint32_t a, const std::uint32_t b) {
			return static_cast<std::int32_t>(a - b); // modular since C++20
		}

	} // namespace

	FlowTable::FlowTable(const std::size_t maxFlows) : maxFlows_{maxFlows} {}

	FlowUpdate FlowTable::update(const ParsedPacket &packet) {
		const PacketRecord &record = packet.record;
		const Key key = keyOf(record);
		const bool startsConnection = packet.tcp && packet.tcp->syn && !packet.tcp->ack;

		if (const auto closed = closed_.find(key); closed != closed_.end()) {
			if (!startsConnection && record.ts - closed->second < CLOSED_LINGER_SECONDS) {
				return {}; // the tail of a connection that already ended
			}
			closed_.erase(closed);
		}

		FlowUpdate result;
		std::vector<FlowRecord> &ended = result.ended;
		auto it = flows_.find(key);
		if (it != flows_.end() && record.ts - it->second.record.ts >= MAX_AGE_SECONDS) {
			FlowRecord aged = it->second.record;
			aged.endReason = FlowEndReason::Active;
			ended.push_back(std::move(aged));
			restart(it->second, record.ts);
		}
		if (it == flows_.end()) {
			if (flows_.size() >= maxFlows_) {
				ended.push_back(close(flows_.find(byActivity_.front()), FlowEndReason::Idle));
			}
			it = open(key, packet);
		}

		Flow &flow = it->second;
		FlowRecord &out = flow.record;
		// A flow between one address and port and itself has both ends equal; every packet counts as the originator's.
		const bool fromOrig = record.srcIp == out.srcIp && record.srcPort == out.srcPort;
		if (fromOrig) {
			out.origBytes += record.frameLen;
			++out.origPackets;
		} else {
			out.respBytes += record.frameLen;
			++out.respPackets;
		}
		out.tsEnd = std::max(out.tsEnd, record.ts);
		byActivity_.splice(byActivity_.end(), byActivity_, flow.byActivity);
		result.flowId = out.flowId;

		if (!packet.tcp) {
			return result;
		}
		const TcpSegment &tcp = *packet.tcp;
		countTcp(flow, tcp, record.ts, fromOrig);
		if (tcp.rst) {
			ended.push_back(close(it, FlowEndReason::Rst));
		} else if (flow.finFromOrig && flow.finFromResp) {
			ended.push_back(close(it, FlowEndReason::Fin));
		}
		return result;
	}

	std::vector<FlowRecord> FlowTable::expire(const double nowTs) {
		if (lastExpire_ && nowTs - *lastExpire_ < EXPIRE_INTERVAL_SECONDS) {
			return {};
		}
		lastExpire_ = nowTs;

		std::vector<FlowRecord> ended;
		// byActivity_ is ordered by last packet, so once a flow is younger than the shortest timeout, so is every
		// flow after it. Flows between the shortest and their own timeout are passed over and looked at again later.
		for (auto key = byActivity_.begin(); key != byActivity_.end();) {
			const auto it = flows_.find(*key);
			const double idle = nowTs - it->second.record.tsEnd;
			if (idle < UNANSWERED_SYN_SECONDS) {
				break;
			}
			++key; // close() erases the current one
			if (idle >= idleTimeout(it->second)) {
				ended.push_back(close(it, FlowEndReason::Idle));
			}
		}
		std::erase_if(closed_, [nowTs](const auto &entry) { return nowTs - entry.second >= CLOSED_LINGER_SECONDS; });
		return ended;
	}

	std::vector<FlowRecord> FlowTable::flush() {
		std::vector<FlowRecord> ended;
		ended.reserve(flows_.size());
		while (!byActivity_.empty()) {
			ended.push_back(close(flows_.find(byActivity_.front()), FlowEndReason::Shutdown));
		}
		closed_.clear();
		return ended;
	}

	std::size_t FlowTable::openCount() const {
		return flows_.size();
	}

	FlowTable::Key FlowTable::keyOf(const PacketRecord &packet) {
		Endpoint src{.ip = packet.srcIp, .port = packet.srcPort.value_or(0)};
		Endpoint dst{.ip = packet.dstIp, .port = packet.dstPort.value_or(0)};
		if (dst < src) {
			std::swap(src, dst);
		}
		return Key{.proto = packet.proto, .low = std::move(src), .high = std::move(dst)};
	}

	double FlowTable::idleTimeout(const Flow &flow) const {
		switch (flow.record.proto) {
		case Proto::Tcp:
			return flow.record.respPackets == 0 && flow.synTs ? UNANSWERED_SYN_SECONDS : TCP_IDLE_SECONDS;
		case Proto::Udp:
			return UDP_IDLE_SECONDS;
		default:
			return OTHER_IDLE_SECONDS;
		}
	}

	FlowTable::FlowMap::iterator FlowTable::open(const Key &key, const ParsedPacket &packet) {
		const PacketRecord &record = packet.record;
		// A SYN-ACK first means the capture missed the SYN: the packet's destination started the connection.
		const bool fromResponder = packet.tcp && packet.tcp->syn && packet.tcp->ack;
		Flow flow;
		flow.record.srcIp = fromResponder ? record.dstIp : record.srcIp;
		flow.record.dstIp = fromResponder ? record.srcIp : record.dstIp;
		flow.record.srcPort = fromResponder ? record.dstPort : record.srcPort;
		flow.record.dstPort = fromResponder ? record.srcPort : record.dstPort;
		flow.record.proto = record.proto;
		restart(flow, record.ts);
		flow.byActivity = byActivity_.insert(byActivity_.end(), key);
		return flows_.emplace(key, std::move(flow)).first;
	}

	// Keeps the endpoints, originator, place in byActivity_ and the sequence numbers seen, so retransmissions across
	// the restart are still caught; everything else starts over under a new id.
	void FlowTable::restart(Flow &flow, const double ts) {
		FlowRecord &record = flow.record;
		record.flowId = std::to_string(++nextId_);
		record.ts = ts;
		record.tsEnd = ts;
		record.origBytes = 0;
		record.origPackets = 0;
		record.respBytes = 0;
		record.respPackets = 0;
		record.handshakeRttMs.reset();
		record.retransmissions = 0;
		record.resets = 0;
		flow.synTs.reset();
		flow.finFromOrig = false;
		flow.finFromResp = false;
	}

	FlowRecord FlowTable::close(const FlowMap::iterator it, const FlowEndReason reason) {
		FlowRecord record = std::move(it->second.record);
		record.endReason = reason;
		byActivity_.erase(it->second.byActivity);
		if ((reason == FlowEndReason::Fin || reason == FlowEndReason::Rst) && closed_.size() < maxFlows_) {
			closed_.insert_or_assign(it->first, record.tsEnd);
		}
		flows_.erase(it);
		return record;
	}

	void FlowTable::countTcp(Flow &flow, const TcpSegment &tcp, const double ts, const bool fromOrig) {
		FlowRecord &record = flow.record;
		if (tcp.syn && !tcp.ack && fromOrig && !flow.synTs) {
			flow.synTs = ts;
		}
		if (tcp.syn && tcp.ack && !fromOrig && flow.synTs && !record.handshakeRttMs) {
			record.handshakeRttMs = std::max(0.0, (ts - *flow.synTs) * MS_PER_SECOND);
		}
		if (tcp.payloadLen > 0) {
			// Data that ends at or before the furthest byte already seen in this direction was sent before.
			std::optional<std::uint32_t> &seen = flow.dataEnd[fromOrig ? ORIG : RESP];
			const std::uint32_t end = tcp.seq + tcp.payloadLen;
			if (seen && seqDiff(end, *seen) <= 0) {
				++record.retransmissions;
			} else {
				seen = end;
			}
		}
		if (tcp.rst) {
			++record.resets;
		}
		if (tcp.fin) {
			(fromOrig ? flow.finFromOrig : flow.finFromResp) = true;
		}
	}

} // namespace wirewatch

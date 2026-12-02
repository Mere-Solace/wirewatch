#include "dns_tracker.hxx"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <utility>
#include <vector>

namespace wirewatch {

	namespace {

		constexpr double MILLISECONDS_PER_SECOND = 1000.0;

	} // namespace

	std::optional<DnsRecord> DnsTracker::update(const DnsMessage &message) {
		if (!message.isResponse) {
			// byAge_ also counts answered queries still waiting to age out, so it is the tighter bound.
			if (byAge_.size() >= MAX_PENDING_QUERIES) {
				return std::nullopt;
			}
			Key key{message.srcIp, message.srcPort, message.dstIp, message.txid};
			DnsRecord query;
			query.ts = message.ts;
			query.clientIp = message.srcIp;
			query.serverIp = message.dstIp;
			query.txid = message.txid;
			query.qname = message.qname;
			query.qtype = message.qtype;
			if (pending_.try_emplace(key, std::move(query)).second) {
				byAge_.emplace_back(message.ts, std::move(key));
			}
			return std::nullopt;
		}

		const auto found = pending_.find(Key{message.dstIp, message.dstPort, message.srcIp, message.txid});
		// A response for a different name or type is not the answer to this query, e.g. a spoofing attempt.
		if (found == pending_.end() || found->second.qname != message.qname || found->second.qtype != message.qtype) {
			return std::nullopt;
		}
		DnsRecord record = std::move(found->second);
		pending_.erase(found);
		record.rcode = message.rcode;
		record.answers = message.answers;
		// Clamped: a capture's clock can step backwards between query and response.
		record.responseMs = std::max(0.0, (message.ts - record.ts) * MILLISECONDS_PER_SECOND);
		return record;
	}

	std::vector<DnsRecord> DnsTracker::expire(double nowTs) {
		std::vector<DnsRecord> unanswered;
		while (!byAge_.empty() && nowTs - byAge_.front().first >= QUERY_TIMEOUT_SECONDS) {
			const auto &[queuedTs, key] = byAge_.front();
			const auto found = pending_.find(key);
			// The same key may have been answered and asked again since; only the query queued here expires.
			if (found != pending_.end() && found->second.ts == queuedTs) {
				unanswered.push_back(std::move(found->second));
				pending_.erase(found);
			}
			byAge_.pop_front();
		}
		return unanswered;
	}

	std::size_t DnsTracker::pendingCount() const {
		return pending_.size();
	}

} // namespace wirewatch

#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "dns.hxx"
#include "dns_decode.hxx"

namespace wirewatch {

	// Pairs DNS queries with their responses. Time comes only from message timestamps, so replay is deterministic.
	// Not thread-safe. Queries still pending when the tracker is destroyed are dropped, not reported.
	class DnsTracker {
	public:
		static constexpr double QUERY_TIMEOUT_SECONDS = 5.0; // starting guess, from issue #34
		static constexpr std::size_t MAX_PENDING_QUERIES = 10'000; // starting guess; bounds memory under a query flood

		// A query is held until its response or expire(); a retransmitted query keeps the first one's time. Once
		// MAX_PENDING_QUERIES queries, answered or not, arrived within the last QUERY_TIMEOUT_SECONDS (as of the last
		// expire()), new queries are ignored. A response returns the completed record when it matches a held query by
		// client address and port, server, txid, name and type; otherwise nothing.
		[[nodiscard]] std::optional<DnsRecord> update(const DnsMessage &message);

		// Queries whose timeout has passed by nowTs, oldest first, as unanswered records.
		[[nodiscard]] std::vector<DnsRecord> expire(double nowTs);

		[[nodiscard]] std::size_t pendingCount() const;

	private:
		struct Key {
			std::string clientIp;
			std::uint16_t clientPort{};
			std::string serverIp;
			std::uint16_t txid{};

			auto operator<=>(const Key &) const = default;
		};

		std::map<Key, DnsRecord> pending_;
		std::deque<std::pair<double, Key>> byAge_; // may hold keys already answered; expire() skips those
	};

} // namespace wirewatch

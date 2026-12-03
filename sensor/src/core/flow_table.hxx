#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <list>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "flow.hxx"
#include "packet.hxx"
#include "packet_decode.hxx"

namespace wirewatch {

	struct FlowUpdate {
		std::optional<std::string> flowId; // the flow the packet was counted in; empty when it was ignored
		std::vector<FlowRecord> ended;
	};

	// Groups packets into bidirectional flows and returns each flow once, when it ends. Time comes only from packet
	// timestamps and the nowTs callers pass, so replay is deterministic. Not thread-safe. Returned flows are listed in
	// the order they ended; flows that end together are ordered by their last packet, oldest first.
	class FlowTable {
	public:
		// Starting guesses, from issue #32.
		static constexpr double TCP_IDLE_SECONDS = 60.0;
		static constexpr double UDP_IDLE_SECONDS = 30.0;
		static constexpr double OTHER_IDLE_SECONDS = 30.0; // icmp and anything else; same as udp
		static constexpr double UNANSWERED_SYN_SECONDS = 5.0; // a tcp flow whose responder never sent a packet
		// Short so a long connection reaches the dashboard while it lasts: a flow is only written when it ends, and
		// issue #32's 300 s left a video stream off the conversation list for five minutes. Starting guess.
		static constexpr double MAX_AGE_SECONDS = 10.0;
		static constexpr std::size_t MAX_FLOWS = 100'000;
		// Starting guess: how long packets of a connection that ended in fin or rst are ignored instead of starting
		// a new flow, e.g. the last ACK after both FINs. A SYN without ACK still starts a new flow at once.
		static constexpr double CLOSED_LINGER_SECONDS = 5.0;
		// expire() looks at the table at most this often, in nowTs seconds.
		static constexpr double EXPIRE_INTERVAL_SECONDS = 1.0;

		// maxFlows must be positive.
		explicit FlowTable(std::size_t maxFlows = MAX_FLOWS);

		// Counts packet into its flow, starting one if none is open, and returns that flow's id. A packet trailing a
		// connection that ended in fin or rst (see CLOSED_LINGER_SECONDS) is not counted and gets no id. Also returns
		// the flows that ended on it:
		// - the packet's own flow, packet included, on an RST (rst) or once both sides have sent a FIN (fin)
		// - the packet's own flow, packet not included, when it is MAX_AGE_SECONDS old (active); the packet starts the
		//   next flow, with the same originator
		// - the flow whose last packet is oldest, when a new flow needs room and maxFlows are open (idle)
		[[nodiscard]] FlowUpdate update(const ParsedPacket &packet);

		// Flows idle past their timeout as of nowTs (idle). Returns nothing when called again within
		// EXPIRE_INTERVAL_SECONDS of the last call that looked.
		[[nodiscard]] std::vector<FlowRecord> expire(double nowTs);

		// Every open flow (shutdown), and empties the table.
		[[nodiscard]] std::vector<FlowRecord> flush();

		[[nodiscard]] std::size_t openCount() const;

	private:
		struct Endpoint {
			std::string ip;
			std::uint16_t port{}; // 0 for a protocol without ports

			auto operator<=>(const Endpoint &) const = default;
		};

		// The two endpoints in sorted order, so both directions of a flow give the same key.
		struct Key {
			Proto proto{Proto::Other};
			Endpoint low;
			Endpoint high;

			auto operator<=>(const Key &) const = default;
		};

		struct Flow {
			FlowRecord record;
			std::list<Key>::iterator byActivity; // this flow's place in byActivity_
			std::optional<double> synTs; // the originator's first SYN without ACK
			bool finFromOrig{};
			bool finFromResp{};
			// Per direction (originator, responder): the sequence number just past the highest data seen.
			std::array<std::optional<std::uint32_t>, 2> dataEnd;
		};

		using FlowMap = std::map<Key, Flow>;

		static Key keyOf(const PacketRecord &packet);
		[[nodiscard]] double idleTimeout(const Flow &flow) const;
		FlowMap::iterator open(const Key &key, const ParsedPacket &packet);
		void restart(Flow &flow, double ts);
		[[nodiscard]] FlowRecord close(FlowMap::iterator it, FlowEndReason reason);
		static void countTcp(Flow &flow, const TcpSegment &tcp, double ts, bool fromOrig);

		std::size_t maxFlows_;
		std::uint64_t nextId_{};
		FlowMap flows_;
		std::list<Key> byActivity_; // open flows, least recently active first
		std::map<Key, double> closed_; // flows that ended in fin or rst -> when
		std::optional<double> lastExpire_;
	};

} // namespace wirewatch

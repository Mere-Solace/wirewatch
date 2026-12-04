#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <optional>
#include <vector>

#include <doctest/doctest.h>
#include <pcapplusplus/RawPacket.h>

#include <pcap_replay.hxx>
#include <replay_clock.hxx>
#include <source.hxx>
#include <stats.hxx>
#include <timestamp.hxx>

using namespace std::chrono_literals;
using wirewatch::ReplayClock;

namespace {

	const ReplayClock::TimePoint START{std::chrono::seconds{1000}};
	constexpr double FIRST_TS = 1800000000.0;

	std::filesystem::path fixture(const char *name) {
		return std::filesystem::path{WIREWATCH_TESTDATA_DIR} / name;
	}

	struct Replayed {
		std::vector<double> packetTs;
		std::vector<double> tickTs;
		std::chrono::steady_clock::duration elapsed{};
		std::optional<wirewatch::CaptureError> error;
	};

	// stopAfterTicksAfterFirstPacket: set stop on that many ticks after the first packet; 0 never stops.
	Replayed replayRealtime(const std::filesystem::path &path, const int stopAfterTicksAfterFirstPacket = 0) {
		Replayed replayed;
		std::atomic<bool> stop{false};
		int ticksAfterFirst = 0;
		const auto started = std::chrono::steady_clock::now();
		replayed.error = wirewatch::replayPcapRealtime(
			path, "",
			[&replayed](pcpp::RawPacket &raw) {
				replayed.packetTs.push_back(wirewatch::epochSeconds(raw.getPacketTimeStamp()));
			},
			[&](const double nowTs, const wirewatch::DropCounters &drops) {
				CHECK(drops.kernel == 0);
				CHECK(drops.byInterface == 0);
				replayed.tickTs.push_back(nowTs);
				if (!replayed.packetTs.empty() && ++ticksAfterFirst == stopAfterTicksAfterFirstPacket) {
					stop = true;
				}
			},
			stop);
		replayed.elapsed = std::chrono::steady_clock::now() - started;
		return replayed;
	}

} // namespace

TEST_CASE("a packet is due its offset from the first packet after start") {
	const ReplayClock clock{FIRST_TS, START};
	CHECK(clock.untilDue(FIRST_TS, START) == 0ns);
	CHECK(clock.untilDue(FIRST_TS + 1.5, START) == 1500ms);
	CHECK(clock.untilDue(FIRST_TS + 1.5, START + 1s) == 500ms);
	CHECK(clock.untilDue(FIRST_TS + 1.5, START + 2s) == -500ms);
}

TEST_CASE("a packet timestamped before the first is already due") {
	const ReplayClock clock{FIRST_TS, START};
	CHECK(clock.untilDue(FIRST_TS - 3.0, START) < 0ns);
}

TEST_CASE("replay time advances with the steady clock from the first packet's time") {
	const ReplayClock clock{FIRST_TS, START};
	CHECK(clock.replayTs(START) == FIRST_TS);
	CHECK(clock.replayTs(START + 2500ms) == doctest::Approx(FIRST_TS + 2.5));
}

TEST_CASE("realtime replay delivers every packet in order at the pace it was captured") {
	// port_scan.pcap: 15 packets over 1.4 s
	const Replayed replayed = replayRealtime(fixture("pcap/port_scan.pcap"));
	REQUIRE_FALSE(replayed.error.has_value());
	REQUIRE(replayed.packetTs.size() == 15);
	CHECK(std::ranges::is_sorted(replayed.packetTs));
	CHECK(replayed.elapsed >= 1300ms);
	CHECK(replayed.elapsed < 5s);
}

TEST_CASE("realtime replay ticks never go back and stay within the file's time") {
	const Replayed replayed = replayRealtime(fixture("pcap/port_scan.pcap"));
	REQUIRE_FALSE(replayed.tickTs.empty());
	CHECK(std::ranges::is_sorted(replayed.tickTs));
	CHECK(replayed.tickTs.front() >= replayed.packetTs.front());
	CHECK(replayed.tickTs.back() <= replayed.packetTs.back());
}

TEST_CASE("realtime replay stops inside a long gap between packets") {
	// tcp_handshake.pcap: the second packet comes 1.25 s after the first
	const Replayed replayed = replayRealtime(fixture("tcp_handshake.pcap"), 1);
	REQUIRE_FALSE(replayed.error.has_value());
	CHECK(replayed.packetTs.size() == 1);
	CHECK(replayed.elapsed < 1s);
}

TEST_CASE("realtime replay of a missing file says so") {
	const Replayed replayed = replayRealtime(fixture("no_such_file.pcap"));
	REQUIRE(replayed.error.has_value());
	CHECK(replayed.packetTs.empty());
}

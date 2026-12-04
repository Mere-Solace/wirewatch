#include <atomic>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>

#include <doctest/doctest.h>
#include <pcapplusplus/RawPacket.h>

#include <pcap_replay.hxx>
#include <source.hxx>

namespace {

	const std::filesystem::path PORT_SCAN = std::filesystem::path{WIREWATCH_TESTDATA_DIR} / "pcap/port_scan.pcap";

	struct Counted {
		std::size_t packets{};
		std::optional<wirewatch::CaptureError> error;
	};

	Counted replayCounting(const std::filesystem::path &path, const std::string &filter) {
		Counted counted;
		const std::atomic<bool> stop{false};
		counted.error = wirewatch::replayPcap(path, filter, [&counted](pcpp::RawPacket &) { ++counted.packets; }, stop);
		return counted;
	}

} // namespace

TEST_CASE("a filter passes only the packets that match it") {
	const Counted all = replayCounting(PORT_SCAN, "");
	const Counted telnet = replayCounting(PORT_SCAN, "tcp port 23");
	const Counted rest = replayCounting(PORT_SCAN, "not tcp port 23");
	REQUIRE_FALSE(all.error.has_value());
	REQUIRE_FALSE(telnet.error.has_value());
	REQUIRE_FALSE(rest.error.has_value());
	CHECK(telnet.packets > 0);
	CHECK(telnet.packets < all.packets);
	CHECK(telnet.packets + rest.packets == all.packets);
}

TEST_CASE("a filter that is not valid BPF is an error that names it") {
	const Counted counted = replayCounting(PORT_SCAN, "tcp port");
	REQUIRE(counted.error.has_value());
	CHECK(counted.error->message.find("'tcp port'") != std::string::npos);
	CHECK(counted.packets == 0);
}

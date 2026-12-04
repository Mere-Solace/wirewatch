#include <atomic>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include <doctest/doctest.h>
#include <pcapplusplus/RawPacket.h>

#include <pcap_replay.hxx>
#include <pcap_saver.hxx>
#include <source.hxx>
#include <timestamp.hxx>

namespace {

	const std::filesystem::path PORT_SCAN = std::filesystem::path{WIREWATCH_TESTDATA_DIR} / "pcap/port_scan.pcap";

	std::vector<double> packetTimes(const std::filesystem::path &path, const std::string &filter) {
		std::vector<double> times;
		const std::atomic<bool> stop{false};
		const std::optional<wirewatch::CaptureError> error = wirewatch::replayPcap(path, filter,
			[&times](pcpp::RawPacket &raw) { times.push_back(wirewatch::epochSeconds(raw.getPacketTimeStamp())); }, stop);
		REQUIRE_FALSE(error.has_value());
		return times;
	}

	std::filesystem::path tempPath(const char *name) {
		return std::filesystem::temp_directory_path() / name;
	}

} // namespace

TEST_CASE("the saver writes a pcap that replays the same packets") {
	const std::filesystem::path out = tempPath("wirewatch_saver_test.pcap");
	{
		auto created = wirewatch::PcapSaver::create(out);
		REQUIRE(std::holds_alternative<wirewatch::PcapSaver>(created));
		auto &saver = std::get<wirewatch::PcapSaver>(created);
		const std::atomic<bool> stop{false};
		REQUIRE_FALSE(wirewatch::replayPcap(PORT_SCAN, "not tcp port 23", [&saver](pcpp::RawPacket &raw) { saver.write(raw); }, stop));
		CHECK(saver.skipped() == 0);
		CHECK(saver.saved() == packetTimes(PORT_SCAN, "not tcp port 23").size());
		CHECK(saver.summary().find(out.string()) != std::string::npos);
	}
	CHECK(packetTimes(out, "") == packetTimes(PORT_SCAN, "not tcp port 23"));
	std::filesystem::remove(out);
}

TEST_CASE("the saver fails at create when the folder does not exist") {
	const auto created = wirewatch::PcapSaver::create(tempPath("wirewatch_no_such_folder") / "out.pcap");
	REQUIRE(std::holds_alternative<wirewatch::CaptureError>(created));
	CHECK(std::get<wirewatch::CaptureError>(created).message.find("--write") != std::string::npos);
}

TEST_CASE("a saver with no packets leaves an empty file and says it saved none") {
	const std::filesystem::path out = tempPath("wirewatch_saver_empty_test.pcap");
	{
		const auto created = wirewatch::PcapSaver::create(out);
		REQUIRE(std::holds_alternative<wirewatch::PcapSaver>(created));
		CHECK(std::get<wirewatch::PcapSaver>(created).summary().starts_with("saved 0 packets"));
	}
	CHECK(std::filesystem::exists(out));
	std::filesystem::remove(out);
}

#include <filesystem>
#include <string_view>
#include <variant>
#include <vector>

#include <doctest/doctest.h>

#include "options.hxx"

using wirewatch::ParseResult;
using wirewatch::SensorOptions;
using wirewatch::UsageError;

namespace {

	ParseResult parse(const std::vector<std::string_view> &args) {
		return wirewatch::parseOptions(args);
	}

	const SensorOptions &options(const ParseResult &result) {
		REQUIRE(std::holds_alternative<SensorOptions>(result));
		return std::get<SensorOptions>(result);
	}

	bool isUsageError(const ParseResult &result) {
		return std::holds_alternative<UsageError>(result);
	}

} // namespace

TEST_CASE("defaults: one-second stats and every packet record") {
	const ParseResult result = parse({"--read", "capture.pcap"});
	CHECK(options(result).statsIntervalSeconds == wirewatch::DEFAULT_STATS_INTERVAL_SECONDS);
	CHECK(options(result).sampleEvery == 1);
	CHECK(std::holds_alternative<wirewatch::ReplaySource>(options(result).source));
}

TEST_CASE("--sample takes a whole number from 1 to the maximum") {
	CHECK(options(parse({"--interface", "lo", "--sample", "10"})).sampleEvery == 10);
	CHECK(options(parse({"--sample", "1", "--interface", "lo"})).sampleEvery == 1);
	CHECK(options(parse({"--interface", "lo", "--sample", "1000000"})).sampleEvery == wirewatch::MAX_SAMPLE_EVERY);
}

TEST_CASE("--sample rejects anything but a whole number in range") {
	for (const std::string_view bad : {"0", "1000001", "99999999999", "-1", "+2", "2.0", "ten", "1e3"}) {
		CAPTURE(bad);
		CHECK(isUsageError(parse({"--interface", "lo", "--sample", bad})));
	}
	CHECK(isUsageError(parse({"--interface", "lo", "--sample"})));
	CHECK(isUsageError(parse({"--interface", "lo", "--sample", "2", "--sample", "3"})));
}

TEST_CASE("exactly one source is required") {
	CHECK(isUsageError(parse({})));
	CHECK(isUsageError(parse({"--interface", "lo", "--read", "capture.pcap"})));
	CHECK(isUsageError(parse({"--interface", "lo", "--interface", "eth0"})));
}

TEST_CASE("--stats-interval keeps its range check") {
	CHECK(options(parse({"--read", "a.pcap", "--stats-interval", "0.5"})).statsIntervalSeconds == 0.5);
	CHECK(isUsageError(parse({"--read", "a.pcap", "--stats-interval", "0.01"})));
	CHECK(isUsageError(parse({"--read", "a.pcap", "--stats-interval", "nan"})));
}

TEST_CASE("--realtime is off by default and takes no value") {
	CHECK_FALSE(options(parse({"--read", "a.pcap"})).realtime);
	CHECK(options(parse({"--read", "a.pcap", "--realtime"})).realtime);
	CHECK(options(parse({"--realtime", "--read", "a.pcap", "--sample", "2"})).realtime);
}

TEST_CASE("--realtime needs --read and is given once") {
	CHECK(isUsageError(parse({"--interface", "lo", "--realtime"})));
	CHECK(isUsageError(parse({"--read", "a.pcap", "--realtime", "--realtime"})));
	CHECK(isUsageError(parse({"--realtime"})));
}

TEST_CASE("help and unknown flags") {
	CHECK(std::holds_alternative<wirewatch::HelpRequested>(parse({"--help"})));
	CHECK(isUsageError(parse({"--interface", "lo", "--bogus", "x"})));
}

TEST_CASE("--filter is empty by default and passes its expression through") {
	CHECK(options(parse({"--read", "a.pcap"})).filter.empty());
	CHECK(options(parse({"--interface", "lo", "--filter", "tcp port 443"})).filter == "tcp port 443");
	CHECK(options(parse({"--filter", "udp", "--read", "a.pcap"})).filter == "udp");
	CHECK(isUsageError(parse({"--read", "a.pcap", "--filter", "tcp", "--filter", "udp"})));
	CHECK(isUsageError(parse({"--read", "a.pcap", "--filter"})));
}

TEST_CASE("--write takes a .pcap path that is not the file being read") {
	CHECK_FALSE(options(parse({"--read", "a.pcap"})).writePath.has_value());
	CHECK(options(parse({"--interface", "lo", "--write", "out.pcap"})).writePath == std::filesystem::path{"out.pcap"});
	CHECK(options(parse({"--read", "a.pcap", "--write", "b.pcap"})).writePath == std::filesystem::path{"b.pcap"});
	CHECK(isUsageError(parse({"--interface", "lo", "--write", "out.pcapng"})));
	CHECK(isUsageError(parse({"--interface", "lo", "--write", "out"})));
	CHECK(isUsageError(parse({"--read", "a.pcap", "--write", "./a.pcap"})));
	CHECK(isUsageError(parse({"--interface", "lo", "--write", "a.pcap", "--write", "b.pcap"})));
}

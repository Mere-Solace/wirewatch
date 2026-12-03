#include <optional>
#include <set>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>

#include <stats.hxx>

using wirewatch::DropCounters;
using wirewatch::StatsCounter;
using wirewatch::StatsRecord;

namespace {

	constexpr double START = 1764547200.0;

	// Every field distinct and non-default, so a dropped or swapped field fails the round trip.
	StatsRecord fullRecord() {
		return StatsRecord{
			.ts = 1764547201.25,
			.intervalSeconds = 1.5,
			.packets = 11,
			.bytes = 22000,
			.dropsKernel = 33,
			.dropsInterface = 44,
			.dropsOutput = 77,
			.decodeErrors = 55,
			.sampledOut = 66,
		};
	}

	std::vector<StatsRecord> drain(StatsCounter &counter, const double nowTs, const DropCounters &drops = {}) {
		std::vector<StatsRecord> records;
		while (const std::optional<StatsRecord> record = counter.rollover(nowTs, drops)) {
			records.push_back(*record);
		}
		return records;
	}

} // namespace

TEST_CASE("a stats record survives a round trip through JSON text") {
	const StatsRecord original = fullRecord();
	const auto back = nlohmann::json::parse(nlohmann::json(original).dump()).get<StatsRecord>();
	CHECK(back == original);
}

TEST_CASE("a stats record has exactly the schema's keys") {
	const nlohmann::json json = fullRecord();
	std::set<std::string> keys;
	for (const auto &[key, value] : json.items()) {
		keys.insert(key);
	}
	const std::set<std::string> schemaKeys{"type", "v", "ts", "interval_seconds", "packets", "bytes", "drops_kernel",
		"drops_interface", "drops_output", "decode_errors", "sampled_out"};
	CHECK(keys == schemaKeys);
	CHECK(json.at("type") == "stats");
	CHECK(json.at("v") == 1);
}

TEST_CASE("a stats record of another type or version is rejected") {
	nlohmann::json json = fullRecord();
	SUBCASE("type") {
		json["type"] = "flow";
	}
	SUBCASE("version") {
		json["v"] = 2;
	}
	CHECK_THROWS_AS(json.get<StatsRecord>(), nlohmann::json::exception);
}

TEST_CASE("the first rollover starts the first interval and writes nothing") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START).empty());
	CHECK(drain(counter, START + 0.999).empty());
}

TEST_CASE("counts belong to the interval they arrived in, not a running total") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START).empty());
	counter.onPacket(100);
	counter.onPacket(60);
	counter.onDecodeError();

	const std::vector<StatsRecord> first = drain(counter, START + 1.0);
	REQUIRE(first.size() == 1);
	CHECK(first[0].ts == START + 1.0);
	CHECK(first[0].intervalSeconds == 1.0);
	CHECK(first[0].packets == 2);
	CHECK(first[0].bytes == 160);
	CHECK(first[0].decodeErrors == 1);

	counter.onPacket(40);
	const std::vector<StatsRecord> second = drain(counter, START + 2.5);
	REQUIRE(second.size() == 1);
	CHECK(second[0].ts == START + 2.0);
	CHECK(second[0].packets == 1);
	CHECK(second[0].bytes == 40);
	CHECK(second[0].decodeErrors == 0);
}

TEST_CASE("an interval with no packets still writes a record") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START).empty());
	counter.onPacket(100);

	const std::vector<StatsRecord> records = drain(counter, START + 3.2);
	REQUIRE(records.size() == 3);
	CHECK(records[0].packets == 1);
	CHECK(records[1].packets == 0);
	CHECK(records[1].ts == START + 2.0);
	CHECK(records[2].packets == 0);
	CHECK(records[2].ts == START + 3.0);
}

TEST_CASE("interval ends do not drift over many intervals") {
	StatsCounter counter{0.1};
	CHECK(drain(counter, START).empty());
	const std::vector<StatsRecord> records = drain(counter, START + 1000.05);
	REQUIRE_FALSE(records.empty());
	CHECK(records.back().ts == doctest::Approx(START + 1000.0).epsilon(1e-12));
}

TEST_CASE("drops are the increase in the library's totals, and a restart counts from zero") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START, {.kernel = 100, .byInterface = 7}).empty());

	std::vector<StatsRecord> records = drain(counter, START + 1.0, {.kernel = 130, .byInterface = 9});
	REQUIRE(records.size() == 1);
	CHECK(records[0].dropsKernel == 30);
	CHECK(records[0].dropsInterface == 2);

	// a reading within the interval is held for the record that closes it
	CHECK(drain(counter, START + 1.5, {.kernel = 135, .byInterface = 9}).empty());
	records = drain(counter, START + 2.0, {.kernel = 4, .byInterface = 0});
	REQUIRE(records.size() == 1);
	CHECK(records[0].dropsKernel == 9); // 5 before the restart, 4 after
	CHECK(records[0].dropsInterface == 0);
}

TEST_CASE("output drops are the increase in the writer's total") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START, {.output = 5}).empty());
	std::vector<StatsRecord> records = drain(counter, START + 1.0, {.output = 12});
	REQUIRE(records.size() == 1);
	CHECK(records[0].dropsOutput == 7);
	records = drain(counter, START + 2.0, {.output = 12});
	REQUIRE(records.size() == 1);
	CHECK(records[0].dropsOutput == 0);
}

TEST_CASE("a long time jump writes one record for the empty span instead of one per interval") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START).empty());
	counter.onPacket(100);

	const double jump = 86400.0 * 365.0;
	const std::vector<StatsRecord> records = drain(counter, START + jump + 0.5);
	REQUIRE(records.size() == 2);
	CHECK(records[0].packets == 1);
	CHECK(records[0].intervalSeconds == 1.0);
	CHECK(records[1].packets == 0);
	CHECK(records[1].intervalSeconds == jump - 1.0);
	CHECK(records[1].ts == START + jump);
}

TEST_CASE("a short gap still writes one record per interval") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START).empty());
	const auto gap = static_cast<std::size_t>(StatsCounter::MAX_EMPTY_INTERVALS);
	CHECK(drain(counter, START + StatsCounter::MAX_EMPTY_INTERVALS + 0.5).size() == gap);
}

TEST_CASE("time going backward writes nothing and loses no counts") {
	StatsCounter counter{1.0};
	CHECK(drain(counter, START).empty());
	counter.onPacket(100);
	CHECK(drain(counter, START - 50.0).empty());

	const std::vector<StatsRecord> records = drain(counter, START + 1.0);
	REQUIRE(records.size() == 1);
	CHECK(records[0].packets == 1);
}

TEST_CASE("finish closes the interval in progress once") {
	StatsCounter counter{2.0};
	CHECK_FALSE(counter.finish().has_value());

	CHECK(drain(counter, START).empty());
	counter.onPacket(100);
	const std::optional<StatsRecord> last = counter.finish();
	REQUIRE(last.has_value());
	CHECK(last->packets == 1);
	CHECK(last->ts == START + 2.0);
	CHECK(last->intervalSeconds == 2.0);
	CHECK_FALSE(counter.finish().has_value());
}

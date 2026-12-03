#pragma once

#include <cstdint>
#include <optional>

#include <nlohmann/json_fwd.hpp>

namespace wirewatch {

	// The wire "stats" record, schemas/wire/stats.schema.json. Counts cover one interval, not the whole run.
	// JSON keys are snake_case versions of the member names.
	struct StatsRecord {
		double ts{}; // end of the interval, epoch seconds
		double intervalSeconds{};
		std::uint64_t packets{};
		std::uint64_t bytes{}; // sum of frame lengths
		std::uint64_t dropsKernel{};
		std::uint64_t dropsInterface{}; // 0 where the platform does not report it
		std::uint64_t dropsOutput{}; // records dropped because the reader of the sensor's output fell behind
		std::uint64_t decodeErrors{};
		std::uint64_t sampledOut{};

		bool operator==(const StatsRecord &) const = default;
	};

	void to_json(nlohmann::json &json, const StatsRecord &record);

	// Throws nlohmann::json::exception on a missing key, a wrong type, or a "type" or "v" other than stats and 1.
	void from_json(const nlohmann::json &json, StatsRecord &record);

	// Running drop totals since the capture started: kernel and byInterface as the capture library reports them,
	// output as the record writer counts them.
	struct DropCounters {
		std::uint64_t kernel{};
		std::uint64_t byInterface{};
		std::uint64_t output{};
	};

	// Counts packets into fixed intervals and closes each one into a StatsRecord. Time comes only from the
	// caller, so replay is deterministic. Not thread-safe.
	class StatsCounter {
	public:
		// More empty intervals than this in a row are written as one record spanning them all, so a time jump in
		// the input cannot flood the output. Starting guess.
		static constexpr double MAX_EMPTY_INTERVALS = 60;

		// intervalSeconds must be positive.
		explicit StatsCounter(double intervalSeconds);

		void onPacket(std::uint32_t frameLen);
		void onDecodeError();
		void onSampledOut();

		// The first call starts the first interval at nowTs and returns nothing. Later calls return the oldest
		// interval that ended at or before nowTs, or nothing; call until it returns nothing. drops are the
		// capture library's running totals; the first record returned after a reading carries the increase since
		// the previous reading, or the whole reading if the totals went down (the capture was restarted). A nowTs
		// earlier than the current interval returns nothing.
		[[nodiscard]] std::optional<StatsRecord> rollover(double nowTs, const DropCounters &drops);

		// Closes the current interval as a full one, whatever the time. Nothing before the first rollover() or
		// after a previous finish().
		[[nodiscard]] std::optional<StatsRecord> finish();

	private:
		[[nodiscard]] double boundary(double intervalIndex) const;
		[[nodiscard]] bool empty() const;
		[[nodiscard]] StatsRecord close(double intervals);

		double intervalSeconds_;
		std::optional<double> originTs_; // start of the first interval
		double closedIntervals_{}; // a whole number; double so a hostile timestamp cannot overflow it
		DropCounters lastDrops_;
		DropCounters pendingDrops_; // increase not yet written
		StatsRecord current_;
	};

} // namespace wirewatch

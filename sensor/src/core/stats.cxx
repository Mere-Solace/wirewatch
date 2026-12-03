#include "stats.hxx"

#include <cmath>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace wirewatch {

	namespace {

		constexpr std::string_view RECORD_TYPE = "stats";
		constexpr int RECORD_VERSION = 1;

		// A total that went down means the capture restarted and counts from zero again.
		constexpr std::uint64_t increase(const std::uint64_t previous, const std::uint64_t now) {
			return now >= previous ? now - previous : now;
		}

	} // namespace

	void to_json(nlohmann::json &json, const StatsRecord &record) {
		json = {
			{"type", RECORD_TYPE},
			{"v", RECORD_VERSION},
			{"ts", record.ts},
			{"interval_seconds", record.intervalSeconds},
			{"packets", record.packets},
			{"bytes", record.bytes},
			{"drops_kernel", record.dropsKernel},
			{"drops_interface", record.dropsInterface},
			{"drops_output", record.dropsOutput},
			{"decode_errors", record.decodeErrors},
			{"sampled_out", record.sampledOut},
		};
	}

	// Python is the only reader in the app; this exists so the round-trip test can check every field survives.
	void from_json(const nlohmann::json &json, StatsRecord &record) {
		if (json.at("type").get<std::string>() != RECORD_TYPE || json.at("v").get<int>() != RECORD_VERSION) {
			throw nlohmann::json::other_error::create(501, "not a stats record version 1: check \"type\" and \"v\"", &json);
		}
		json.at("ts").get_to(record.ts);
		json.at("interval_seconds").get_to(record.intervalSeconds);
		json.at("packets").get_to(record.packets);
		json.at("bytes").get_to(record.bytes);
		json.at("drops_kernel").get_to(record.dropsKernel);
		json.at("drops_interface").get_to(record.dropsInterface);
		json.at("drops_output").get_to(record.dropsOutput);
		json.at("decode_errors").get_to(record.decodeErrors);
		json.at("sampled_out").get_to(record.sampledOut);
	}

	StatsCounter::StatsCounter(const double intervalSeconds) : intervalSeconds_{intervalSeconds} {}

	void StatsCounter::onPacket(const std::uint32_t frameLen) {
		++current_.packets;
		current_.bytes += frameLen;
	}

	void StatsCounter::onDecodeError() {
		++current_.decodeErrors;
	}

	void StatsCounter::onSampledOut() {
		++current_.sampledOut;
	}

	std::optional<StatsRecord> StatsCounter::rollover(const double nowTs, const DropCounters &drops) {
		if (!originTs_) {
			originTs_ = nowTs;
			lastDrops_ = drops;
			return std::nullopt;
		}
		pendingDrops_.kernel += increase(lastDrops_.kernel, drops.kernel);
		pendingDrops_.byInterface += increase(lastDrops_.byInterface, drops.byInterface);
		pendingDrops_.output += increase(lastDrops_.output, drops.output);
		lastDrops_ = drops;

		// Index of the interval nowTs falls in, counted from the first; anything at or below closedIntervals_ is
		// still the current interval.
		const double nowIndex = std::floor((nowTs - *originTs_) / intervalSeconds_);
		const double ended = nowIndex - closedIntervals_;
		if (!(ended >= 1)) {
			return std::nullopt;
		}
		// After a time jump, the empty intervals collapse into one record; the current one still closes alone so its
		// counts keep their own timestamp.
		if (ended > MAX_EMPTY_INTERVALS && empty()) {
			return close(ended);
		}
		return close(1);
	}

	std::optional<StatsRecord> StatsCounter::finish() {
		if (!originTs_) {
			return std::nullopt;
		}
		StatsRecord record = close(1);
		originTs_.reset();
		closedIntervals_ = 0;
		return record;
	}

	double StatsCounter::boundary(const double intervalIndex) const {
		return *originTs_ + intervalIndex * intervalSeconds_;
	}

	bool StatsCounter::empty() const {
		return current_.packets == 0 && current_.decodeErrors == 0 && current_.sampledOut == 0
			&& pendingDrops_.kernel == 0 && pendingDrops_.byInterface == 0 && pendingDrops_.output == 0;
	}

	StatsRecord StatsCounter::close(const double intervals) {
		StatsRecord record = current_;
		closedIntervals_ += intervals;
		record.ts = boundary(closedIntervals_);
		record.intervalSeconds = intervals * intervalSeconds_;
		record.dropsKernel = pendingDrops_.kernel;
		record.dropsInterface = pendingDrops_.byInterface;
		record.dropsOutput = pendingDrops_.output;
		current_ = {};
		pendingDrops_ = {};
		return record;
	}

} // namespace wirewatch

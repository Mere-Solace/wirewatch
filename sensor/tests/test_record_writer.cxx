#include <cstddef>
#include <ostream>
#include <sstream>
#include <string>
#include <vector>

#include <doctest/doctest.h>

#include <record_writer.hxx>

#include "gated_stream.hxx"

using wirewatch::RecordWriter;
using wirewatch::WhenFull;

namespace {

	constexpr std::size_t CAPACITY = 4;

	std::vector<std::string> splitLines(const std::string &text) {
		std::vector<std::string> result;
		std::istringstream in{text};
		for (std::string line; std::getline(in, line);) {
			result.push_back(line);
		}
		return result;
	}

	// Pushes one line and waits until the writer thread has taken it and is stuck writing it, so the queue is
	// empty and nothing more leaves it until the gate opens.
	void blockWriter(RecordWriter &writer, gated::GatedBuffer &buffer) {
		REQUIRE(writer.push("first"));
		buffer.waitUntilBlocked();
	}

} // namespace

TEST_CASE("lines come out in the order they were pushed, each ending in a newline") {
	std::ostringstream out;
	RecordWriter writer{out, WhenFull::Drop};
	CHECK(writer.push("a"));
	CHECK(writer.push("b"));
	CHECK(writer.pushReserved("c"));
	writer.stop();
	CHECK(out.str() == "a\nb\nc\n");
	CHECK(writer.dropped() == 0);
}

TEST_CASE("with Drop, a reader that stops reading makes pushes fail and count, without blocking") {
	gated::GatedBuffer buffer;
	std::ostream out{&buffer};
	RecordWriter writer{out, WhenFull::Drop, CAPACITY};
	blockWriter(writer, buffer);

	for (std::size_t i = 0; i < CAPACITY; ++i) {
		CHECK(writer.push("queued"));
	}
	CHECK_FALSE(writer.push("lost"));
	CHECK_FALSE(writer.push("lost"));
	CHECK(writer.dropped() == 2);

	buffer.open();
	writer.stop();
	const std::vector<std::string> written = splitLines(buffer.str());
	CHECK(written.size() == 1 + CAPACITY);
	CHECK(written.front() == "first");
}

TEST_CASE("the reserve takes lines after the ordinary capacity is full") {
	gated::GatedBuffer buffer;
	std::ostream out{&buffer};
	RecordWriter writer{out, WhenFull::Drop, CAPACITY};
	blockWriter(writer, buffer);

	for (std::size_t i = 0; i < CAPACITY; ++i) {
		CHECK(writer.push("queued"));
	}
	CHECK_FALSE(writer.push("lost"));
	CHECK(writer.pushReserved("stats"));
	CHECK(writer.dropped() == 1);

	buffer.open();
	writer.stop();
	CHECK(splitLines(buffer.str()).back() == "stats");
}

TEST_CASE("stop writes everything queued, and later pushes are dropped") {
	std::ostringstream out;
	RecordWriter writer{out, WhenFull::Wait, CAPACITY};
	for (std::size_t i = 0; i < CAPACITY * 3; ++i) {
		CHECK(writer.push(std::to_string(i))); // Wait: a full queue waits for the writer instead of dropping
	}
	writer.stop();
	CHECK(splitLines(out.str()).size() == CAPACITY * 3);
	CHECK_FALSE(writer.push("late"));
	CHECK(writer.dropped() == 1);
	writer.stop(); // a second stop is harmless
}

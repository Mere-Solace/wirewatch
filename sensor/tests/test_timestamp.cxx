#include <ctime>

#include <doctest/doctest.h>

#include <timestamp.hxx>

TEST_CASE("a capture time converts to epoch seconds") {
	CHECK(wirewatch::epochSeconds(timespec{1800000000, 250000000}) == doctest::Approx(1800000000.25));
	static_assert(wirewatch::epochSeconds(timespec{2, 500000000}) == 2.5);
}

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <doctest/doctest.h>

#include <dns.hxx>
#include <dns_decode.hxx>
#include <dns_tracker.hxx>

using wirewatch::DnsMessage;
using wirewatch::DnsRecord;
using wirewatch::DnsTracker;

namespace {

	constexpr double T0 = 1800000000.0;
	constexpr double TIMEOUT = DnsTracker::QUERY_TIMEOUT_SECONDS;

	DnsMessage query(double ts, std::uint16_t txid = 0x1234) {
		DnsMessage message;
		message.ts = ts;
		message.srcIp = "192.168.1.20";
		message.dstIp = "192.168.1.1";
		message.srcPort = 50000;
		message.dstPort = 53;
		message.txid = txid;
		message.qname = "www.example.com";
		message.qtype = "A";
		message.rcode = "NOERROR";
		return message;
	}

	DnsMessage responseTo(const DnsMessage &asked, double ts) {
		DnsMessage message = asked;
		message.ts = ts;
		std::swap(message.srcIp, message.dstIp);
		std::swap(message.srcPort, message.dstPort);
		message.isResponse = true;
		message.answers = {"93.184.216.34"};
		return message;
	}

} // namespace

TEST_CASE("a response completes its query") {
	DnsTracker tracker;
	const DnsMessage asked = query(T0);
	CHECK_FALSE(tracker.update(asked).has_value());

	const std::optional<DnsRecord> record = tracker.update(responseTo(asked, T0 + 0.02));
	REQUIRE(record.has_value());
	CHECK(record->ts == T0);
	CHECK(record->clientIp == "192.168.1.20");
	CHECK(record->serverIp == "192.168.1.1");
	CHECK(record->txid == 0x1234);
	CHECK(record->qname == "www.example.com");
	CHECK(record->qtype == "A");
	CHECK(record->rcode == "NOERROR");
	CHECK(record->answers == std::vector<std::string>{"93.184.216.34"});
	REQUIRE(record->responseMs.has_value());
	CHECK(*record->responseMs == doctest::Approx(20.0));
	CHECK(tracker.pendingCount() == 0);
}

TEST_CASE("a response that does not match a held query is ignored") {
	DnsTracker tracker;
	const DnsMessage asked = query(T0);
	(void)tracker.update(asked);
	DnsMessage response = responseTo(asked, T0 + 0.01);

	SUBCASE("other txid") {
		response.txid = 0x9999;
	}
	SUBCASE("other client port") {
		response.dstPort = 50001;
	}
	SUBCASE("other server") {
		response.srcIp = "8.8.8.8";
	}
	SUBCASE("other name") {
		response.qname = "evil.example";
	}
	SUBCASE("other type") {
		response.qtype = "AAAA";
	}
	CHECK_FALSE(tracker.update(response).has_value());
	CHECK(tracker.pendingCount() == 1);
}

TEST_CASE("a response with no query is ignored") {
	DnsTracker tracker;
	CHECK_FALSE(tracker.update(responseTo(query(T0), T0 + 0.01)).has_value());
	CHECK(tracker.pendingCount() == 0);
}

TEST_CASE("an unanswered query expires after the timeout as an unanswered record") {
	DnsTracker tracker;
	(void)tracker.update(query(T0));
	CHECK(tracker.expire(T0 + TIMEOUT - 0.001).empty());

	const std::vector<DnsRecord> expired = tracker.expire(T0 + TIMEOUT);
	REQUIRE(expired.size() == 1);
	CHECK(expired[0].ts == T0);
	CHECK_FALSE(expired[0].rcode.has_value());
	CHECK_FALSE(expired[0].responseMs.has_value());
	CHECK(expired[0].answers.empty());
	CHECK(tracker.pendingCount() == 0);
}

TEST_CASE("expired queries come back oldest first, and answered ones never expire") {
	DnsTracker tracker;
	const DnsMessage answered = query(T0, 1);
	(void)tracker.update(answered);
	(void)tracker.update(query(T0 + 1, 2));
	(void)tracker.update(query(T0 + 2, 3));
	(void)tracker.update(responseTo(answered, T0 + 0.5));

	const std::vector<DnsRecord> expired = tracker.expire(T0 + 10);
	REQUIRE(expired.size() == 2);
	CHECK(expired[0].txid == 2);
	CHECK(expired[1].txid == 3);
}

TEST_CASE("a retransmitted query keeps the first query's time") {
	DnsTracker tracker;
	const DnsMessage first = query(T0);
	(void)tracker.update(first);
	(void)tracker.update(query(T0 + 1));
	const std::optional<DnsRecord> record = tracker.update(responseTo(first, T0 + 1.5));
	REQUIRE(record.has_value());
	CHECK(record->ts == T0);
	CHECK(*record->responseMs == doctest::Approx(1500.0));
}

TEST_CASE("a query asked again after its answer expires on its own schedule") {
	DnsTracker tracker;
	const DnsMessage first = query(T0);
	(void)tracker.update(first);
	(void)tracker.update(responseTo(first, T0 + 0.1));
	(void)tracker.update(query(T0 + 2));

	CHECK(tracker.expire(T0 + TIMEOUT).empty());
	const std::vector<DnsRecord> expired = tracker.expire(T0 + 2 + TIMEOUT);
	REQUIRE(expired.size() == 1);
	CHECK(expired[0].ts == T0 + 2);
}

TEST_CASE("a response timestamped before its query reports zero, not a negative time") {
	DnsTracker tracker;
	const DnsMessage asked = query(T0);
	(void)tracker.update(asked);
	CHECK(*tracker.update(responseTo(asked, T0 - 0.5))->responseMs == 0.0);
}

TEST_CASE("the pending table is capped") {
	DnsTracker tracker;
	for (std::size_t i = 0; i <= DnsTracker::MAX_PENDING_QUERIES; ++i) {
		DnsMessage message = query(T0, static_cast<std::uint16_t>(i));
		message.srcPort = static_cast<std::uint16_t>(1024 + i / 65536);
		(void)tracker.update(message);
	}
	CHECK(tracker.pendingCount() == DnsTracker::MAX_PENDING_QUERIES);
	(void)tracker.expire(T0 + TIMEOUT);
	CHECK(tracker.pendingCount() == 0);
	(void)tracker.update(query(T0 + TIMEOUT));
	CHECK(tracker.pendingCount() == 1);
}

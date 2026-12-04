"""ConversationTracker: names from DNS, which end is the device, summing flows, and when results are returned."""

import pytest
from builders import make_arp, make_dns, make_flow, make_packet, make_stats  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis import conversations
from wirewatch.analysis import names as names_module
from wirewatch.analysis.conversations import MAX_FLOW_IDS, MAX_PORTS, ConversationTracker
from wirewatch.records import Conversation, WireRecord


@pytest.fixture
def no_throttle(monkeypatch: pytest.MonkeyPatch) -> None:
	"""Return results after every flow, for tests about totals rather than timing."""
	monkeypatch.setattr(conversations, "EMIT_INTERVAL_SECONDS", 0.0)


def final(records: list[WireRecord]) -> list[Conversation]:
	"""The last non-empty result from one tracker fed the records in order, or [] when there was none."""
	tracker = ConversationTracker()
	results = [tracker.process(record) for record in records]
	for result in reversed(results):
		if result:
			return result
	return []


def names(result: list[Conversation]) -> list[str]:
	return [conversation["name"] for conversation in result]


# ---- naming ----


def test_dns_answer_names_the_remote_end() -> None:
	flow = make_flow()
	assert final([make_dns(), flow]) == [
		{
			"type": "conversation",
			"v": 1,
			"device": "192.168.1.20",
			"maker": "",
			"name": "www.google.com",
			"proto": "tcp",
			"bytes": flow["orig_bytes"] + flow["resp_bytes"],
			"packets": flow["orig_packets"] + flow["resp_packets"],
			"category": "web",
			"reason": "HTTPS to www.google.com, 49 KB over 2 seconds.",
			"flow_ids": [flow["flow_id"]],
			"ports": [443],
		}
	]


def test_remote_ip_is_the_name_without_dns() -> None:
	assert names(final([make_flow()])) == ["142.250.80.46"]


def test_cname_answers_are_skipped() -> None:
	dns = make_dns(answers=["www3.l.google.com", "142.250.80.46"])
	assert names(final([dns, make_flow()])) == ["www.google.com"]


def test_unanswered_dns_names_nothing() -> None:
	dns = make_dns(rcode=None, answers=[], response_ms=None)
	assert names(final([dns, make_flow()])) == ["142.250.80.46"]


def test_ipv6_addresses_match_in_any_text_form() -> None:
	dns = make_dns(qtype="AAAA", answers=["2607:f8b0:4004:0c00:0000:0000:0000:0064"])
	flow = make_flow(src_ip="2600:1700:abcd::20", dst_ip="2607:f8b0:4004:c00::64")
	assert names(final([dns, flow])) == ["www.google.com"]


# ---- which end is the device ----


@pytest.mark.parametrize(
	("src_ip", "dst_ip", "device", "name"),
	[
		pytest.param("192.168.1.20", "142.250.80.46", "192.168.1.20", "142.250.80.46", id="outbound"),
		pytest.param("142.250.80.46", "192.168.1.20", "192.168.1.20", "142.250.80.46", id="inbound"),
		pytest.param("192.168.1.20", "192.168.1.1", "192.168.1.20", "192.168.1.1", id="lan-originator"),
		pytest.param(
			"2600:1700:abcd::20", "2607:f8b0:4004:c00::64", "2600:1700:abcd::20", "2607:f8b0:4004:c00::64",
			id="global-ipv6-originator",
		),
	],
)
def test_device_end(src_ip: str, dst_ip: str, device: str, name: str) -> None:
	(conversation,) = final([make_flow(src_ip=src_ip, dst_ip=dst_ip)])
	assert (conversation["device"], conversation["name"]) == (device, name)


def test_inbound_remote_end_is_named_by_dns() -> None:
	(conversation,) = final([make_dns(), make_flow(src_ip="142.250.80.46", dst_ip="192.168.1.20")])
	assert (conversation["device"], conversation["name"]) == ("192.168.1.20", "www.google.com")


@pytest.mark.parametrize(
	("src_ip", "dst_ip"),
	[
		pytest.param("0.0.0.0", "255.255.255.255", id="dhcp-discover"),
		pytest.param("192.168.1.20", "224.0.0.251", id="ipv4-multicast"),
		pytest.param("fe80::1", "ff02::fb", id="ipv6-multicast"),
	],
)
def test_non_unicast_flows_are_skipped(src_ip: str, dst_ip: str) -> None:
	assert final([make_flow(src_ip=src_ip, dst_ip=dst_ip, proto="udp")]) == []


# ---- totals ----


@pytest.mark.usefixtures("no_throttle")
def test_flows_in_one_conversation_are_summed() -> None:
	first = make_flow(src_port=50000, orig_bytes=100, resp_bytes=900, orig_packets=2, resp_packets=3)
	second = make_flow(src_port=50001, orig_bytes=200, resp_bytes=800, orig_packets=4, resp_packets=5)
	(conversation,) = final([make_dns(), first, second])
	assert (conversation["bytes"], conversation["packets"]) == (2000, 14)


@pytest.mark.usefixtures("no_throttle")
def test_each_proto_is_its_own_conversation() -> None:
	result = final([make_flow(proto="tcp"), make_flow(proto="udp", src_port=50000, dst_port=443)])
	assert sorted(conversation["proto"] for conversation in result) == ["tcp", "udp"]


@pytest.mark.usefixtures("no_throttle")
def test_active_conversations_come_before_larger_quiet_ones(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(conversations, "TOP_CONVERSATIONS", 2)
	quiet_end = make_flow()["ts_end"]
	active_end = quiet_end + conversations.ACTIVE_SECONDS + 1
	flows: list[WireRecord] = [
		make_flow(dst_ip="203.0.113.1", orig_bytes=9_000, resp_bytes=0),
		make_flow(dst_ip="203.0.113.2", orig_bytes=8_000, resp_bytes=0),
		make_flow(dst_ip="203.0.113.3", orig_bytes=10, resp_bytes=0, ts=active_end - 1, ts_end=active_end),
	]
	assert names(final(flows)) == ["203.0.113.1", "203.0.113.3"]


@pytest.mark.usefixtures("no_throttle")
def test_sorted_by_bytes_and_capped(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(conversations, "TOP_CONVERSATIONS", 2)
	flows: list[WireRecord] = [
		make_flow(dst_ip="203.0.113.1", orig_bytes=10, resp_bytes=0),
		make_flow(dst_ip="203.0.113.3", orig_bytes=30, resp_bytes=0),
		make_flow(dst_ip="203.0.113.2", orig_bytes=20, resp_bytes=0),
	]
	assert names(final(flows)) == ["203.0.113.3", "203.0.113.2"]


@pytest.mark.usefixtures("no_throttle")
def test_oldest_name_is_dropped_when_names_are_full(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(names_module, "MAX_NAMES", 1)
	records: list[WireRecord] = [
		make_dns(qname="a.example", answers=["203.0.113.1"]),
		make_dns(qname="b.example", answers=["203.0.113.2"]),
		make_flow(dst_ip="203.0.113.1"),
		make_flow(dst_ip="203.0.113.2"),
	]
	assert sorted(names(final(records))) == ["203.0.113.1", "b.example"]


@pytest.mark.usefixtures("no_throttle")
def test_refreshed_name_counts_as_newest(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(names_module, "MAX_NAMES", 2)
	records: list[WireRecord] = [
		make_dns(qname="a.example", answers=["203.0.113.1"]),
		make_dns(qname="b.example", answers=["203.0.113.2"]),
		make_dns(qname="a.example", answers=["203.0.113.1"]),
		make_dns(qname="c.example", answers=["203.0.113.3"]),
		make_flow(dst_ip="203.0.113.1"),
		make_flow(dst_ip="203.0.113.2"),
		make_flow(dst_ip="203.0.113.3"),
	]
	assert sorted(names(final(records))) == ["203.0.113.2", "a.example", "c.example"]


@pytest.mark.usefixtures("no_throttle")
def test_later_answer_renames_the_address() -> None:
	records: list[WireRecord] = [
		make_dns(qname="a.example", answers=["203.0.113.1"]),
		make_flow(dst_ip="203.0.113.1"),
		make_dns(qname="b.example", answers=["203.0.113.1"]),
		make_flow(dst_ip="203.0.113.1"),
	]
	assert sorted(names(final(records))) == ["a.example", "b.example"]


@pytest.mark.usefixtures("no_throttle")
def test_least_recently_updated_conversation_is_dropped_when_full(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(conversations, "MAX_CONVERSATIONS", 2)
	flows: list[WireRecord] = [
		make_flow(dst_ip="203.0.113.1", orig_bytes=100, resp_bytes=0),
		make_flow(dst_ip="203.0.113.2", orig_bytes=5000, resp_bytes=0),
		make_flow(dst_ip="203.0.113.1", orig_bytes=100, resp_bytes=0),
		make_flow(dst_ip="203.0.113.3", orig_bytes=10, resp_bytes=0),
	]
	# .2 has the most bytes but was updated longest ago
	assert names(final(flows)) == ["203.0.113.1", "203.0.113.3"]


@pytest.mark.usefixtures("no_throttle")
def test_new_conversations_are_kept_when_full(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(conversations, "MAX_CONVERSATIONS", 2)
	flows: list[WireRecord] = [
		make_flow(dst_ip="203.0.113.1", orig_bytes=5000, resp_bytes=0),
		make_flow(dst_ip="203.0.113.2", orig_bytes=5000, resp_bytes=0),
		make_flow(dst_ip="203.0.113.3", orig_bytes=10, resp_bytes=0),
		make_flow(dst_ip="203.0.113.4", orig_bytes=10, resp_bytes=0),
	]
	assert sorted(names(final(flows))) == ["203.0.113.3", "203.0.113.4"]


# ---- when results are returned ----


def test_dns_alone_returns_nothing() -> None:
	assert ConversationTracker().process(make_dns()) == []


def test_returns_at_most_once_per_second() -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.process(make_flow(ts_end=100.5)) == []
	(conversation,) = tracker.process(make_flow(ts_end=101.0))
	flow = make_flow()
	assert conversation["bytes"] == 3 * (flow["orig_bytes"] + flow["resp_bytes"])


def test_unchanged_totals_are_not_returned_again() -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.process(make_dns(ts=105.0)) == []


def test_waiting_change_is_returned_by_a_later_record() -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.process(make_flow(ts_end=100.5)) == []
	assert tracker.process(make_dns(ts=101.5)) != []


@pytest.mark.parametrize(
	"later",
	[
		pytest.param(make_stats(ts=101.5), id="stats"),
		pytest.param(make_arp(ts=101.5), id="arp"),
		pytest.param(make_packet(ts=101.5), id="packet"),
	],
)
def test_any_record_type_returns_a_waiting_change(later: WireRecord) -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.process(make_flow(ts_end=100.5)) == []
	assert tracker.process(later) != []


def test_late_record_does_not_move_the_clock_back() -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.process(make_stats(ts=101.5)) == []
	# ended before the stats record, but the clock is already 1.5 s past the last return
	assert tracker.process(make_flow(ts_end=100.2)) != []


def test_clock_step_back_restarts_timing() -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=5000.0)) != []
	assert tracker.process(make_flow(ts_end=1000.0)) != []
	assert tracker.process(make_flow(ts_end=1000.5)) == []


def test_record_far_ahead_does_not_freeze_returns() -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.process(make_stats(ts=100_000.0)) == []
	assert tracker.process(make_flow(ts_end=101.5)) != []


def test_flush_returns_a_held_back_change() -> None:
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.process(make_flow(ts_end=100.5)) == []
	(conversation,) = tracker.flush()
	flow = make_flow()
	assert conversation["bytes"] == 2 * (flow["orig_bytes"] + flow["resp_bytes"])


def test_flush_returns_nothing_when_nothing_is_held_back() -> None:
	assert ConversationTracker().flush() == []
	tracker = ConversationTracker()
	assert tracker.process(make_flow(ts_end=100.0)) != []
	assert tracker.flush() == []


def test_returned_records_are_copies() -> None:
	tracker = ConversationTracker()
	(returned,) = tracker.process(make_flow(ts_end=100.0))
	bytes_before = returned["bytes"]
	_ = tracker.process(make_flow(ts_end=101.0))
	assert returned["bytes"] == bytes_before


# ---- flow ids and ports ----


@pytest.mark.usefixtures("no_throttle")
def test_remote_port_is_the_end_away_from_the_device() -> None:
	# an inbound connection: the remote end is the originator, so its port is src_port
	inbound = make_flow(src_ip="142.250.80.46", src_port=40000, dst_ip="192.168.1.20", dst_port=22)
	[conversation] = final([inbound])
	assert conversation["device"] == "192.168.1.20"
	assert conversation["ports"] == [40000]


@pytest.mark.usefixtures("no_throttle")
def test_ports_are_unique_ascending_and_capped() -> None:
	ports = [443, 80, 443, *range(1000, 1000 + MAX_PORTS)]
	flows: list[WireRecord] = [make_flow(flow_id=str(i), dst_port=port) for i, port in enumerate(ports)]
	[conversation] = final(flows)
	assert conversation["ports"] == sorted([80, 443, *range(1000, 1000 + MAX_PORTS - 2)])


@pytest.mark.usefixtures("no_throttle")
def test_no_ports_without_ports() -> None:
	[conversation] = final([make_flow(proto="icmp", src_port=None, dst_port=None, handshake_rtt_ms=None)])
	assert conversation["ports"] == []


@pytest.mark.usefixtures("no_throttle")
def test_flow_ids_keep_the_newest() -> None:
	flows: list[WireRecord] = [make_flow(flow_id=str(i)) for i in range(MAX_FLOW_IDS + 5)]
	[conversation] = final(flows)
	assert conversation["flow_ids"] == [str(i) for i in range(5, MAX_FLOW_IDS + 5)]


def test_returned_lists_do_not_change_later() -> None:
	tracker = ConversationTracker()
	first = make_flow(flow_id="1")
	[returned] = tracker.process(first)
	_ = tracker.process(make_flow(flow_id="2", dst_port=8443, ts=first["ts"] + 5, ts_end=first["ts_end"] + 5))
	assert returned["flow_ids"] == ["1"]
	assert returned["ports"] == [443]

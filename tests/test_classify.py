import pytest
from builders import make_conversation, make_flow  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis import classify as classify_module
from wirewatch.analysis.classify import Evidence, classify, duration_text, size_text
from wirewatch.analysis.conversations import ConversationTracker
from wirewatch.records import ConversationCategory, Flow, WireRecord


def evidence_of(*flows: Flow, device_is_originator: bool = True) -> Evidence:
	evidence = Evidence()
	for flow in flows:
		evidence.add(flow, device_is_originator)
	return evidence


def refused(**overrides: object) -> Flow:
	"""A TCP connection answered only by a reset."""
	return make_flow(handshake_rtt_ms=None, resp_packets=1, resp_bytes=0, end_reason="rst", **overrides)


def long_download(seconds: float, received_bytes: int, sent_bytes: int = 50_000) -> Flow:
	start = make_flow()["ts"]
	return make_flow(ts=start, ts_end=start + seconds, orig_bytes=sent_bytes, resp_bytes=received_bytes)


# ---- one case per category ----


@pytest.mark.parametrize(
	("port", "proto", "category"),
	[
		(53, "udp", "dns"),
		(123, "udp", "time_sync"),
		(5353, "udp", "discovery"),
		(22, "tcp", "remote_access"),
		(993, "tcp", "email"),
		(3478, "udp", "voice_video"),
		(21, "tcp", "file_transfer"),
	],
)
def test_known_service_ports(port: int, proto: str, category: ConversationCategory) -> None:
	conversation = make_conversation(ports=[port], proto=proto, name="server.example")
	result, reason = classify(conversation, evidence_of(make_flow(proto=proto, dst_port=port)))
	assert result == category
	assert f"port {port}" in reason


def test_a_service_port_needs_its_protocol() -> None:
	# NTP is udp; tcp 123 is something else
	conversation = make_conversation(ports=[123], proto="tcp", name="server.example")
	assert classify(conversation, evidence_of(make_flow(dst_port=123)))[0] == "unknown"


def test_a_known_name_suffix_is_streaming() -> None:
	conversation = make_conversation(name="rr3---sn-a5mekn7s.googlevideo.com")
	category, reason = classify(conversation, evidence_of(make_flow()))
	assert category == "streaming"
	assert "googlevideo.com" in reason


def test_a_suffix_matches_whole_labels_only() -> None:
	conversation = make_conversation(name="notgooglevideo.com", ports=[443])
	assert classify(conversation, evidence_of(make_flow()))[0] == "web"


def test_long_large_inbound_traffic_is_streaming() -> None:
	conversation = make_conversation(name="cdn.example")
	category, reason = classify(conversation, evidence_of(long_download(seconds=240, received_bytes=48_000_000)))
	assert category == "streaming"
	assert reason == "48 MB received over 4 minutes, nearly all of it inbound."


def test_large_and_quick_is_a_file_transfer() -> None:
	conversation = make_conversation(name="downloads.example")
	category, reason = classify(conversation, evidence_of(long_download(seconds=20, received_bytes=30_000_000)))
	assert category == "file_transfer"
	assert reason == "30 MB moved in 20 seconds."


def test_https_otherwise_is_web() -> None:
	category, reason = classify(make_conversation(), evidence_of(make_flow()))
	assert category == "web"
	assert reason.startswith("HTTPS to www.google.com")


def test_no_rule_is_unknown_and_names_the_port() -> None:
	conversation = make_conversation(ports=[40000], name="203.0.113.5")
	category, reason = classify(conversation, evidence_of(make_flow(dst_port=40000)))
	assert category == "unknown"
	assert reason == "No rule matches tcp port 40000."


def test_icmp_is_unknown_and_says_what_it_is() -> None:
	conversation = make_conversation(proto="icmp", ports=[])
	assert classify(conversation, evidence_of(make_flow(proto="icmp", src_port=None, dst_port=None))) == (
		"unknown",
		"ICMP: pings and network error messages, which no category covers.",
	)


def test_mostly_refused_connections_are_failed() -> None:
	category, reason = classify(make_conversation(), evidence_of(refused(), refused(), make_flow()))
	assert category == "failed"
	assert reason == "2 of 3 connections to www.google.com were refused or never answered."


# ---- rule order and edge cases ----


def test_failed_comes_before_the_port_rule() -> None:
	# a failed HTTPS conversation is failed, not web; a failed SSH one is failed, not remote_access
	assert classify(make_conversation(), evidence_of(refused()))[0] == "failed"
	assert classify(make_conversation(ports=[22]), evidence_of(refused(dst_port=22)))[0] == "failed"


def test_one_refused_retry_does_not_fail_a_working_conversation() -> None:
	assert classify(make_conversation(), evidence_of(refused(), make_flow()))[0] == "web"


def test_a_later_piece_of_a_long_connection_is_not_failed() -> None:
	# the sensor ends long connections every 10 s; the pieces after the first have no handshake but carry replies
	piece = make_flow(handshake_rtt_ms=None, end_reason="active")
	assert classify(make_conversation(), evidence_of(piece, piece))[0] == "web"


def test_the_service_port_comes_before_the_name() -> None:
	conversation = make_conversation(name="time.apple.com", ports=[123], proto="udp")
	assert classify(conversation, evidence_of(make_flow(proto="udp", dst_port=123)))[1].startswith("NTP time sync")


def test_inbound_is_counted_from_the_device_side() -> None:
	# the remote end opened the flow, so what it "sent" (orig) is what the device received
	flow = long_download(seconds=240, received_bytes=50_000, sent_bytes=48_000_000)
	evidence = evidence_of(flow, device_is_originator=False)
	assert evidence.received_bytes == 48_000_000
	assert classify(make_conversation(name="cdn.example"), evidence)[0] == "streaming"


def test_streaming_thresholds_are_the_module_constants(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(classify_module, "STREAMING_MIN_SECONDS", 1_000.0)
	conversation = make_conversation(name="cdn.example", ports=[])
	result = classify(conversation, evidence_of(long_download(seconds=240, received_bytes=48_000_000)))
	assert result[0] != "streaming"


@pytest.mark.parametrize(("n", "text"), [(900, "900 B"), (3_200, "3.2 KB"), (48_000_000, "48 MB"), (2.5e9, "2.5 GB")])
def test_size_text(n: float, text: str) -> None:
	assert size_text(n) == text


@pytest.mark.parametrize(("seconds", "text"), [(35, "35 seconds"), (240, "4 minutes"), (7200, "2 hours")])
def test_duration_text(seconds: float, text: str) -> None:
	assert duration_text(seconds) == text


# ---- through the tracker ----


def test_the_tracker_fills_category_and_reason() -> None:
	tracker = ConversationTracker()
	records: list[WireRecord] = [make_flow(), make_flow(ts=make_flow()["ts"] + 5, ts_end=make_flow()["ts_end"] + 5)]
	results = [tracker.process(record) for record in records] + [tracker.flush()]
	[conversation] = next(result for result in reversed(results) if result)
	assert conversation["category"] == "web"
	assert conversation["reason"].startswith("HTTPS to 142.250.80.46")

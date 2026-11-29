import json
import logging
from typing import get_args, get_type_hints

import pytest

from wirewatch.records import Arp, Dns, Flow, Packet, Stats, WireRecord

# wirewatch.backend loads the compiled extension when imported, so these tests need it built
_ = pytest.importorskip(
	"wirewatch.backend._wirewatch",
	reason="wirewatch.backend needs the compiled sensor extension; build it with `uv sync` (see README)",
)

from wirewatch.backend.parse import LOGGED_LINE_CHARS, parse_line  # noqa: E402

PARSE_LOGGER = "wirewatch.backend.parse"


# ---- valid records: every field set to a distinct, non-default value ----


def make_packet() -> Packet:
	return {"type": "packet", "v": 1, "ts": 1700000000.25, "src_ip": "192.168.1.20", "dst_ip": "142.250.80.46",
	        "proto": "tcp", "src_port": 51514, "dst_port": 443, "tcp_flags": "SA", "frame_len": 1514, "cap_len": 1500}


def make_flow() -> Flow:
	return {"type": "flow", "v": 1, "flow_id": "f-0001", "ts": 1700000000.5, "ts_end": 1700000012.75,
	        "src_ip": "192.168.1.20", "dst_ip": "151.101.1.69", "proto": "tcp", "src_port": 51515, "dst_port": 443,
	        "orig_bytes": 5120, "orig_packets": 12, "resp_bytes": 64000, "resp_packets": 48, "handshake_rtt_ms": 23.5,
	        "retransmissions": 3, "resets": 2, "end_reason": "fin"}


def make_stats() -> Stats:
	return {"type": "stats", "v": 1, "ts": 1700000001.5, "interval_seconds": 0.98, "packets": 840, "bytes": 912000,
	        "drops_kernel": 4, "drops_interface": 5, "decode_errors": 6, "sampled_out": 790}


def make_dns() -> Dns:
	return {"type": "dns", "v": 1, "ts": 1700000002.125, "client_ip": "192.168.1.20", "server_ip": "1.1.1.1",
	        "txid": 4660, "qname": "example.com", "qtype": "AAAA", "rcode": "NOERROR",
	        "answers": ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"], "response_ms": 18.25}


def make_arp() -> Arp:
	return {"type": "arp", "v": 1, "ts": 1700000003.5, "op": "reply", "sender_mac": "aa:bb:cc:dd:ee:01",
	        "sender_ip": "192.168.1.1", "target_mac": "aa:bb:cc:dd:ee:02", "target_ip": "192.168.1.20"}


EXAMPLES: list[WireRecord] = [make_packet(), make_flow(), make_stats(), make_dns(), make_arp()]
EXAMPLE_IDS = [example["type"] for example in EXAMPLES]


def line_with(record: WireRecord, **changes: object) -> str:
	"""record as a line of sensor output, with some fields replaced or added."""
	fields: dict[str, object] = dict(record)
	fields.update(changes)
	return json.dumps(fields)


def line_without(record: WireRecord, field: str) -> str:
	"""record as a line of sensor output, with one field left out."""
	fields: dict[str, object] = dict(record)
	del fields[field]
	return json.dumps(fields)


# ---- valid lines ----


def test_examples_cover_every_wire_record() -> None:
	declared = {get_args(get_type_hints(record)["type"])[0] for record in get_args(WireRecord)}
	assert set(EXAMPLE_IDS) == declared


@pytest.mark.parametrize("record", EXAMPLES, ids=EXAMPLE_IDS)
def test_examples_use_distinct_values(record: WireRecord) -> None:
	# a field read from the wrong key only shows up if no two fields share a value
	values = [json.dumps(value) for value in record.values()]
	assert len(set(values)) == len(values)


@pytest.mark.parametrize("record", EXAMPLES, ids=EXAMPLE_IDS)
def test_round_trip(record: WireRecord, caplog: pytest.LogCaptureFixture) -> None:
	with caplog.at_level(logging.WARNING, logger=PARSE_LOGGER):
		assert parse_line(json.dumps(record) + "\n") == record
	assert caplog.records == []


ACCEPTED = [
	pytest.param(line_with(make_packet(), proto="icmp", src_port=None, dst_port=None, tcp_flags=None), id="null-ports"),
	pytest.param(line_with(make_packet(), ts=1700000000), id="whole-number-float"),
	pytest.param(line_with(make_dns(), rcode=None, answers=[], response_ms=None), id="unanswered-dns"),
	pytest.param(json.dumps(make_arp()) + "\r\n", id="crlf"),
]


@pytest.mark.parametrize("line", ACCEPTED)
def test_accepts_valid_variants(line: str, caplog: pytest.LogCaptureFixture) -> None:
	with caplog.at_level(logging.WARNING, logger=PARSE_LOGGER):
		assert parse_line(line) == json.loads(line)
	assert caplog.records == []


# ---- invalid lines: dropped and logged, never raised ----


DROPPED = [
	pytest.param("{not json", "not valid JSON", id="not-json"),
	pytest.param("", "not valid JSON", id="empty"),
	pytest.param("[1, 2]", "a JSON list, not an object", id="array"),
	pytest.param(line_with(make_packet(), type="tls"), "\"type\" is 'tls'", id="unknown-type"),
	pytest.param(line_without(make_packet(), "type"), "\"type\" is None", id="no-type"),
	pytest.param(line_with(make_packet(), v=2), "packet version 2", id="newer-version"),
	pytest.param(line_with(make_packet(), v=True), "packet version True", id="bool-version"),
	pytest.param(line_without(make_packet(), "v"), "missing v", id="no-version"),
	pytest.param(line_without(make_flow(), "resets"), "missing resets", id="missing-field"),
	pytest.param(line_with(make_stats(), extra=1), "does not define: extra", id="extra-field"),
	pytest.param(line_with(make_packet(), ts="now"), "ts is 'now'", id="string-for-float"),
	pytest.param(line_with(make_packet(), frame_len=True), "frame_len is True", id="bool-for-int"),
	pytest.param(line_with(make_packet(), frame_len=1514.5), "frame_len is 1514.5", id="float-for-int"),
	pytest.param(line_with(make_packet(), proto="sctp"), "proto is 'sctp'", id="literal-not-allowed"),
	pytest.param(line_with(make_packet(), dst_ip=None), "dst_ip is None", id="null-not-allowed"),
	pytest.param(line_with(make_dns(), answers=[1]), "answers is [1]", id="wrong-list-item"),
	pytest.param(line_with(make_dns(), answers="example.com"), "answers is 'example.com'", id="string-for-list"),
]


@pytest.mark.parametrize(("line", "reason"), DROPPED)
def test_drops_and_logs_invalid_lines(line: str, reason: str, caplog: pytest.LogCaptureFixture) -> None:
	with caplog.at_level(logging.WARNING, logger=PARSE_LOGGER):
		assert parse_line(line) is None
	assert len(caplog.records) == 1
	assert caplog.records[0].levelno == logging.WARNING
	assert reason in caplog.records[0].getMessage()


def test_log_shows_only_the_start_of_a_long_line(caplog: pytest.LogCaptureFixture) -> None:
	line = "x" * (LOGGED_LINE_CHARS * 5)
	with caplog.at_level(logging.WARNING, logger=PARSE_LOGGER):
		assert parse_line(line) is None
	message = caplog.records[0].getMessage()
	assert "x" * LOGGED_LINE_CHARS in message
	assert "x" * (LOGGED_LINE_CHARS + 1) not in message

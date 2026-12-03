import json
import logging

import pytest
from builders import make_arp, make_dns, make_flow, make_packet, make_stats  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.backend.parse import LOGGED_LINE_CHARS, parse_line
from wirewatch.records import WireRecord

# Overrides keep every field distinct from its neighbors, so a field read into the wrong key fails the round trip.
RECORDS: list[WireRecord] = [
	make_packet(cap_len=60),
	make_flow(),
	make_stats(drops_kernel=3, drops_interface=2, drops_output=4, decode_errors=1),
	make_dns(),
	make_arp(),
]


def line_with(**changes: object) -> str:
	"""A packet record line with fields replaced; a value of ... removes the field."""
	record: dict[str, object] = {**make_packet(), **changes}
	return json.dumps({key: value for key, value in record.items() if value is not ...})


@pytest.mark.parametrize("record", RECORDS, ids=lambda record: record["type"])
def test_every_wire_record_round_trips(record: WireRecord) -> None:
	assert parse_line(json.dumps(record)) == record


def test_a_crlf_line_ending_is_ignored() -> None:
	assert parse_line(json.dumps(make_packet()) + "\r\n") == make_packet()


def test_a_whole_number_is_accepted_for_a_float_field() -> None:
	assert parse_line(line_with(ts=1800000000)) == make_packet(ts=1800000000.0)


@pytest.mark.parametrize(
	"line",
	[
		pytest.param("not json", id="not json"),
		pytest.param("", id="empty"),
		pytest.param("[1, 2]", id="array"),
		pytest.param(line_with(type="nope"), id="unknown type"),
		pytest.param(line_with(type=...), id="no type"),
		pytest.param(line_with(v=2), id="other version"),
		pytest.param(line_with(dst_port=...), id="missing field"),
		pytest.param(line_with(extra=1), id="extra field"),
		pytest.param(line_with(dst_port="443"), id="port as string"),
		pytest.param(line_with(frame_len=True), id="count as bool"),
		pytest.param(line_with(proto="sctp"), id="proto not in schema"),
	],
)
def test_an_invalid_line_is_logged_and_dropped(line: str, caplog: pytest.LogCaptureFixture) -> None:
	with caplog.at_level(logging.WARNING, logger="wirewatch.backend.parse"):
		assert parse_line(line) is None
	assert len(caplog.records) == 1
	assert "Dropped a line of sensor output" in caplog.text


def test_the_warning_names_the_bad_field(caplog: pytest.LogCaptureFixture) -> None:
	with caplog.at_level(logging.WARNING, logger="wirewatch.backend.parse"):
		_ = parse_line(line_with(dst_port="443"))
	assert "packet.dst_port" in caplog.text


def test_a_long_line_is_cut_short_in_the_log(caplog: pytest.LogCaptureFixture) -> None:
	long_line = "x" * (LOGGED_LINE_CHARS * 5)
	with caplog.at_level(logging.WARNING, logger="wirewatch.backend.parse"):
		_ = parse_line(long_line)
	assert "x" * LOGGED_LINE_CHARS in caplog.text
	assert "x" * (LOGGED_LINE_CHARS + 1) not in caplog.text

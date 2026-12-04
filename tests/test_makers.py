import pytest
from builders import make_arp, make_flow  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis import makers
from wirewatch.analysis.conversations import ConversationTracker
from wirewatch.analysis.makers import DeviceMakers, vendor_of
from wirewatch.records import Conversation, WireRecord

APPLE_MAC = "00:03:93:12:34:56"  # 00:03:93 is one of Apple's prefixes in the IEEE registry
PI_MAC = "b8:27:eb:12:34:56"  # Raspberry Pi
UNKNOWN_MAC = "00:00:01:12:34:56"  # Xerox: real, but not a vendor the table keeps
RANDOM_MAC = "da:a1:19:12:34:56"  # 0xda has the locally administered bit set


def test_vendor_of_a_known_prefix() -> None:
	assert vendor_of(APPLE_MAC) == "Apple"
	assert vendor_of(PI_MAC.upper()) == "Raspberry Pi"


def test_unknown_random_and_malformed_macs_name_nobody() -> None:
	assert vendor_of(UNKNOWN_MAC) == ""
	assert vendor_of(RANDOM_MAC) == ""
	assert vendor_of("not a mac") == ""
	assert vendor_of("zz:03:93:12:34:56") == ""


def test_an_arp_sender_names_its_maker() -> None:
	table = DeviceMakers()
	table.process(make_arp(sender_ip="192.168.1.20", sender_mac=APPLE_MAC))
	assert table.maker_of("192.168.1.20") == "Apple"
	assert table.maker_of("192.168.1.99") == ""


def test_an_address_whose_mac_changes_takes_the_latest() -> None:
	table = DeviceMakers()
	table.process(make_arp(sender_mac=APPLE_MAC))
	table.process(make_arp(sender_mac=PI_MAC))
	assert table.maker_of("192.168.1.20") == "Raspberry Pi"


def test_arp_probes_and_other_records_are_ignored() -> None:
	table = DeviceMakers()
	table.process(make_arp(sender_ip="0.0.0.0", sender_mac=APPLE_MAC))
	table.process(make_flow())
	assert table.maker_of("0.0.0.0") == ""


def test_oldest_device_is_dropped_past_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(makers, "MAX_DEVICES", 1)
	table = DeviceMakers()
	table.process(make_arp(sender_ip="192.168.1.20", sender_mac=APPLE_MAC))
	table.process(make_arp(sender_ip="192.168.1.21", sender_mac=PI_MAC))
	assert table.maker_of("192.168.1.20") == ""
	assert table.maker_of("192.168.1.21") == "Raspberry Pi"


def last_result(records: list[WireRecord]) -> list[Conversation]:
	tracker = ConversationTracker()
	results = [tracker.process(record) for record in records] + [tracker.flush()]
	for result in reversed(results):
		if result:
			return result
	return []


def test_the_tracker_fills_maker_from_arp() -> None:
	[conversation] = last_result([make_arp(sender_mac=PI_MAC), make_flow()])
	assert conversation["maker"] == "Raspberry Pi"


def test_the_tracker_leaves_maker_empty_without_arp() -> None:
	[conversation] = last_result([make_flow()])
	assert conversation["maker"] == ""

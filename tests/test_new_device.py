from builders import make_arp, make_packet, make_stats  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.new_device import LEARNING_SECONDS, NewDeviceDetector
from wirewatch.records import Arp

START_TS = 1800000000.0
AFTER_LEARNING_TS = START_TS + LEARNING_SECONDS + 1.0
ROUTER_MAC = "00:00:5e:00:53:01"  # RFC 7042 documentation range: a maker's address, not a randomized one
PC_MAC = "00:00:5e:00:53:02"
NEW_MAC = "00:00:5e:00:53:99"
RANDOMIZED_MAC = "02:5e:00:53:00:99"


def arp_from(mac: str, ip: str, ts: float) -> Arp:
	return make_arp(sender_mac=mac, sender_ip=ip, ts=ts)


def learned_detector(learning_seconds: float = LEARNING_SECONDS) -> NewDeviceDetector:
	"""A detector that learned the router and the PC at START_TS."""
	detector = NewDeviceDetector(learning_seconds)
	assert detector.process(arp_from(ROUTER_MAC, "192.168.1.1", START_TS)) == []
	assert detector.process(arp_from(PC_MAC, "192.168.1.20", START_TS + 1.0)) == []
	return detector


def test_alerts_for_new_mac_after_learning() -> None:
	detector = learned_detector()
	[alert] = detector.process(arp_from(NEW_MAC, "192.168.1.50", AFTER_LEARNING_TS))
	assert alert["rule"] == "new_device"
	assert alert["severity"] == "LOW"
	assert alert["device"] == "192.168.1.50"
	assert alert["ts"] == AFTER_LEARNING_TS
	assert "usually normal" in alert["why"]
	assert alert["evidence"] == {
		"mac": NEW_MAC,
		"ip": "192.168.1.50",
		"op": "request",
		"randomized_mac": False,
		"learning_seconds": LEARNING_SECONDS,
	}


def test_quiet_while_learning_and_for_learned_devices_after() -> None:
	detector = NewDeviceDetector()
	macs = [f"00:00:5e:00:53:{i:02x}" for i in range(1, 30)]
	for i, mac in enumerate(macs):
		assert detector.process(arp_from(mac, f"192.168.1.{i + 1}", START_TS + i * 10.0)) == []
	for i, mac in enumerate(macs):
		assert detector.process(arp_from(mac, f"192.168.1.{i + 1}", AFTER_LEARNING_TS + i)) == []


def test_alerts_once_per_mac() -> None:
	detector = learned_detector()
	assert len(detector.process(arp_from(NEW_MAC, "192.168.1.50", AFTER_LEARNING_TS))) == 1
	assert detector.process(arp_from(NEW_MAC, "192.168.1.50", AFTER_LEARNING_TS + 1.0)) == []
	assert detector.process(arp_from(NEW_MAC, "192.168.1.51", AFTER_LEARNING_TS + 3600.0)) == []


def test_quiet_when_known_device_gets_new_ip() -> None:
	detector = learned_detector()
	assert detector.process(arp_from(PC_MAC, "192.168.1.77", AFTER_LEARNING_TS)) == []


def test_short_learning_period() -> None:
	detector = learned_detector(learning_seconds=60.0)
	assert detector.process(arp_from("00:00:5e:00:53:03", "192.168.1.30", START_TS + 59.0)) == []
	[alert] = detector.process(arp_from(NEW_MAC, "192.168.1.50", START_TS + 61.0))
	assert alert["evidence"]["learning_seconds"] == 60.0


def test_learning_starts_at_first_record_of_any_type() -> None:
	detector = NewDeviceDetector()
	assert detector.process(make_stats(ts=START_TS)) == []
	assert detector.process(arp_from(PC_MAC, "192.168.1.20", START_TS + LEARNING_SECONDS - 1.0)) == []
	assert len(detector.process(arp_from(NEW_MAC, "192.168.1.50", START_TS + LEARNING_SECONDS))) == 1


def test_ignores_probes_placeholder_macs_and_other_records() -> None:
	detector = learned_detector()
	assert detector.process(make_packet(ts=AFTER_LEARNING_TS)) == []
	assert detector.process(arp_from(NEW_MAC, "0.0.0.0", AFTER_LEARNING_TS)) == []
	assert detector.process(arp_from("00:00:00:00:00:00", "192.168.1.60", AFTER_LEARNING_TS)) == []
	assert detector.process(arp_from("ff:ff:ff:ff:ff:ff", "192.168.1.61", AFTER_LEARNING_TS)) == []
	# the probe didn't mark NEW_MAC as known, so its announcement still alerts
	assert len(detector.process(arp_from(NEW_MAC, "192.168.1.50", AFTER_LEARNING_TS + 1.0))) == 1


def test_randomized_mac() -> None:
	detector = learned_detector()
	[alert] = detector.process(arp_from(RANDOMIZED_MAC, "192.168.1.50", AFTER_LEARNING_TS))
	assert alert["evidence"]["randomized_mac"] is True
	assert "private, randomly chosen" in alert["why"]
	[maker_alert] = detector.process(arp_from(NEW_MAC, "192.168.1.51", AFTER_LEARNING_TS))
	assert "private, randomly chosen" not in maker_alert["why"]

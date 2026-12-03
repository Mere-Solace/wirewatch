from builders import make_arp, make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.arp_spoof import COOLDOWN_SECONDS, ArpSpoofDetector
from wirewatch.records import Arp

ROUTER_MAC = "02:00:00:00:00:01"
ATTACKER_MAC = "02:00:00:00:00:66"


def router_arp(mac: str, ts: float = 0.0) -> Arp:
	return make_arp(op="reply", sender_ip="192.168.1.1", sender_mac=mac, ts=ts)


def test_alerts_when_mac_changes() -> None:
	detector = ArpSpoofDetector()
	assert detector.process(router_arp(ROUTER_MAC)) == []
	[alert] = detector.process(router_arp(ATTACKER_MAC, ts=5.0))
	assert alert["device"] == "192.168.1.1"
	assert alert["ts"] == 5.0
	assert alert["evidence"] == {"ip": "192.168.1.1", "old_mac": ROUTER_MAC, "new_mac": ATTACKER_MAC}


def test_quiet_on_repeated_reply() -> None:
	detector = ArpSpoofDetector()
	assert detector.process(router_arp(ROUTER_MAC)) == []
	assert detector.process(router_arp(ROUTER_MAC, ts=1.0)) == []


def test_cooldown() -> None:
	detector = ArpSpoofDetector()
	_ = detector.process(router_arp(ROUTER_MAC))
	assert len(detector.process(router_arp(ATTACKER_MAC, ts=1.0))) == 1
	assert detector.process(router_arp(ROUTER_MAC, ts=2.0)) == []
	assert len(detector.process(router_arp(ATTACKER_MAC, ts=1.0 + COOLDOWN_SECONDS))) == 1


def test_ignores_probes_and_other_records() -> None:
	detector = ArpSpoofDetector()
	assert detector.process(make_packet()) == []
	assert detector.process(make_arp(sender_ip="0.0.0.0", sender_mac=ROUTER_MAC)) == []
	assert detector.process(make_arp(sender_ip="0.0.0.0", sender_mac=ATTACKER_MAC)) == []

import pytest
from builders import make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.stealth_scan import (
	COOLDOWN_SECONDS,
	MIN_PORTS,
	SEVERITY,
	WINDOW_SECONDS,
	StealthScanDetector,
)
from wirewatch.records import Alert

SCANNER = "192.168.1.66"
TARGET = "192.168.1.50"


def scan(
	detector: StealthScanDetector,
	flags: str = "FPU",
	ports: int = MIN_PORTS,
	start: float = 0.0,
	gap: float = 0.05,
	src_ip: str = SCANNER,
	dst_ip: str = TARGET,
) -> list[Alert]:
	"""Alerts from one probe with tcp_flags flags to each of ports ports (20, 21, ...), gap seconds apart."""
	packets = [
		make_packet(ts=start + i * gap, src_ip=src_ip, dst_ip=dst_ip, dst_port=20 + i, tcp_flags=flags)
		for i in range(ports)
	]
	return [a for p in packets for a in detector.process(p)]


@pytest.mark.parametrize(("flags", "name"), [("", "NULL"), ("F", "FIN"), ("FPU", "Xmas")])
def test_alerts_on_scan(flags: str, name: str) -> None:
	[alert] = scan(StealthScanDetector(), flags=flags)
	assert alert["rule"] == "stealth_scan"
	assert alert["severity"] == SEVERITY
	assert alert["device"] == SCANNER
	assert alert["title"] == f"Hidden port scan ({name})"
	assert alert["evidence"]["scan_types"] == name
	assert alert["evidence"]["ports"] == MIN_PORTS
	assert alert["evidence"]["target"] == TARGET
	assert SCANNER in alert["what"]
	assert TARGET in alert["what"]
	assert SCANNER in alert["next"]


def test_quiet_below_min_ports() -> None:
	assert scan(StealthScanDetector(), ports=MIN_PORTS - 1) == []


def test_quiet_on_slow_probes() -> None:
	# each probe falls out of the window before the next arrives
	assert scan(StealthScanDetector(), gap=WINDOW_SECONDS + 1) == []


def test_quiet_on_many_probes_to_one_port() -> None:
	detector = StealthScanDetector()
	packets = [make_packet(ts=i * 0.05, src_ip=SCANNER, dst_ip=TARGET, tcp_flags="F") for i in range(MIN_PORTS * 4)]
	assert [a for p in packets for a in detector.process(p)] == []


@pytest.mark.parametrize("flags", ["S", "SA", "A", "FA", "PA", "R", "RA", "FPA"])
def test_ignores_normal_tcp(flags: str) -> None:
	assert scan(StealthScanDetector(), flags=flags, ports=MIN_PORTS * 2) == []


def test_ignores_udp() -> None:
	detector = StealthScanDetector()
	packets = [make_packet(ts=i * 0.05, proto="udp", tcp_flags=None, dst_port=20 + i) for i in range(MIN_PORTS * 2)]
	assert [a for p in packets for a in detector.process(p)] == []


def test_cooldown() -> None:
	detector = StealthScanDetector()
	assert len(scan(detector)) == 1
	assert scan(detector, start=10.0) == []
	assert len(scan(detector, start=COOLDOWN_SECONDS + 10)) == 1


def test_each_pair_alerts_separately() -> None:
	detector = StealthScanDetector()
	alerts = scan(detector) + scan(detector, src_ip="192.168.1.67") + scan(detector, dst_ip="192.168.1.51")
	assert [(a["device"], a["evidence"]["target"]) for a in alerts] == [
		(SCANNER, TARGET),
		("192.168.1.67", TARGET),
		(SCANNER, "192.168.1.51"),
	]


def test_mixed_kinds_are_named() -> None:
	detector = StealthScanDetector()
	packets = [
		make_packet(ts=i * 0.05, src_ip=SCANNER, dst_ip=TARGET, dst_port=20 + i, tcp_flags="F" if i % 2 else "")
		for i in range(MIN_PORTS)
	]
	[alert] = [a for p in packets for a in detector.process(p)]
	assert alert["evidence"]["scan_types"] == "NULL, FIN"
	assert alert["title"] == "Hidden port scan (NULL, FIN)"


def test_forgets_old_pairs() -> None:
	detector = StealthScanDetector()
	_ = scan(detector, ports=MIN_PORTS - 1)
	# a probe from another pair long after the window sweeps the first pair away
	_ = detector.process(make_packet(ts=WINDOW_SECONDS * 10, src_ip="10.0.0.1", tcp_flags=""))
	assert (SCANNER, TARGET) not in detector._probes  # pyright: ignore[reportPrivateUsage] -- checking memory is freed

from builders import make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.port_scan import COOLDOWN_SECONDS, MIN_PORTS, PortScanDetector
from wirewatch.records import Alert


def scan(detector: PortScanDetector, start: float = 0.0, gap: float = 0.1) -> list[Alert]:
	"""Alerts from MIN_PORTS connection attempts to different ports, gap seconds apart."""
	return [a for i in range(MIN_PORTS) for a in detector.process(make_packet(dst_port=1 + i, ts=start + i * gap))]


def test_alerts_on_scan() -> None:
	[alert] = scan(PortScanDetector())
	assert alert["device"] == "192.168.1.20"
	assert alert["evidence"]["ports"] == MIN_PORTS


def test_quiet_on_one_port_and_slow_attempts() -> None:
	detector = PortScanDetector()
	assert [a for i in range(MIN_PORTS * 2) for a in detector.process(make_packet(dst_port=443, ts=i * 0.1))] == []
	assert scan(PortScanDetector(), gap=1.0) == []


def test_cooldown() -> None:
	detector = PortScanDetector()
	assert len(scan(detector)) == 1
	assert scan(detector, start=10.0) == []
	assert len(scan(detector, start=COOLDOWN_SECONDS + 10)) == 1

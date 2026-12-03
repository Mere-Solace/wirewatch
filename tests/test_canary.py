from builders import make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.canary import COOLDOWN_SECONDS, CanaryDetector


def test_alerts_on_canary_port() -> None:
	[alert] = CanaryDetector().process(make_packet(dst_port=23))
	assert alert["severity"] == "HIGH"
	assert alert["device"] == "192.168.1.20"


def test_quiet_on_other_ports_and_replies() -> None:
	detector = CanaryDetector()
	assert detector.process(make_packet(dst_port=443)) == []
	assert detector.process(make_packet(dst_port=23, tcp_flags="SA")) == []


def test_cooldown() -> None:
	detector = CanaryDetector()
	assert len(detector.process(make_packet(dst_port=23, ts=0.0))) == 1
	assert detector.process(make_packet(dst_port=23, ts=1.0)) == []
	assert len(detector.process(make_packet(dst_port=23, ts=COOLDOWN_SECONDS))) == 1

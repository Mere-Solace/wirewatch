from builders import make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.syn_flood import COOLDOWN_SECONDS, MIN_SYNS, SEVERITY, WINDOW_SECONDS, SynFloodDetector
from wirewatch.records import Alert

TARGET = "192.168.1.50"


def flood(
	detector: SynFloodDetector,
	start: float = 0.0,
	gap: float = 0.01,
	sources: int = 1,
	dst_ip: str = TARGET,
	dst_port: int = 443,
) -> list[Alert]:
	"""Alerts from MIN_SYNS connection attempts to one target and port, gap seconds apart, from sources addresses."""
	packets = [
		make_packet(ts=start + i * gap, src_ip=source_ip(i % sources), dst_ip=dst_ip, dst_port=dst_port)
		for i in range(MIN_SYNS)
	]
	return [a for p in packets for a in detector.process(p)]


def source_ip(n: int) -> str:
	"""A distinct address for each n below 62500: 10.0.0.1, 10.0.0.2, ..."""
	return f"10.0.{n // 250}.{n % 250 + 1}"


def test_alerts_on_flood() -> None:
	[alert] = flood(SynFloodDetector())
	assert alert["rule"] == "syn_flood"
	assert alert["severity"] == SEVERITY
	assert alert["device"] == TARGET
	assert alert["evidence"]["syns"] == MIN_SYNS
	assert alert["evidence"]["port"] == 443


def test_quiet_on_slow_attempts() -> None:
	# twice the window to send MIN_SYNS, so the window never holds more than about half of them
	assert flood(SynFloodDetector(), gap=2 * WINDOW_SECONDS / MIN_SYNS) == []


def test_quiet_on_port_scan() -> None:
	detector = SynFloodDetector()
	assert [a for i in range(MIN_SYNS * 2) for a in detector.process(make_packet(dst_port=1 + i, ts=i * 0.01))] == []


def test_ignores_other_packets() -> None:
	detector = SynFloodDetector()
	packets = [make_packet(ts=i * 0.01, tcp_flags="SA") for i in range(MIN_SYNS)]
	packets += [make_packet(ts=i * 0.01, tcp_flags="A") for i in range(MIN_SYNS)]
	packets += [make_packet(ts=i * 0.01, proto="udp", tcp_flags=None) for i in range(MIN_SYNS)]
	assert [a for p in packets for a in detector.process(p)] == []


def test_cooldown() -> None:
	detector = SynFloodDetector()
	assert len(flood(detector)) == 1
	assert flood(detector, start=10.0) == []
	assert len(flood(detector, start=COOLDOWN_SECONDS + 10)) == 1


def test_one_source_is_named() -> None:
	[alert] = flood(SynFloodDetector(), sources=1)
	assert alert["evidence"]["sources"] == 1
	assert alert["evidence"]["top_source"] == "10.0.0.1"
	assert "10.0.0.1" in alert["what"]
	assert "10.0.0.1" in alert["next"]


def test_many_sources_point_to_router() -> None:
	[alert] = flood(SynFloodDetector(), sources=MIN_SYNS)
	assert alert["evidence"]["sources"] == MIN_SYNS
	assert "top_source" not in alert["evidence"]
	assert "router" in alert["next"]


def test_each_target_alerts_separately() -> None:
	detector = SynFloodDetector()
	alerts = flood(detector, dst_ip="192.168.1.50") + flood(detector, dst_ip="192.168.1.51")
	alerts += flood(detector, start=1.0, dst_ip="192.168.1.50", dst_port=80)
	assert [(a["device"], a["evidence"]["port"]) for a in alerts] == [
		("192.168.1.50", 443),
		("192.168.1.51", 443),
		("192.168.1.50", 80),
	]

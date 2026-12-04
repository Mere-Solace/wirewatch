import pytest
from builders import make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.host_sweep import (
	COOLDOWN_SECONDS,
	MIN_HOSTS,
	SEVERITY,
	STEALTH_SEVERITY,
	WINDOW_SECONDS,
	HostSweepDetector,
	network_of,
)
from wirewatch.records import Alert, Packet

SCANNER = "192.168.1.66"


def sweep(
	detector: HostSweepDetector,
	flags: str = "S",
	port: int = 22,
	hosts: int = MIN_HOSTS,
	start: float = 0.0,
	gap: float = 0.05,
	src_ip: str = SCANNER,
	network: str = "192.168.1.",
) -> list[Alert]:
	"""Alerts from one probe with tcp_flags flags to port on each of hosts addresses network1, network2, ...,
	gap seconds apart."""
	packets = [
		make_packet(ts=start + i * gap, src_ip=src_ip, dst_ip=f"{network}{i + 1}", dst_port=port, tcp_flags=flags)
		for i in range(hosts)
	]
	return run(detector, packets)


def run(detector: HostSweepDetector, packets: list[Packet]) -> list[Alert]:
	return [a for p in packets for a in detector.process(p)]


@pytest.mark.parametrize(
	("flags", "kind", "severity"),
	[("S", "SYN", SEVERITY), ("", "NULL", STEALTH_SEVERITY), ("F", "FIN", STEALTH_SEVERITY), ("FPU", "Xmas", STEALTH_SEVERITY)],
)
def test_alerts_on_sweep(flags: str, kind: str, severity: str) -> None:
	[alert] = sweep(HostSweepDetector(), flags=flags)
	assert alert["rule"] == "host_sweep"
	assert alert["severity"] == severity
	assert alert["device"] == SCANNER
	assert alert["title"] == "Host sweep on port 22"
	assert alert["evidence"] == {
		"port": 22,
		"hosts": MIN_HOSTS,
		"network": "192.168.1.0/24",
		"kind": kind,
		"window_seconds": WINDOW_SECONDS,
	}
	assert SCANNER in alert["what"]
	assert SCANNER in alert["next"]
	assert ("only scanning tools" in alert["why"]) == (severity == STEALTH_SEVERITY)


def test_quiet_below_min_hosts() -> None:
	assert sweep(HostSweepDetector(), hosts=MIN_HOSTS - 1) == []


def test_quiet_on_slow_probes() -> None:
	# each probe falls out of the window before the next arrives
	assert sweep(HostSweepDetector(), gap=WINDOW_SECONDS + 1) == []


def test_quiet_on_browsing_across_networks() -> None:
	# port 443 on many servers, each in a different /24
	detector = HostSweepDetector()
	packets = [make_packet(ts=i * 0.05, dst_ip=f"10.0.{i}.1", dst_port=443) for i in range(MIN_HOSTS * 4)]
	assert run(detector, packets) == []


def test_quiet_on_one_host_probed_again() -> None:
	detector = HostSweepDetector()
	packets = [make_packet(ts=i * 0.05, src_ip=SCANNER, dst_ip="192.168.1.50", dst_port=22) for i in range(MIN_HOSTS * 4)]
	assert run(detector, packets) == []


@pytest.mark.parametrize("flags", ["SA", "A", "FA", "PA", "R", "RA"])
def test_ignores_normal_tcp(flags: str) -> None:
	assert sweep(HostSweepDetector(), flags=flags, hosts=MIN_HOSTS * 2) == []


def test_ignores_udp() -> None:
	detector = HostSweepDetector()
	packets = [
		make_packet(ts=i * 0.05, proto="udp", tcp_flags=None, dst_ip=f"192.168.1.{i + 1}", dst_port=161)
		for i in range(MIN_HOSTS * 2)
	]
	assert run(detector, packets) == []


def test_quiet_on_different_port_per_host() -> None:
	detector = HostSweepDetector()
	packets = [
		make_packet(ts=i * 0.05, src_ip=SCANNER, dst_ip=f"192.168.1.{i + 1}", dst_port=20 + i) for i in range(MIN_HOSTS * 2)
	]
	assert run(detector, packets) == []


def test_kinds_count_separately() -> None:
	# half the hosts get SYN, half get FIN: neither kind reaches MIN_HOSTS on its own
	detector = HostSweepDetector()
	packets = [
		make_packet(ts=i * 0.05, src_ip=SCANNER, dst_ip=f"192.168.1.{i + 1}", dst_port=22, tcp_flags="S" if i % 2 else "F")
		for i in range(MIN_HOSTS + 2)
	]
	assert run(detector, packets) == []


def test_cooldown() -> None:
	detector = HostSweepDetector()
	assert len(sweep(detector)) == 1
	assert sweep(detector, start=10.0) == []
	assert len(sweep(detector, start=COOLDOWN_SECONDS + 10)) == 1


def test_each_key_alerts_separately() -> None:
	detector = HostSweepDetector()
	alerts = sweep(detector)
	alerts += sweep(detector, src_ip="192.168.1.67")
	alerts += sweep(detector, port=3389)
	alerts += sweep(detector, network="192.168.2.")
	assert [(a["device"], a["evidence"]["port"], a["evidence"]["network"]) for a in alerts] == [
		(SCANNER, 22, "192.168.1.0/24"),
		("192.168.1.67", 22, "192.168.1.0/24"),
		(SCANNER, 3389, "192.168.1.0/24"),
		(SCANNER, 22, "192.168.2.0/24"),
	]


def test_ipv6_grouped_by_64() -> None:
	[alert] = sweep(HostSweepDetector(), src_ip="2001:db8:0:1::66", network="2001:db8:0:1::")
	assert alert["evidence"]["network"] == "2001:db8:0:1::/64"


def test_known_port_is_named() -> None:
	[alert] = sweep(HostSweepDetector(), port=22)
	assert "port 22, SSH (remote login)," in alert["what"]


def test_unknown_port_is_number_only() -> None:
	[alert] = sweep(HostSweepDetector(), port=8081)
	assert f"tried port 8081 on {MIN_HOSTS} different devices" in alert["what"]


def test_network_of() -> None:
	assert network_of("192.168.1.66") == "192.168.1.0/24"
	assert network_of("2001:db8:0:1::66") == "2001:db8:0:1::/64"
	assert network_of("not an address") is None


def test_forgets_idle_keys() -> None:
	detector = HostSweepDetector()
	_ = sweep(detector, hosts=MIN_HOSTS - 1)
	# a probe from another source long after the window sweeps the first key away
	_ = detector.process(make_packet(ts=WINDOW_SECONDS * 10, src_ip="10.0.0.1"))
	assert (SCANNER, 22, "SYN", "192.168.1.0/24") not in detector._probes  # pyright: ignore[reportPrivateUsage] -- checking memory is freed

from wirewatch.analysis.detection.port_scan import PortScanRule


def packet(ts, dst_port, tcp_flags="S", src="10.0.0.5", dst="10.0.0.9", proto="tcp"):
    """A packet record shaped like schemas/ packet."""
    return {"type": "packet", "v": 1, "ts": ts, "src_ip": src, "dst_ip": dst,
            "proto": proto, "src_port": 50000, "dst_port": dst_port,
            "tcp_flags": tcp_flags, "frame_len": 60, "cap_len": 60}


def run(rule, events):
    alerts = []
    for ev in events:
        alerts += rule.process(ev)
    return alerts


def test_fast_scan_raises_one_alert():
    events = [packet(i * 0.1, 1000 + i) for i in range(30)]
    assert len(run(PortScanRule(), events)) == 1


def test_slow_traffic_is_quiet():
    events = [packet(i * 2.0, 1000 + i) for i in range(30)]
    assert run(PortScanRule(), events) == []


def test_same_port_repeated_is_quiet():
    events = [packet(i * 0.1, 80) for i in range(100)]
    assert run(PortScanRule(), events) == []


def test_non_syn_packets_ignored():
    events = [packet(i * 0.1, 1000 + i, tcp_flags="A") for i in range(30)]
    assert run(PortScanRule(), events) == []


def test_udp_packets_ignored():
    events = [packet(i * 0.1, 1000 + i, tcp_flags=None, proto="udp") for i in range(30)]
    assert run(PortScanRule(), events) == []


def test_continuing_scan_alerts_once():
    events = [packet(i * 0.1, 1000 + i) for i in range(200)]
    assert len(run(PortScanRule(), events)) == 1
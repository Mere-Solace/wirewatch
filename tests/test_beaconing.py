from builders import make_flow, make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.beaconing import (
	COOLDOWN_SECONDS,
	MAX_GAP_CV,
	MAX_GAP_SECONDS,
	MIN_CONTACTS,
	MIN_GAP_SECONDS,
	SEVERITY,
	BeaconingDetector,
	format_interval,
	local_and_remote,
)
from wirewatch.records import Alert, Flow, Proto

DEVICE = "192.168.1.20"
REMOTE = "142.250.80.46"  # the make_flow() default; documentation addresses are not global, so they cannot stand in
START = 1800000000.0
GAP_SECONDS = 60.0
CONTACT_SECONDS = 0.5  # how long each check-in connection lasts


def contact(
	ts: float,
	flow_id: str,
	device: str = DEVICE,
	remote: str = REMOTE,
	port: int | None = 443,
	proto: Proto = "tcp",
	started_by_device: bool = True,
) -> Flow:
	"""One short connection between device and remote starting at ts, on a new local port each time."""
	local_port = None if port is None else 50000 + int(flow_id) % 10000
	if started_by_device:
		ends = {"src_ip": device, "dst_ip": remote, "src_port": local_port, "dst_port": port}
	else:
		ends = {"src_ip": remote, "dst_ip": device, "src_port": port, "dst_port": local_port}
	return make_flow(flow_id=flow_id, ts=ts, ts_end=ts + CONTACT_SECONDS, proto=proto, **ends)


def beacon(
	detector: BeaconingDetector,
	start: float = START,
	contacts: int = MIN_CONTACTS,
	gaps: list[float] | None = None,
	first_flow_id: int = 1,
	**contact_args: object,
) -> list[Alert]:
	"""Alerts from contacts check-ins from start, GAP_SECONDS apart unless gaps gives each gap (repeated as needed)."""
	pattern = gaps or [GAP_SECONDS]
	alerts: list[Alert] = []
	ts = start
	for i in range(contacts):
		alerts += detector.process(contact(ts, str(first_flow_id + i), **contact_args))  # pyright: ignore[reportArgumentType] -- test passes contact()'s own keyword arguments through
		ts += pattern[i % len(pattern)]
	return alerts


def test_alerts_on_even_beacon() -> None:
	[alert] = beacon(BeaconingDetector())
	assert alert["rule"] == "beaconing"
	assert alert["severity"] == SEVERITY
	assert alert["device"] == DEVICE
	assert alert["ts"] == START + (MIN_CONTACTS - 1) * GAP_SECONDS + CONTACT_SECONDS
	assert alert["flow_ids"] == [str(n) for n in range(1, MIN_CONTACTS + 1)]
	assert alert["evidence"] == {
		"remote": REMOTE,
		"proto": "tcp",
		"contacts": MIN_CONTACTS,
		"average_gap_seconds": GAP_SECONDS,
		"gap_cv": 0.0,
		"first_ts": START,
		"port": 443,
	}
	assert alert["what"] == (
		f"{DEVICE} connected to {REMOTE} on port 443 {MIN_CONTACTS} times, about every 1 minute "
		+ "(the gaps between them varied by only less than 1% on average)."
	)
	assert "software update checks" in alert["why"]
	assert "NTP" in alert["why"]
	assert f"Find out what {DEVICE} is" in alert["next"]


def test_alerts_on_jittered_beacon() -> None:
	# +-10% jitter around 60 s
	[alert] = beacon(BeaconingDetector(), gaps=[54.0, 66.0, 60.0, 57.0, 63.0, 55.0, 65.0])
	gap_cv = alert["evidence"]["gap_cv"]
	assert isinstance(gap_cv, float) and gap_cv <= MAX_GAP_CV
	assert "varied by only 7%" in alert["what"]


def test_quiet_on_irregular_contacts() -> None:
	assert beacon(BeaconingDetector(), contacts=MIN_CONTACTS * 3, gaps=[20.0, 140.0, 45.0, 300.0, 60.0, 95.0]) == []


def test_quiet_below_min_contacts() -> None:
	assert beacon(BeaconingDetector(), contacts=MIN_CONTACTS - 1) == []


def test_quiet_below_min_gap() -> None:
	assert beacon(BeaconingDetector(), contacts=MIN_CONTACTS * 3, gaps=[MIN_GAP_SECONDS / 2]) == []


def test_quiet_above_max_gap() -> None:
	assert beacon(BeaconingDetector(), gaps=[MAX_GAP_SECONDS * 2]) == []


def test_quiet_on_long_connection_cut_into_pieces() -> None:
	# the sensor ends a long flow every 10 s: same addresses and ports, each piece starting where the last one ended
	detector = BeaconingDetector()
	alerts: list[Alert] = []
	for i in range(MIN_CONTACTS * 3):
		ts = START + i * 10.0
		end_reason = "active" if i < MIN_CONTACTS * 3 - 1 else "fin"
		alerts += detector.process(make_flow(flow_id=str(i), ts=ts, ts_end=ts + 10.0, end_reason=end_reason))
	assert alerts == []


def test_counts_new_connection_after_cut_connection_ends() -> None:
	detector = BeaconingDetector()
	_ = detector.process(make_flow(flow_id="1", ts=START, ts_end=START + 10.0, end_reason="active"))
	_ = detector.process(make_flow(flow_id="2", ts=START + 10.0, ts_end=START + 12.0, end_reason="fin"))
	# the cut connection was one contact, at its first piece's start
	[alert] = beacon(detector, start=START + GAP_SECONDS, contacts=MIN_CONTACTS - 1, first_flow_id=3)
	assert alert["flow_ids"][0] == "1"


def test_quiet_when_remote_starts_contacts() -> None:
	assert beacon(BeaconingDetector(), started_by_device=False) == []


def test_quiet_on_lan_ipv6_and_ntp() -> None:
	detector = BeaconingDetector()
	assert beacon(detector, remote="192.168.1.30") == []
	assert beacon(detector, device="2001:db8::20", remote="2001:4860::8888") == []
	assert beacon(detector, port=123, proto="udp") == []


def test_alerts_when_flows_arrive_out_of_order() -> None:
	detector = BeaconingDetector()
	flows = [contact(START + i * GAP_SECONDS, str(i + 1)) for i in range(MIN_CONTACTS)]
	flows[2], flows[3] = flows[3], flows[2]
	[alert] = [a for f in flows for a in detector.process(f)]
	assert alert["evidence"]["gap_cv"] == 0.0


def test_each_port_is_separate() -> None:
	detector = BeaconingDetector()
	alerts: list[Alert] = []
	for i in range(MIN_CONTACTS):
		alerts += detector.process(contact(START + i * GAP_SECONDS, str(2 * i), port=443))
		alerts += detector.process(contact(START + i * GAP_SECONDS + 1.0, str(2 * i + 1), port=8443))
	assert len(alerts) == 2
	assert {a["evidence"]["port"] for a in alerts} == {443, 8443}


def test_no_port_for_icmp() -> None:
	[alert] = beacon(BeaconingDetector(), port=None, proto="icmp")
	assert "port" not in alert["evidence"]
	assert f"connected to {REMOTE} {MIN_CONTACTS} times" in alert["what"]


def test_ignores_other_records() -> None:
	assert BeaconingDetector().process(make_packet()) == []


def test_cooldown() -> None:
	# a beacon that keeps going alerts once, then again on the first contact COOLDOWN_SECONDS after that alert
	contacts_per_cooldown = int(COOLDOWN_SECONDS // GAP_SECONDS)
	alerts = beacon(BeaconingDetector(), contacts=MIN_CONTACTS + contacts_per_cooldown)
	first = START + (MIN_CONTACTS - 1) * GAP_SECONDS + CONTACT_SECONDS
	assert [a["ts"] for a in alerts] == [first, first + COOLDOWN_SECONDS]
	assert len(beacon(BeaconingDetector(), contacts=MIN_CONTACTS + contacts_per_cooldown - 1)) == 1


def test_forgets_idle_pairs() -> None:
	detector = BeaconingDetector()
	_ = beacon(detector, contacts=MIN_CONTACTS - 1)
	# a flow from another device long after sweeps the first pair away
	_ = detector.process(contact(START + MAX_GAP_SECONDS * 3, "500", device="192.168.1.21"))
	assert not any(key[0] == DEVICE for key in detector._contacts)  # pyright: ignore[reportPrivateUsage] -- checking memory is freed


def test_local_and_remote() -> None:
	assert local_and_remote(make_flow(src_ip=DEVICE, dst_ip=REMOTE)) == (DEVICE, REMOTE)
	assert local_and_remote(make_flow(src_ip=REMOTE, dst_ip=DEVICE)) == (DEVICE, REMOTE)
	assert local_and_remote(make_flow(src_ip=DEVICE, dst_ip="10.0.0.5")) is None
	assert local_and_remote(make_flow(src_ip="not an address")) is None


def test_format_interval() -> None:
	assert format_interval(8.2) == "8 seconds"
	assert format_interval(62.0) == "1 minute"
	assert format_interval(900.0) == "15 minutes"
	assert format_interval(3600.0) == "1 hour"
	assert format_interval(5400.0) == "1.5 hours"

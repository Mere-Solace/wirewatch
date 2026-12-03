import pytest
from builders import make_arp, make_dns, make_flow, make_stats  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.health.metric import CLOCK_STEP_SECONDS, WINDOW_SECONDS, HealthMetric
from wirewatch.analysis.health.score import INPUTS, Input, health_score, status
from wirewatch.records import Health, WireRecord

START = 1800000000.0
NO_INPUTS: dict[Input, float | None] = {name: None for name in INPUTS}


def only(values: dict[Input, float]) -> dict[Input, float | None]:
	"""NO_INPUTS with values measured."""
	return {**NO_INPUTS, **values}


def feed(metric: HealthMetric, *records: WireRecord) -> list[Health]:
	return [health for record in records for health in metric.process(record)]


def last(metric: HealthMetric, *records: WireRecord, ts: float = START + 1) -> Health:
	"""The Health from records followed by a stats record at ts with no drops."""
	*_, health = feed(metric, *records, make_stats(ts=ts))
	return health


# ---- score ----


def test_score_is_100_when_every_input_is_perfect() -> None:
	assert health_score({name: 0.0 for name in INPUTS}) == (100, "Nothing looks wrong; the weakest sign is a median TCP handshake of 0 ms.")


def test_score_is_0_when_every_input_is_fully_bad() -> None:
	scored = health_score({name: bad_at for name, (_, bad_at) in INPUTS.items()})
	assert scored is not None and scored[0] == 0


def test_score_is_none_when_nothing_measured() -> None:
	assert health_score(NO_INPUTS) is None


def test_unmeasured_inputs_are_left_out() -> None:
	assert health_score(only({"dns_fail_pct": 0.0})) == (100, "Nothing looks wrong; the weakest sign is 0.0% failed DNS lookups.")
	scored = health_score(only({"dns_fail_pct": INPUTS["dns_fail_pct"][1]}))
	assert scored is not None and scored[0] == 0


def test_cause_names_the_worst_input_by_its_own_scale() -> None:
	# retransmissions weigh more, but DNS is past its bad value and retransmissions are not
	scored = health_score(only({"retransmit_pct": 2.0, "dns_fail_pct": 50.0}))
	assert scored is not None
	_, cause = scored
	assert cause == "50.0% of DNS lookups are failing, so sites may not load by name."


@pytest.mark.parametrize(("value", "expected"), [(0.0, "ok"), (99.0, "ok"), (100.0, "degraded"), (200.0, "bad"), (900.0, "bad")])
def test_status(value: float, expected: str) -> None:
	assert status("handshake_rtt_ms", value) == expected


# ---- metric ----


def test_emits_on_stats_only() -> None:
	metric = HealthMetric()
	assert feed(metric, make_flow(ts=START, ts_end=START), make_dns(ts=START), make_arp(ts=START)) == []
	assert len(feed(metric, make_stats(ts=START + 1))) == 1


def test_quiet_until_an_input_is_measured() -> None:
	assert feed(HealthMetric(), make_stats(ts=START, packets=0)) == []


def test_healthy_network() -> None:
	health = last(HealthMetric(), make_flow(ts=START, ts_end=START), make_dns(ts=START))
	assert health["score"] == 97  # a 24.5 ms handshake costs a little, since the score falls linearly from 0 ms
	assert health["handshake_rtt_ms"] == 24.5
	assert health["retransmissions"] == 0
	assert health["dns_failures"] == 0
	assert health["ts"] == START + 1
	assert [(s["name"], s["status"]) for s in health["segments"]] == [("this_pc", "ok"), ("internet", "ok"), ("dns", "ok")]
	assert health["segments"][1]["rtt_ms"] == 24.5
	assert health["segments"][2]["rtt_ms"] == 12.5


def test_segments_hold_only_what_was_measured() -> None:
	health = last(HealthMetric())
	assert [s["name"] for s in health["segments"]] == ["this_pc"]
	assert health["handshake_rtt_ms"] is None


def test_median_handshake_rtt() -> None:
	flows = [make_flow(ts=START, ts_end=START, handshake_rtt_ms=rtt) for rtt in (10.0, 300.0, 400.0)]
	health = last(HealthMetric(), *flows, make_flow(ts=START, ts_end=START, handshake_rtt_ms=None, proto="udp"))
	assert health["handshake_rtt_ms"] == 300.0
	assert health["segments"][1]["status"] == "bad"
	assert health["cause"] == "Connections are slow to start, with a median TCP handshake of 300 ms."


def test_retransmissions_over_tcp_packets() -> None:
	flow = make_flow(ts=START, ts_end=START, orig_packets=40, resp_packets=60, retransmissions=10)
	udp = make_flow(ts=START, ts_end=START, proto="udp", handshake_rtt_ms=None, retransmissions=0, orig_packets=900)
	health = last(HealthMetric(), flow, udp)
	assert health["retransmissions"] == 10
	assert health["segments"][1]["loss_pct"] == 10.0
	assert health["cause"] == "10.0% of TCP packets are resends, which usually means loss on the path."


@pytest.mark.parametrize(("rcode", "failed"), [(None, True), ("SERVFAIL", True), ("REFUSED", True), ("NXDOMAIN", False)])
def test_dns_failures(rcode: str | None, failed: bool) -> None:
	health = last(HealthMetric(), make_dns(ts=START, rcode=rcode, response_ms=None if rcode is None else 5.0))
	assert health["dns_failures"] == int(failed)
	assert health["segments"][-1]["status"] == ("bad" if failed else "ok")


def test_drops() -> None:
	health = feed(HealthMetric(), make_stats(ts=START, packets=90, drops_kernel=6, drops_interface=4, drops_output=500))[0]
	assert health["segments"][0] == {"name": "this_pc", "status": "bad", "rtt_ms": None, "loss_pct": 10.0}
	assert health["cause"] == "The capture is missing 10.0% of packets, so this PC is too busy to see all traffic."


def test_window_drops_old_inputs() -> None:
	metric = HealthMetric()
	slow = last(metric, make_flow(ts=START, ts_end=START, handshake_rtt_ms=500.0), ts=START + 1)
	assert slow["handshake_rtt_ms"] == 500.0
	later = last(metric, ts=START + WINDOW_SECONDS)
	assert later["handshake_rtt_ms"] is None
	assert later["score"] == 100


def test_late_flow_counts_from_arrival() -> None:
	"""A flow that arrives after its idle timeout still counts, though its ts_end is older than the window."""
	metric = HealthMetric()
	_ = last(metric, ts=START + 100)
	health = last(metric, make_flow(ts=START, ts_end=START + 1, handshake_rtt_ms=500.0), ts=START + 101)
	assert health["handshake_rtt_ms"] == 500.0


def test_clock_step_restarts_windows() -> None:
	metric = HealthMetric()
	_ = last(metric, make_flow(ts=START, ts_end=START, handshake_rtt_ms=500.0))
	health = last(metric, ts=START - CLOCK_STEP_SECONDS - 10)
	assert health["handshake_rtt_ms"] is None
	assert health["ts"] == START - CLOCK_STEP_SECONDS - 10

"""Health metric: measures the passive health inputs from wire records and scores them with score.health_score.

HealthMetric.process takes every wire record, in the order they arrive:
- stats: packets and kernel and interface drops, for the share of packets the capture missed (segment this_pc)
- flow: TCP handshake RTT and retransmissions (segment internet)
- dns: failed lookups and response time (segment dns)
Other record types only move the clock. There is no active probing (docs/design/decisions.md).

Each input is held for WINDOW_SECONDS of record time, counted from when its record arrived. That is the clock, the
newest record time seen (ts_end for a flow, ts for the rest), not the record's own ts: a flow record arrives when the
flow ends, up to the sensor's 60 s TCP idle timeout after its last packet, and an unanswered lookup after the DNS
timeout. A record more than CLOCK_STEP_SECONDS older than the clock means the clock stepped back, so every window
restarts from that record.

process returns one Health on each stats record, which the sensor writes every second of record time by default
(--stats-interval) and once more after the last flows when the capture ends. It returns an empty list for other
records, and on a stats record when no input has been measured yet.
"""

import statistics
from collections import deque

from wirewatch.records import Dns, Flow, Health, Segment, SegmentStatus, Stats, WireRecord

from .score import Input, health_score, status

# issue #38: 30 s is long enough for a median to settle and short enough that the score follows a change on the
# network within about half a minute
WINDOW_SECONDS = 30.0
# same as conversations.CLOCK_STEP_SECONDS: longer than the flow idle and DNS timeouts, so a record that arrives late
# is not taken for a step
CLOCK_STEP_SECONDS = 600.0
# the DnsFailureDetector definition: no answer, or the server said it could not answer. NXDOMAIN is an answer.
DNS_FAILURE_RCODES = (None, "SERVFAIL", "REFUSED")


class HealthMetric:
	"""Rolling windows of health inputs. Use one instance per capture."""

	def __init__(self) -> None:
		self._now: float | None = None  # newest record time seen; moves back only on a clock step
		self._reset()

	def _reset(self) -> None:
		self._stats: deque[tuple[float, int, int]] = deque()  # (arrival, packets, drops)
		self._rtts: deque[tuple[float, float]] = deque()  # (arrival, handshake_rtt_ms) for flows that had a handshake
		self._tcp: deque[tuple[float, int, int]] = deque()  # (arrival, packets, retransmissions) for tcp flows
		self._dns: deque[tuple[float, bool, float | None]] = deque()  # (arrival, failed, response_ms)

	def process(self, record: WireRecord) -> list[Health]:
		"""A Health for a stats record once any input is measured, else an empty list."""
		ts = record["ts_end"] if record["type"] == "flow" else record["ts"]
		if self._now is None or ts > self._now:
			self._now = ts
		elif self._now - ts > CLOCK_STEP_SECONDS:
			self._reset()  # the clock stepped back, or an earlier record was far ahead: measure again from here
			self._now = ts
		now = self._now

		if record["type"] == "stats":
			self._add_stats(now, record)
		elif record["type"] == "flow":
			self._add_flow(now, record)
		elif record["type"] == "dns":
			self._add_dns(now, record)
		else:
			return []

		for window in (self._stats, self._rtts, self._tcp, self._dns):
			while window and now - window[0][0] >= WINDOW_SECONDS:
				_ = window.popleft()

		if record["type"] != "stats":
			return []
		health = self._health(now)
		return [] if health is None else [health]

	def _add_stats(self, now: float, stats: Stats) -> None:
		# drops_output is not counted: those are records Python fell behind reading, not packets the network sent
		self._stats.append((now, stats["packets"], stats["drops_kernel"] + stats["drops_interface"]))

	def _add_flow(self, now: float, flow: Flow) -> None:
		if flow["proto"] != "tcp":
			return
		if flow["handshake_rtt_ms"] is not None:
			self._rtts.append((now, flow["handshake_rtt_ms"]))
		self._tcp.append((now, flow["orig_packets"] + flow["resp_packets"], flow["retransmissions"]))

	def _add_dns(self, now: float, dns: Dns) -> None:
		self._dns.append((now, dns["rcode"] in DNS_FAILURE_RCODES, dns["response_ms"]))

	def _health(self, now: float) -> Health | None:
		packets = sum(p for _, p, _ in self._stats)
		drops = sum(d for _, _, d in self._stats)
		seen = packets + drops
		drop_pct = 100 * drops / seen if seen else None

		handshake_rtt_ms = statistics.median(rtt for _, rtt in self._rtts) if self._rtts else None

		tcp_packets = sum(p for _, p, _ in self._tcp)
		retransmissions = sum(r for _, _, r in self._tcp)
		retransmit_pct = 100 * retransmissions / tcp_packets if tcp_packets else None

		dns_failures = sum(failed for _, failed, _ in self._dns)
		dns_fail_pct = 100 * dns_failures / len(self._dns) if self._dns else None
		responses = [ms for _, _, ms in self._dns if ms is not None]
		dns_response_ms = statistics.median(responses) if responses else None

		values: dict[Input, float | None] = {
			"handshake_rtt_ms": handshake_rtt_ms,
			"retransmit_pct": retransmit_pct,
			"dns_fail_pct": dns_fail_pct,
			"drop_pct": drop_pct,
		}
		scored = health_score(values)
		if scored is None:
			return None
		score, cause = scored

		segments: list[Segment] = []
		if drop_pct is not None:
			segments.append({"name": "this_pc", "status": status("drop_pct", drop_pct), "rtt_ms": None, "loss_pct": drop_pct})
		if handshake_rtt_ms is not None or retransmit_pct is not None:
			statuses: list[SegmentStatus] = []
			if handshake_rtt_ms is not None:
				statuses.append(status("handshake_rtt_ms", handshake_rtt_ms))
			if retransmit_pct is not None:
				statuses.append(status("retransmit_pct", retransmit_pct))
			segments.append({"name": "internet", "status": _worst(statuses), "rtt_ms": handshake_rtt_ms, "loss_pct": retransmit_pct})
		if dns_fail_pct is not None:
			segments.append(
				{"name": "dns", "status": status("dns_fail_pct", dns_fail_pct), "rtt_ms": dns_response_ms, "loss_pct": dns_fail_pct}
			)

		return {
			"type": "health",
			"v": 1,
			"ts": now,
			"score": score,
			"cause": cause,
			"segments": segments,
			"handshake_rtt_ms": handshake_rtt_ms,
			"retransmissions": retransmissions,
			"dns_failures": dns_failures,
		}


def _worst(statuses: list[SegmentStatus]) -> SegmentStatus:
	return "bad" if "bad" in statuses else "degraded" if "degraded" in statuses else "ok"

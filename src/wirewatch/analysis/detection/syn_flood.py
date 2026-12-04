"""SYN flood detector: alerts when one service gets far more connection attempts than any normal client sends.

Attempts are counted per target and port, not per source, so a port scan (one source trying many ports) doesn't set it
off. A real rush of visitors to a busy server looks the same, so the alert asks the user to check before acting.
It reads the sampled packet feed: with --sample N it sees about 1 in N attempts and fires N times later.
"""

from collections import deque

from wirewatch.records import Alert, Severity, WireRecord

WINDOW_SECONDS = 5.0
MIN_SYNS = 100  # starting guess: a browser opens a handful of connections per site; flood tools send thousands a second
COOLDOWN_SECONDS = 60.0  # starting guess, as the other detectors: one alert per target and port per minute
SEVERITY: Severity = "HIGH"  # a flood can stop a service from working, which is worse than a scan probing it


class SynFloodDetector:
	def __init__(self) -> None:
		self._attempts: dict[tuple[str, int], deque[tuple[float, str]]] = {}  # (target, port) -> (ts, source), oldest first
		self._last_alert: dict[tuple[str, int], float] = {}  # (target, port) -> ts
		self._last_sweep: float = float("-inf")  # ts of the last _sweep

	def process(self, record: WireRecord) -> list[Alert]:
		"""One alert when a packet record brings the connection attempts on its target and port within WINDOW_SECONDS to
		MIN_SYNS, unless that target and port had an alert in the last COOLDOWN_SECONDS. Every other record: no alerts.
		"""
		# "S" alone is the first packet of a connection attempt
		if record["type"] != "packet" or record["tcp_flags"] != "S" or record["dst_port"] is None:
			return []
		dst, port, ts = record["dst_ip"], record["dst_port"], record["ts"]
		key = (dst, port)
		self._sweep(ts)

		attempts = self._attempts.setdefault(key, deque())
		attempts.append((ts, record["src_ip"]))
		while ts - attempts[0][0] > WINDOW_SECONDS:
			_ = attempts.popleft()
		if len(attempts) < MIN_SYNS:
			return []

		last = self._last_alert.get(key)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[key] = ts

		syns = len(attempts)
		sources = {src for _, src in attempts}
		what = f"{dst} got {syns} requests to connect on port {port} in {WINDOW_SECONDS:g} seconds"
		why = f"Marked high because this many requests at once can stop {dst} from answering anyone else."
		evidence: dict[str, str | float | bool] = {
			"target": dst,
			"port": port,
			"syns": syns,
			"sources": len(sources),
			"window_seconds": WINDOW_SECONDS,
		}
		if len(sources) == 1:
			[src] = sources
			evidence["top_source"] = src
			what += f", all from {src}."
			next_step = (
				f"Find out which device is {src}. If you don't recognize it, unplug it or remove it from the Wi-Fi. "
				+ f"Then check that {dst} works again."
			)
		else:
			what += f", from {len(sources)} different addresses."
			next_step = (
				"So many senders usually means the addresses are faked or the requests come from the internet. "
				+ f"Restart your router. If {dst} still doesn't work after that, call your internet provider."
			)

		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": SEVERITY,
				"rule": "syn_flood",
				"device": dst,
				"title": "Connection flood",
				"what": what,
				"why": why,
				"next": next_step,
				"flow_ids": [],
				"evidence": evidence,
			}
		]

	def _sweep(self, ts: float) -> None:
		"""Forget targets with no attempts in the window and alerts past their cooldown, at most once per window of record
		time, so memory follows the active targets instead of every target ever seen."""
		if ts - self._last_sweep < WINDOW_SECONDS:
			return
		self._last_sweep = ts
		self._attempts = {key: q for key, q in self._attempts.items() if ts - q[-1][0] <= WINDOW_SECONDS}
		self._last_alert = {key: t for key, t in self._last_alert.items() if ts - t < COOLDOWN_SECONDS}

"""Stealth scan detector: alerts when one device probes many ports on another with NULL, FIN or Xmas packets.

These probes carry no flags, FIN alone, or FIN, PSH and URG together. A normal TCP stack never sends any of them (a real
FIN always carries ACK), so only a scanning tool makes them. They aren't SYN-only, so the port scan detector misses them.
It reads the sampled packet feed: with --sample N it sees about 1 in N probes and fires N times later.
"""

from collections import deque

from wirewatch.records import Alert, Severity, WireRecord

# tcp_flags value -> scan name. tcp_flags lists set flags in FSRPAUEC order, so FIN+PSH+URG is "FPU".
PROBE_KINDS: dict[str, str] = {"": "NULL", "F": "FIN", "FPU": "Xmas"}
MIN_PORTS = 5  # starting guess: half the port scan's 10, since normal devices never send these packets at all
WINDOW_SECONDS = 5.0  # same window as the port scan detector
COOLDOWN_SECONDS = 60.0  # starting guess, as the other detectors: one alert per source and target per minute
SEVERITY: Severity = "HIGH"  # only scanning tools build these packets, so the probing is deliberate


class StealthScanDetector:
	def __init__(self) -> None:
		self._probes: dict[tuple[str, str], deque[tuple[float, int, str]]] = {}  # (source, target) -> (ts, port, kind)
		self._last_alert: dict[tuple[str, str], float] = {}  # (source, target) -> ts
		self._last_sweep: float = float("-inf")  # ts of the last _sweep

	def process(self, record: WireRecord) -> list[Alert]:
		"""One alert when a packet record brings the distinct ports its source probed on its target with NULL, FIN or
		Xmas packets within WINDOW_SECONDS to MIN_PORTS, unless that source and target had an alert in the last
		COOLDOWN_SECONDS. Every other record: no alerts.
		"""
		if record["type"] != "packet" or record["dst_port"] is None:
			return []
		flags = record["tcp_flags"]  # None when not tcp
		if flags is None or flags not in PROBE_KINDS:
			return []
		kind = PROBE_KINDS[flags]
		src, dst, ts = record["src_ip"], record["dst_ip"], record["ts"]
		key = (src, dst)
		self._sweep(ts)

		probes = self._probes.setdefault(key, deque())
		probes.append((ts, record["dst_port"], kind))
		while ts - probes[0][0] > WINDOW_SECONDS:
			_ = probes.popleft()
		ports = len({port for _, port, _ in probes})
		if ports < MIN_PORTS:
			return []

		last = self._last_alert.get(key)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[key] = ts

		kinds_seen = {k for _, _, k in probes}
		scan_types = ", ".join(name for name in PROBE_KINDS.values() if name in kinds_seen)
		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": SEVERITY,
				"rule": "stealth_scan",
				"device": src,
				"title": f"Hidden port scan ({scan_types})",
				"what": (
					f"{src} probed {ports} different ports on {dst} in {WINDOW_SECONDS:g} seconds, "
					+ "using odd packets that normal devices never send."
				),
				"why": (
					"Marked high because only scanning tools make these packets. They use them to find open services "
					+ f"while staying out of simple logs, so someone is checking {dst} on purpose."
				),
				"next": (
					f"Find out which device is {src}. If you don't recognize it, unplug it or remove it from the Wi-Fi. "
					+ "If it's outside your network, make sure your router's firewall is turned on."
				),
				"flow_ids": [],
				"evidence": {
					"target": dst,
					"ports": ports,
					"probes": len(probes),
					"scan_types": scan_types,
					"window_seconds": WINDOW_SECONDS,
				},
			}
		]

	def _sweep(self, ts: float) -> None:
		"""Forget source and target pairs with no probes in the window and alerts past their cooldown, at most once per
		window of record time, so memory follows the active pairs instead of every pair ever seen."""
		if ts - self._last_sweep < WINDOW_SECONDS:
			return
		self._last_sweep = ts
		self._probes = {key: q for key, q in self._probes.items() if ts - q[-1][0] <= WINDOW_SECONDS}
		self._last_alert = {key: t for key, t in self._last_alert.items() if ts - t < COOLDOWN_SECONDS}

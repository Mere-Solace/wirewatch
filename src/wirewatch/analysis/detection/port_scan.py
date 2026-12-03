"""Port scan detector: alerts when one device tries many different ports on another in a few seconds.

Ported from honors/detector.py.
"""

from wirewatch.records import Alert, WireRecord

# 20 of 20 nmap scans were caught with these values in the honors tests
MIN_PORTS = 10
WINDOW_SECONDS = 5.0
COOLDOWN_SECONDS = 60.0  # starting guess: one alert per source and target per minute


class PortScanDetector:
	def __init__(self) -> None:
		self._attempts: dict[tuple[str, str], list[tuple[float, int]]] = {}  # (source, target) -> (ts, port)
		self._last_alert: dict[tuple[str, str], float] = {}

	def process(self, record: WireRecord) -> list[Alert]:
		# "S" alone is the first packet of a connection attempt
		if record["type"] != "packet" or record["tcp_flags"] != "S" or record["dst_port"] is None:
			return []
		src, dst, ts = record["src_ip"], record["dst_ip"], record["ts"]
		key = (src, dst)

		attempts = [(t, port) for t, port in self._attempts.get(key, []) if ts - t <= WINDOW_SECONDS]
		attempts.append((ts, record["dst_port"]))
		self._attempts[key] = attempts

		ports = len({port for _, port in attempts})
		if ports < MIN_PORTS:
			return []

		last = self._last_alert.get(key)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[key] = ts

		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": "MEDIUM",
				"rule": "port_scan",
				"device": src,
				"title": "Port scan",
				"what": f"{src} tried {ports} different ports on {dst} within {WINDOW_SECONDS:g} seconds.",
				"why": "Trying many ports quickly is how a scanner looks for open services. It isn't an attack by itself.",
				"next": f"Find out which device is {src}. If you don't recognize it, disconnect it from the network.",
				"flow_ids": [],
				"evidence": {"target": dst, "ports": ports, "window_seconds": WINDOW_SECONDS},
			}
		]

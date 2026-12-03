"""Canary port detector: alerts when anything tries to connect to a port that should never get traffic.

Ported from honors/detector.py.
"""

from wirewatch.records import Alert, WireRecord

CANARY_PORTS = {23}  # telnet: nothing normal uses it, and port scanners check it
COOLDOWN_SECONDS = 60.0  # starting guess: one alert per source per minute


class CanaryDetector:
	def __init__(self) -> None:
		self._last_alert: dict[str, float] = {}  # source IP -> ts

	def process(self, record: WireRecord) -> list[Alert]:
		# "S" alone is the first packet of a connection attempt
		if record["type"] != "packet" or record["tcp_flags"] != "S" or record["dst_port"] not in CANARY_PORTS:
			return []
		src, dst, port, ts = record["src_ip"], record["dst_ip"], record["dst_port"], record["ts"]

		last = self._last_alert.get(src)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[src] = ts

		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": "HIGH",
				"rule": "canary",
				"device": src,
				"title": "Connection to a canary port",
				"what": f"{src} tried to connect to port {port} on {dst}.",
				"why": "Nothing should be using this port, so whoever tried it is probably looking for a way in.",
				"next": f"Find out which device is {src}. If you don't recognize it, disconnect it from the network.",
				"flow_ids": [],
				"evidence": {"target": dst, "port": port},
			}
		]

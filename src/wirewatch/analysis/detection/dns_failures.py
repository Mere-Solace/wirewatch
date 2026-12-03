"""DNS failure detector: alerts when many lookups to one DNS server fail within a short time.

NXDOMAIN doesn't count as a failure, since the server did answer that the name doesn't exist.
"""

from wirewatch.records import Alert, WireRecord

# starting guesses from issue #57
WINDOW_SECONDS = 30.0
MIN_FAILURES = 10
MIN_FAILURE_SHARE = 0.5
COOLDOWN_SECONDS = 120.0


class DnsFailureDetector:
	def __init__(self) -> None:
		self._lookups: dict[str, list[tuple[float, bool]]] = {}  # server IP -> (ts, failed)
		self._last_alert: dict[str, float] = {}  # server IP -> ts

	def process(self, record: WireRecord) -> list[Alert]:
		if record["type"] != "dns":
			return []
		server, ts = record["server_ip"], record["ts"]
		failed = record["rcode"] in (None, "SERVFAIL", "REFUSED")  # None means no answer came back

		lookups = [(t, f) for t, f in self._lookups.get(server, []) if ts - t < WINDOW_SECONDS]
		lookups.append((ts, failed))
		self._lookups[server] = lookups

		failures = sum(f for _, f in lookups)
		if failures < MIN_FAILURES or failures / len(lookups) < MIN_FAILURE_SHARE:
			return []

		last = self._last_alert.get(server)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[server] = ts

		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": "MEDIUM",
				"rule": "dns_failures",
				"device": server,
				"title": "DNS lookups are failing",
				"what": f"{failures} of the last {len(lookups)} lookups sent to {server} failed.",
				"why": "Sites won't load by name while this goes on, even if the connection itself is fine.",
				"next": "Restart the router, or switch this computer to another DNS server such as 1.1.1.1.",
				"flow_ids": [],
				"evidence": {
					"server": server,
					"failures": failures,
					"lookups": len(lookups),
					"window_seconds": WINDOW_SECONDS,
				},
			}
		]

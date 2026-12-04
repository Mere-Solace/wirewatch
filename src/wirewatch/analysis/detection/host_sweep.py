"""Host sweep detector: alerts when one device tries the same port on many devices in one network in a few seconds.

Probes are grouped by source, port, kind (SYN, NULL, FIN or Xmas) and the target's network (/24 for IPv4, /64 for
IPv6), so a browser opening port 443 on servers all over the internet doesn't count as a sweep. One port per host, so
the port scan and stealth scan detectors (many ports on one host) don't fire for it.
On a local network the scanner only sends a probe once ARP finds a device, so only devices that exist are counted.
It reads the sampled packet feed: with --sample N it sees about 1 in N probes and fires N times later.
"""

import ipaddress
from collections import deque

from wirewatch.records import Alert, Severity, WireRecord

# tcp_flags value -> probe name. tcp_flags lists set flags in FSRPAUEC order, so FIN+PSH+URG is "FPU".
PROBE_KINDS: dict[str, str] = {"S": "SYN", "": "NULL", "F": "FIN", "FPU": "Xmas"}
STEALTH_KINDS = {"NULL", "FIN", "Xmas"}  # only scanning tools build these, as in the stealth scan detector
MIN_HOSTS = 8  # starting guess: below the port scan's 10 ports because a home network often has only 10 to 20 devices
WINDOW_SECONDS = 5.0  # same window as the port scan detector
COOLDOWN_SECONDS = 60.0  # starting guess, as the other detectors: one alert per source, port, kind and network a minute
IPV4_PREFIX_LEN = 24  # a home or office subnet
IPV6_PREFIX_LEN = 64  # the standard size of one IPv6 subnet
SEVERITY: Severity = "MEDIUM"  # looking for machines, not an attack by itself, as the port scan detector
STEALTH_SEVERITY: Severity = "HIGH"  # the probes were built by a scanning tool, so the search is deliberate
# what the services are, so the alert can name them; any other port is shown as its number only
PORT_NAMES: dict[int, str] = {
	21: "FTP (file transfer)",
	22: "SSH (remote login)",
	23: "Telnet (old remote login)",
	80: "HTTP (web)",
	139: "Windows file sharing",
	443: "HTTPS (secure web)",
	445: "Windows file sharing",
	3389: "Remote Desktop",
	5900: "VNC (remote desktop)",
}

type SweepKey = tuple[str, int, str, str]  # (source, port, kind, target network)


class HostSweepDetector:
	def __init__(self) -> None:
		self._probes: dict[SweepKey, deque[tuple[float, str]]] = {}  # key -> (ts, target), oldest first
		self._last_alert: dict[SweepKey, float] = {}  # key -> ts
		self._last_sweep: float = float("-inf")  # ts of the last _sweep

	def process(self, record: WireRecord) -> list[Alert]:
		"""One alert when a packet record brings the distinct targets its source sent the same probe kind on the same
		port within one network in WINDOW_SECONDS to MIN_HOSTS, unless that source, port, kind and network had an alert
		in the last COOLDOWN_SECONDS. Every other record: no alerts.
		"""
		if record["type"] != "packet" or record["dst_port"] is None:
			return []
		flags = record["tcp_flags"]  # None when not tcp
		if flags is None or flags not in PROBE_KINDS:
			return []
		network = network_of(record["dst_ip"])
		if network is None:
			return []
		src, dst, port, ts, kind = record["src_ip"], record["dst_ip"], record["dst_port"], record["ts"], PROBE_KINDS[flags]
		key = (src, port, kind, network)
		self._sweep(ts)

		probes = self._probes.setdefault(key, deque())
		probes.append((ts, dst))
		while ts - probes[0][0] > WINDOW_SECONDS:
			_ = probes.popleft()
		hosts = len({target for _, target in probes})
		if hosts < MIN_HOSTS:
			return []

		last = self._last_alert.get(key)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[key] = ts

		service = f"port {port}, {PORT_NAMES[port]}," if port in PORT_NAMES else f"port {port}"
		why = (
			"Trying one service on every device in a network is how a scanner, or a worm spreading itself, looks for "
			+ "machines to break into. It isn't an attack by itself, but normal devices don't do this."
		)
		stealth = kind in STEALTH_KINDS
		if stealth:
			why += " Marked high because it used odd packets that only scanning tools make."
		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": STEALTH_SEVERITY if stealth else SEVERITY,
				"rule": "host_sweep",
				"device": src,
				"title": f"Host sweep on port {port}",
				"what": f"{src} tried {service} on {hosts} different devices in {network} within {WINDOW_SECONDS:g} seconds.",
				"why": why,
				"next": (
					f"Find out which device is {src}. If you don't recognize it, unplug it or remove it from the Wi-Fi. "
					+ "If you do, check it for programs you didn't install, because worms spread this way. "
					+ f"Then make sure the devices it tried need a password on port {port}, or have it turned off."
				),
				"flow_ids": [],
				"evidence": {
					"port": port,
					"hosts": hosts,
					"network": network,
					"kind": kind,
					"window_seconds": WINDOW_SECONDS,
				},
			}
		]

	def _sweep(self, ts: float) -> None:
		"""Forget keys with no probes in the window and alerts past their cooldown, at most once per window of record
		time, so memory follows the active sweeps instead of every key ever seen."""
		if ts - self._last_sweep < WINDOW_SECONDS:
			return
		self._last_sweep = ts
		self._probes = {key: q for key, q in self._probes.items() if ts - q[-1][0] <= WINDOW_SECONDS}
		self._last_alert = {key: t for key, t in self._last_alert.items() if ts - t < COOLDOWN_SECONDS}


def network_of(ip: str) -> str | None:
	"""The /24 (IPv4) or /64 (IPv6) network holding ip, as text like "192.168.1.0/24". None when ip isn't an address."""
	try:
		address = ipaddress.ip_address(ip)
	except ValueError:
		return None
	prefix_len = IPV4_PREFIX_LEN if address.version == 4 else IPV6_PREFIX_LEN
	return str(ipaddress.ip_network(f"{ip}/{prefix_len}", strict=False))

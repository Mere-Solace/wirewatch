"""Beaconing detector: alerts when a local device contacts one outside address and port at very regular intervals, the
way malware checks in with whoever controls it.

It reads flow records. A contact is a new connection the device started, and its time is the flow's ts (first packet).
The sensor ends a long flow every 10 s and starts a new piece of it, so a long download arrives as flow records starting
exactly 10 s apart; a piece that follows one with the same addresses, ports and protocol that ended "active" is the same
connection, not a new contact.
Regularity is the spread of the gaps between contact start times divided by their average (coefficient of variation):
0 is a perfect timer, and random jitter of +-j% gives about j/sqrt(3).

Some beacons are invisible in flow records: a UDP beacon that reuses its source port more often than the sensor's 30 s
UDP idle timeout merges into one flow, and check-ins sent over one connection kept open are one flow.
Like the large transfer detector, it covers only a private IPv4 device and a global IPv4 address.
"""

import bisect
import ipaddress
import statistics
from typing import NamedTuple

from wirewatch.records import Alert, Flow, Proto, Severity, WireRecord

MIN_CONTACTS = 8  # starting guess: 3 or 4 evenly spaced contacts happen by chance; a 60 s beacon reaches 8 in 8 minutes
MAX_GAP_CV = 0.10  # gap spread / average gap; +-j% uniform jitter gives j/sqrt(3), so this allows timers with up to +-17%
MIN_GAP_SECONDS = 5.0  # starting guess: faster repeats are retries, streaming or page loads, not check-ins
MAX_GAP_SECONDS = 3600.0  # starting guess: slower beacons need 8+ hours for MIN_CONTACTS; also how long idle pairs are kept
COOLDOWN_SECONDS = 3600.0  # same as large_transfer: at most one alert per device, address and port an hour
SKIPPED_PORTS = frozenset({123})  # NTP polls a public server on a fixed 64-1024 s schedule by design, on most networks
SEVERITY: Severity = "LOW"  # a regular schedule alone can't tell update checks or mail sync from malware: a sign to check

type BeaconKey = tuple[str, str, int | None, Proto]  # (local device, outside address, outside port, proto)
type ConnectionKey = tuple[str, int | None, str, int | None, Proto]  # (src_ip, src_port, dst_ip, dst_port, proto)


class _Contact(NamedTuple):
	"""One new connection from the device."""

	ts: float
	flow_id: str


class BeaconingDetector:
	def __init__(self) -> None:
		self._contacts: dict[BeaconKey, list[_Contact]] = {}  # key -> last MIN_CONTACTS contacts, oldest ts first
		self._open: dict[ConnectionKey, float] = {}  # connection whose last piece ended "active" -> that piece's ts_end
		self._last_alert: dict[BeaconKey, float] = {}  # key -> ts_end of the flow that alerted
		self._last_sweep: float = float("-inf")  # ts_end of the last _sweep

	def process(self, record: WireRecord) -> list[Alert]:
		"""One alert when a flow record brings a private IPv4 device's last MIN_CONTACTS new connections to one global
		IPv4 address and port to an average gap between MIN_GAP_SECONDS and MAX_GAP_SECONDS whose spread is at most
		MAX_GAP_CV of the average, unless that key had an alert in the last COOLDOWN_SECONDS. After an alert the key
		starts counting again from zero. Time is the flow's ts_end. Every other record: no alerts.
		"""
		if record["type"] != "flow":
			return []
		ends = local_and_remote(record)
		if ends is None:
			return []
		device, remote = ends
		if device != record["src_ip"] or record["dst_port"] in SKIPPED_PORTS:
			return []
		now = record["ts_end"]
		self._sweep(now)

		connection = (record["src_ip"], record["src_port"], record["dst_ip"], record["dst_port"], record["proto"])
		continued = connection in self._open
		if record["end_reason"] == "active":
			self._open[connection] = now
		else:
			_ = self._open.pop(connection, None)
		if continued:
			return []

		key = (device, remote, record["dst_port"], record["proto"])
		contacts = self._contacts.setdefault(key, [])
		bisect.insort(contacts, _Contact(record["ts"], record["flow_id"]), key=lambda c: c.ts)
		if len(contacts) > MIN_CONTACTS:
			del contacts[0]
		if len(contacts) < MIN_CONTACTS:
			return []

		gaps = [later.ts - earlier.ts for earlier, later in zip(contacts, contacts[1:])]
		average_gap = statistics.fmean(gaps)
		if not MIN_GAP_SECONDS <= average_gap <= MAX_GAP_SECONDS:
			return []
		gap_cv = statistics.pstdev(gaps) / average_gap
		if gap_cv > MAX_GAP_CV:
			return []

		last = self._last_alert.get(key)
		if last is not None and now - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[key] = now
		del self._contacts[key]

		port = record["dst_port"]
		evidence: dict[str, str | float | bool] = {
			"remote": remote,
			"proto": record["proto"],
			"contacts": len(contacts),
			"average_gap_seconds": round(average_gap, 1),
			"gap_cv": round(gap_cv, 3),
			"first_ts": contacts[0].ts,
		}
		if port is not None:
			evidence["port"] = port
		port_text = f" on port {port}" if port is not None else ""
		spread_text = "less than 1%" if gap_cv < 0.01 else f"{gap_cv * 100:.0f}%"
		return [
			{
				"type": "alert",
				"v": 1,
				"ts": now,
				"severity": SEVERITY,
				"rule": "beaconing",
				"device": device,
				"title": "Device checking in with an outside address on a regular schedule",
				"what": (
					f"{device} connected to {remote}{port_text} {len(contacts)} times, about every "
					+ f"{format_interval(average_gap)} (the gaps between them varied by only {spread_text} on average)."
				),
				"why": (
					"Many normal programs check in on a timer: software update checks, mail and calendar sync, time sync "
					+ "(NTP), and chat or notification apps. Marked low because a regular schedule alone proves nothing, "
					+ "but it's also how malware checks in with whoever controls it."
				),
				"next": (
					f"Find out what {device} is (its name in your router's device list, or who owns it) and which program "
					+ f"on it talks to {remote}. If it's an app or service you know, you can ignore this. If you don't "
					+ "recognize the device or the program, disconnect it from the network and check it for programs you "
					+ "didn't install."
				),
				"flow_ids": [c.flow_id for c in contacts],
				"evidence": evidence,
			}
		]

	def _sweep(self, now: float) -> None:
		"""Forget pairs and open connections quiet for MAX_GAP_SECONDS and alerts past their cooldown, at most once per
		MAX_GAP_SECONDS of record time, so memory follows the active pairs instead of every pair ever seen."""
		if now - self._last_sweep < MAX_GAP_SECONDS:
			return
		self._last_sweep = now
		self._contacts = {key: c for key, c in self._contacts.items() if now - c[-1].ts <= MAX_GAP_SECONDS}
		self._open = {conn: ts_end for conn, ts_end in self._open.items() if now - ts_end <= MAX_GAP_SECONDS}
		self._last_alert = {key: t for key, t in self._last_alert.items() if now - t < COOLDOWN_SECONDS}


# Same logic as local_and_remote in large_transfer.py; move both to a shared module once that branch merges.
def local_and_remote(flow: Flow) -> tuple[str, str] | None:
	"""(local device, outside address) when exactly one end of flow is a private IPv4 address and the other a global,
	non-multicast IPv4 address. None otherwise, including for IPv6 and for text that isn't an address."""
	try:
		src = ipaddress.ip_address(flow["src_ip"])
		dst = ipaddress.ip_address(flow["dst_ip"])
	except ValueError:
		return None
	if src.version != 4 or dst.version != 4:
		return None
	if src.is_private and dst.is_global and not dst.is_multicast:
		return str(src), str(dst)
	if dst.is_private and src.is_global and not src.is_multicast:
		return str(dst), str(src)
	return None


def format_interval(seconds: float) -> str:
	"""seconds as a rounded interval for an alert: "8 seconds", "1 minute", "15 minutes", "1 hour"."""
	if round(seconds) < 60:
		return f"{round(seconds)} seconds"
	minutes = round(seconds / 60)
	if minutes < 60:
		return "1 minute" if minutes == 1 else f"{minutes} minutes"
	hours = round(seconds / 3600, 1)
	return "1 hour" if hours == 1 else f"{hours:g} hours"

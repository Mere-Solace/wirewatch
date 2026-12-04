"""Large transfer detector: alerts when a local device sends an unusually large amount of data to one outside address.

It reads flow records. The sensor ends a flow every 10 s while it lasts, so one long upload arrives as many flow records;
the bytes the device sent to one outside address are added up over a sliding window of flow end times. Flows count
every packet, so --sample doesn't change the totals.
"Large" is a fixed amount, the same for every device: there is no history of what each device normally sends.

Flow records have no local or remote field, only originator (src_*) and responder (dst_*), so the local device is told
apart by its address: a private IPv4 address sending to a global IPv4 address. The device's sent bytes are orig_bytes
when it started the connection and resp_bytes when the outside address did. LAN-to-LAN copies (both ends private) and
addresses in neither group, such as 100.64.0.0/10 carrier-grade NAT, are skipped.
IPv6 is not covered: most home devices reach the internet over IPv6 with a global address, so the address can't tell
which end is local. That needs a configured list of local networks or a local flag from the sensor.
"""

import ipaddress
from collections import deque
from typing import NamedTuple

from wirewatch.records import Alert, Flow, Severity, WireRecord

MIN_SENT_BYTES = 500_000_000  # starting guess: a 1080p video call sends about 3-4 Mbps, about 280 MB in 10 minutes
WINDOW_SECONDS = 600.0  # starting guess: long enough to add up many 10 s flow records of one upload
COOLDOWN_SECONDS = 3600.0  # starting guess: a backup can run for hours, so one alert per device and address an hour
SEVERITY: Severity = "LOW"  # large uploads are usually backups, sync or calls: a sign to check, not an alarm

type TransferKey = tuple[str, str]  # (local device, outside address)


class _Piece(NamedTuple):
	"""What one flow record added to a transfer."""

	ts_end: float
	sent_bytes: int
	received_bytes: int
	flow_id: str
	remote_port: int | None


class LargeTransferDetector:
	def __init__(self) -> None:
		self._pieces: dict[TransferKey, deque[_Piece]] = {}  # key -> flow pieces, oldest ts_end first
		self._sent_bytes: dict[TransferKey, int] = {}  # key -> sum of sent_bytes in _pieces[key]
		self._last_alert: dict[TransferKey, float] = {}  # key -> ts_end of the flow that alerted
		self._last_sweep: float = float("-inf")  # ts_end of the last _sweep

	def process(self, record: WireRecord) -> list[Alert]:
		"""One alert when a flow record brings the bytes a private IPv4 device sent to one global IPv4 address, over the
		flows that ended within WINDOW_SECONDS, to MIN_SENT_BYTES, unless that device and address had an alert in the
		last COOLDOWN_SECONDS. Time is the flow's ts_end. Every other record: no alerts.
		"""
		if record["type"] != "flow":
			return []
		ends = local_and_remote(record)
		if ends is None:
			return []
		device, remote = ends
		started_by_device = device == record["src_ip"]
		ts = record["ts_end"]
		piece = _Piece(
			ts_end=ts,
			sent_bytes=record["orig_bytes"] if started_by_device else record["resp_bytes"],
			received_bytes=record["resp_bytes"] if started_by_device else record["orig_bytes"],
			flow_id=record["flow_id"],
			remote_port=record["dst_port"] if started_by_device else record["src_port"],
		)
		key = (device, remote)
		self._sweep(ts)

		pieces = self._pieces.setdefault(key, deque())
		pieces.append(piece)
		sent = self._sent_bytes.get(key, 0) + piece.sent_bytes
		while ts - pieces[0].ts_end > WINDOW_SECONDS:
			sent -= pieces.popleft().sent_bytes
		self._sent_bytes[key] = sent
		if sent < MIN_SENT_BYTES:
			return []

		last = self._last_alert.get(key)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[key] = ts

		received = sum(p.received_bytes for p in pieces)
		evidence: dict[str, str | float | bool] = {
			"remote": remote,
			"bytes_sent": sent,
			"bytes_received": received,
			"flows": len(pieces),
			"window_seconds": WINDOW_SECONDS,
		}
		if piece.remote_port is not None:
			evidence["port"] = piece.remote_port
		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": SEVERITY,
				"rule": "large_transfer",
				"device": device,
				"title": "Large upload to an outside address",
				"what": (
					f"{device} sent {format_bytes(sent)} to {remote} in the last {WINDOW_SECONDS / 60:g} minutes, "
					+ f"and got {format_bytes(received)} back."
				),
				"why": (
					"Large uploads are often normal: backups, cloud sync like OneDrive or Google Drive, and video calls "
					+ "can all send this much. Marked low because it's only a sign to check, but it's also what copying "
					+ "files off a device to someone else looks like."
				),
				"next": (
					f"Check what {device} was doing around this time. If a backup, cloud sync, video call or big file "
					+ "share was running, you can ignore this. If nobody was using it, or nothing on it should be "
					+ "sending that much, disconnect it from the network and check it for programs you didn't install."
				),
				"flow_ids": [p.flow_id for p in pieces],
				"evidence": evidence,
			}
		]

	def _sweep(self, ts: float) -> None:
		"""Forget transfers with no flow in the window and alerts past their cooldown, at most once per window of record
		time, so memory follows the active transfers instead of every pair ever seen."""
		if ts - self._last_sweep < WINDOW_SECONDS:
			return
		self._last_sweep = ts
		self._pieces = {key: q for key, q in self._pieces.items() if ts - q[-1].ts_end <= WINDOW_SECONDS}
		self._sent_bytes = {key: sent for key, sent in self._sent_bytes.items() if key in self._pieces}
		self._last_alert = {key: t for key, t in self._last_alert.items() if ts - t < COOLDOWN_SECONDS}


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


def format_bytes(count: int) -> str:
	"""count bytes in decimal units for an alert: "850 KB", "4.1 MB", "612 MB", "1.5 GB"."""
	for unit, size in (("GB", 1_000_000_000), ("MB", 1_000_000), ("KB", 1_000)):
		if count >= size:
			value = count / size
			return f"{value:.1f} {unit}" if value < 10 else f"{value:.0f} {unit}"
	return f"{count} bytes"

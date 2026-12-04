"""Local web dashboard. Analysis code pushes records in with the add_/set_ functions; the page reads GET /api/state."""

import socket
import threading
from collections import deque
from pathlib import Path
from typing import TypedDict

import uvicorn
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from wirewatch.analysis.names import canonical
from wirewatch.records import Alert, Conversation, Health, Packet, Stats

STATIC = Path(__file__).parent / "static"
HOST = "127.0.0.1"  # loopback only, so captured traffic is never reachable from the rest of the network
DEFAULT_PORT = 8000
RECENT = 500  # packets and alerts kept for the page; older ones drop off
STATS_KEPT = 300  # stats records kept for the charts: five minutes at the default one-second interval
NAMES_KEPT = 10_000  # starting guess, as analysis.names.MAX_NAMES: address-to-name entries; the oldest is dropped first

_lock = threading.Lock()
_packets: deque[Packet] = deque(maxlen=RECENT)
_alerts: deque[Alert] = deque(maxlen=RECENT)
_stats: deque[Stats] = deque(maxlen=STATS_KEPT)
_packets_added = 0  # every packet add_packet received, including those that dropped off _packets
_packet_total = 0  # sum of stats packets: every packet the sensor saw, including those dropped off _stats or sampled out
_sample_every = 1  # the app's --sample N
_health: Health | None = None
_conversations: list[Conversation] = []
_names: dict[str, str] = {}  # canonical address -> DNS name; insertion order is age


class State(TypedDict):
	"""Everything the page shows, as GET /api/state returns it. Internal to the server, not a cross-module record."""

	health: Health | None  # None until the first health record
	alerts: list[Alert]  # oldest first, at most RECENT
	conversations: list[Conversation]
	packets: list[Packet]  # oldest first, at most RECENT
	# every packet ever added to packets. The page tells new packets from ones it already drew by this count, not by
	# their content, since a capture can hold two identical packets.
	packets_added: int
	stats: list[Stats]  # oldest first, at most STATS_KEPT
	packet_total: int  # every packet the sensor counted since the app started, from stats records
	# the N of --sample N: packets holds 1 in N IP packets, 1 meaning all of them. Not derivable from stats, whose
	# packets count non-IP frames too, while sampling skips only IP packets.
	sample_every: int
	# DNS name for each address in packets that a DNS answer named, keyed by the address as the packets spell it. Only
	# those addresses, so the reply stays small however many names have been learned.
	names: dict[str, str]


def set_sample_every(sample_every: int) -> None:
	global _sample_every
	with _lock:
		_sample_every = sample_every


def add_packet(packet: Packet) -> None:
	global _packets_added
	with _lock:
		_packets.append(packet)
		_packets_added += 1


def add_alert(alert: Alert) -> None:
	with _lock:
		_alerts.append(alert)


def add_stats(stats: Stats) -> None:
	global _packet_total
	with _lock:
		_stats.append(stats)
		_packet_total += stats["packets"]


def set_health(health: Health) -> None:
	global _health
	with _lock:
		_health = health


def add_names(names: list[tuple[str, str]]) -> None:
	"""Remember (canonical address, name) pairs from analysis.names.DnsNames; a later pair renames its address."""
	if not names:
		return
	with _lock:
		for address, name in names:
			_ = _names.pop(address, None)
			_names[address] = name
		while len(_names) > NAMES_KEPT:
			del _names[next(iter(_names))]


def set_conversations(conversations: list[Conversation]) -> None:
	global _conversations
	with _lock:
		_conversations = list(conversations)


app = FastAPI(title="Wirewatch", summary="Local network health dashboard. The page polls /api/state once a second.")
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/", include_in_schema=False)
def page() -> FileResponse:
	return FileResponse(STATIC / "index.html")


@app.get("/api/state")
def state() -> State:
	"""The current dashboard state: latest health, recent alerts, packets and stats, the conversation list, the count
	of packets added, the packet total, the packet sampling rate, and the DNS names of the packets' addresses."""
	with _lock:
		addresses = {packet[end] for packet in _packets for end in ("src_ip", "dst_ip")}
		return {
			"health": _health,
			"alerts": list(_alerts),
			"conversations": list(_conversations),
			"packets": list(_packets),
			"packets_added": _packets_added,
			"stats": list(_stats),
			"packet_total": _packet_total,
			"sample_every": _sample_every,
			"names": {address: name for address in addresses if (name := _names.get(canonical(address))) is not None},
		}


def bind(port: int | None = None) -> socket.socket:
	"""A listening socket on HOST for make_server.

	port None tries DEFAULT_PORT and falls back to a free port if it is taken; 0 always picks a free port.
	An explicit port that is taken raises OSError.
	"""
	if port is None:
		try:
			return socket.create_server((HOST, DEFAULT_PORT))
		except OSError:
			return socket.create_server((HOST, 0))
	return socket.create_server((HOST, port))


def make_server() -> uvicorn.Server:
	"""A uvicorn server for app. Run it with server.run(sockets=[bind(...)]); set server.should_exit to stop it."""
	# no access log: the page polls every second, which would flood the terminal
	return uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))

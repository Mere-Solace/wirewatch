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

from wirewatch.records import Alert, Conversation, Health, Packet, Stats

STATIC = Path(__file__).parent / "static"
HOST = "127.0.0.1"  # loopback only, so captured traffic is never reachable from the rest of the network
DEFAULT_PORT = 8000
RECENT = 500  # packets and alerts kept for the page; older ones drop off
STATS_KEPT = 300  # stats records kept for the charts: five minutes at the default one-second interval

_lock = threading.Lock()
_packets: deque[Packet] = deque(maxlen=RECENT)
_alerts: deque[Alert] = deque(maxlen=RECENT)
_stats: deque[Stats] = deque(maxlen=STATS_KEPT)
_packet_total = 0  # sum of stats packets: every packet the sensor saw, including those dropped off _stats or sampled out
_health: Health | None = None
_conversations: list[Conversation] = []


class State(TypedDict):
	"""Everything the page shows, as GET /api/state returns it. Internal to the server, not a cross-module record."""

	health: Health | None  # None until the first health record
	alerts: list[Alert]  # oldest first, at most RECENT
	conversations: list[Conversation]
	packets: list[Packet]  # oldest first, at most RECENT
	stats: list[Stats]  # oldest first, at most STATS_KEPT
	packet_total: int  # every packet the sensor counted since the app started, from stats records


def add_packet(packet: Packet) -> None:
	with _lock:
		_packets.append(packet)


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
	"""The current dashboard state: latest health, recent alerts, packets and stats, the conversation list, and the packet total."""
	with _lock:
		return {
			"health": _health,
			"alerts": list(_alerts),
			"conversations": list(_conversations),
			"packets": list(_packets),
			"stats": list(_stats),
			"packet_total": _packet_total,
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

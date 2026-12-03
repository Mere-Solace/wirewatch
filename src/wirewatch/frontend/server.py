"""Local web dashboard. Analysis code pushes records in with the add_/set_ functions; the page reads GET /api/state."""

import json
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import override

from wirewatch.records import Alert, Conversation, Health, Packet, Stats

STATIC = Path(__file__).parent / "static"
DEFAULT_PORT = 8000
RECENT = 500  # packets and alerts kept for the page; older ones drop off
STATS_KEPT = 300  # stats records kept for the charts: five minutes at the default one-second interval

_lock = threading.Lock()
_packets: deque[Packet] = deque(maxlen=RECENT)
_alerts: deque[Alert] = deque(maxlen=RECENT)
_stats: deque[Stats] = deque(maxlen=STATS_KEPT)
_health: Health | None = None
_conversations: list[Conversation] = []


def add_packet(packet: Packet) -> None:
	with _lock:
		_packets.append(packet)


def add_alert(alert: Alert) -> None:
	with _lock:
		_alerts.append(alert)


def add_stats(stats: Stats) -> None:
	with _lock:
		_stats.append(stats)


def set_health(health: Health) -> None:
	global _health
	with _lock:
		_health = health


def set_conversations(conversations: list[Conversation]) -> None:
	global _conversations
	with _lock:
		_conversations = list(conversations)


def _state() -> bytes:
	with _lock:
		state = {
			"health": _health,
			"alerts": list(_alerts),
			"conversations": _conversations,
			"packets": list(_packets),
			"stats": list(_stats),
		}
	return json.dumps(state).encode()


class _Handler(BaseHTTPRequestHandler):
	def do_GET(self) -> None:
		if self.path == "/":
			body, content_type = (STATIC / "index.html").read_bytes(), "text/html"
		elif self.path == "/api/state":
			body, content_type = _state(), "application/json"
		else:
			self.send_error(404)
			return

		self.send_response(200)
		self.send_header("Content-Type", f"{content_type}; charset=utf-8")
		self.send_header("Content-Length", str(len(body)))
		self.end_headers()
		_ = self.wfile.write(body)

	@override
	def log_message(self, format: str, *args: object) -> None:
		pass  # the page polls every second, which would flood the terminal


def serve(port: int | None = None) -> ThreadingHTTPServer:
	"""Start the dashboard in a background thread and return the server.

	port None tries DEFAULT_PORT and falls back to a free port if it is taken; 0 always picks a free port.
	An explicit port that is taken raises OSError.
	"""
	# 127.0.0.1 only, so captured traffic is never reachable from the rest of the network
	if port is None:
		try:
			server = ThreadingHTTPServer(("127.0.0.1", DEFAULT_PORT), _Handler)
		except OSError:
			server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
	else:
		server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
	threading.Thread(target=server.serve_forever, daemon=True).start()
	return server


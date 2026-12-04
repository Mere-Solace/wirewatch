import importlib
import socket
from collections.abc import Iterator
from types import ModuleType
from typing import cast

import pytest
from fastapi.testclient import TestClient

import wirewatch.frontend.server as server_module
from builders import make_packet, make_stats  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package
from wirewatch.records import Alert, Conversation, Health, Packet, Stats


def make_alert(ts: float = 100.0) -> Alert:
	return {
		"type": "alert",
		"v": 1,
		"ts": ts,
		"severity": "MEDIUM",
		"rule": "port_scan",
		"device": "192.168.1.50",
		"title": "Port scan detected",
		"what": "192.168.1.50 tried 214 different ports on 192.168.1.20 within 10 seconds.",
		"why": "Trying many ports quickly is typical of a tool searching for open services.",
		"next": "Check whether you recognize this device. If not, disconnect it from the network.",
		"flow_ids": [],
		"evidence": {"ports": 214, "seconds": 10, "target": "192.168.1.20"},
	}


def make_health() -> Health:
	return {"type": "health", "v": 1, "ts": 100.0, "score": 82, "cause": "DNS lookups are failing more than usual.",
	        "segments": [], "handshake_rtt_ms": 24.5, "retransmissions": 3, "dns_failures": 7}


def make_conversation() -> Conversation:
	return {"type": "conversation", "v": 1, "device": "192.168.1.20", "maker": "Apple", "name": "www.google.com",
	        "proto": "tcp", "bytes": 51200, "packets": 64, "category": "web",
	        "reason": "HTTPS to www.google.com, 50 KB.", "flow_ids": ["1"], "ports": [443]}


# what index.html loads; the ES modules under static/js are found by globbing
PAGE_ASSETS = [
	"/static/style.css",
	"/static/app.js",
	"/static/vendor/uplot-1.6.32/uPlot.iife.min.js",
	"/static/vendor/uplot-1.6.32/uPlot.min.css",
]


@pytest.fixture
def server() -> Iterator[tuple[ModuleType, TestClient]]:
	# reload so each test starts with empty module state and a fresh app
	module = importlib.reload(server_module)
	with TestClient(module.app) as client:
		yield module, client


def get_state(client: TestClient) -> dict[str, object]:
	response = client.get("/api/state")
	assert response.status_code == 200
	return response.json()


def test_state_is_empty_before_any_records(server: tuple[ModuleType, TestClient]) -> None:
	_, client = server
	assert get_state(client) == {
		"health": None,
		"alerts": [],
		"conversations": [],
		"packets": [],
		"packets_added": 0,
		"stats": [],
		"packet_total": 0,
		"sample_every": 1,
		"names": {},
	}


def test_state_returns_every_record_kind(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	module.add_alert(make_alert())
	module.set_health(make_health())
	module.set_conversations([make_conversation()])

	state = get_state(client)
	assert state["alerts"] == [make_alert()]
	assert state["health"] == make_health()
	assert state["conversations"] == [make_conversation()]


def test_alerts_keep_only_the_most_recent(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	for i in range(module.RECENT + 5):
		module.add_alert(make_alert(ts=float(i)))

	alerts = cast(list[Alert], get_state(client)["alerts"])
	assert len(alerts) == module.RECENT
	assert alerts[0]["ts"] == 5.0


def test_stats_keep_only_the_most_recent(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	for i in range(module.STATS_KEPT + 5):
		module.add_stats(make_stats(ts=float(i)))

	stats = cast(list[Stats], get_state(client)["stats"])
	assert len(stats) == module.STATS_KEPT
	assert stats[0]["ts"] == 5.0
	assert stats[-1] == make_stats(ts=float(module.STATS_KEPT + 4))


def test_packet_total_counts_stats_that_dropped_off(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	for i in range(module.STATS_KEPT + 5):
		module.add_stats(make_stats(ts=float(i), packets=10))

	assert get_state(client)["packet_total"] == (module.STATS_KEPT + 5) * 10


def test_packets_added_counts_packets_that_dropped_off(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	for _ in range(module.RECENT + 5):
		module.add_packet(make_packet())  # identical packets still count one each

	state = get_state(client)
	assert len(cast(list[Packet], state["packets"])) == module.RECENT
	assert state["packets_added"] == module.RECENT + 5


def test_state_carries_the_sampling_rate(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	module.set_sample_every(100)
	assert get_state(client)["sample_every"] == 100


def test_page_static_files_and_unknown_path(server: tuple[ModuleType, TestClient]) -> None:
	_, client = server
	page = client.get("/")
	assert page.status_code == 200
	assert page.headers["content-type"].startswith("text/html")
	assert "/api/state" in page.text
	assert client.get("/static/index.html").text == page.text
	for asset in PAGE_ASSETS:
		assert asset in page.text
	assert client.get("/nope").status_code == 404
	assert client.get("/static/nope.css").status_code == 404


def test_every_script_and_stylesheet_is_served(server: tuple[ModuleType, TestClient]) -> None:
	_, client = server
	modules = [f"/static/js/{path.name}" for path in sorted((server_module.STATIC / "js").glob("*.js"))]
	assert modules, "the page's modules should be in static/js"
	for asset in [*PAGE_ASSETS, *modules]:
		response = client.get(asset)
		assert response.status_code == 200, asset
		assert response.headers["content-type"].startswith("text/css" if asset.endswith(".css") else "text/javascript"), asset


def test_state_does_not_pass_records_that_break_their_type(server: tuple[ModuleType, TestClient]) -> None:
	module, _ = server
	module.add_stats(cast(Stats, cast(object, {**make_stats(), "bytes": "many"})))
	# the response model checks the records against records.py, so a bad record fails loudly instead of reaching the page
	with TestClient(module.app, raise_server_exceptions=False) as client:
		assert client.get("/api/state").status_code == 500


def test_docs_list_the_state_endpoint_and_record_shapes(server: tuple[ModuleType, TestClient]) -> None:
	_, client = server
	schema = client.get("/openapi.json").json()
	assert "/api/state" in schema["paths"]
	assert {"State", "Alert", "Health", "Conversation", "Packet", "Stats"} <= schema["components"]["schemas"].keys()
	assert client.get("/docs").status_code == 200


def test_bind_listens_on_loopback_only() -> None:
	with server_module.bind(0) as listener:
		assert listener.getsockname()[0] == "127.0.0.1"


def test_default_port_falls_back_when_taken(monkeypatch: pytest.MonkeyPatch) -> None:
	with socket.socket() as taken:
		taken.bind(("127.0.0.1", 0))
		taken.listen()
		monkeypatch.setattr(server_module, "DEFAULT_PORT", taken.getsockname()[1])

		with server_module.bind() as listener:
			assert listener.getsockname()[1] != server_module.DEFAULT_PORT


def test_explicit_port_that_is_taken_raises() -> None:
	with socket.socket() as taken:
		taken.bind(("127.0.0.1", 0))
		taken.listen()
		with pytest.raises(OSError):
			_ = server_module.bind(taken.getsockname()[1])


def test_names_cover_only_the_addresses_in_packets(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	module.add_packet(make_packet(src_ip="192.168.1.20", dst_ip="2001:db8::1"))
	module.add_names([("2001:db8::1", "v6.example"), ("203.0.113.9", "elsewhere.example")])
	assert get_state(client)["names"] == {"2001:db8::1": "v6.example"}


def test_names_match_an_address_spelled_differently(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	module.add_packet(make_packet(src_ip="192.168.1.20", dst_ip="2001:0db8:0:0::1"))
	module.add_names([("2001:db8::1", "v6.example")])
	assert get_state(client)["names"] == {"2001:0db8:0:0::1": "v6.example"}


def test_a_later_name_replaces_an_earlier_one(server: tuple[ModuleType, TestClient]) -> None:
	module, client = server
	module.add_packet(make_packet(dst_ip="203.0.113.1"))
	module.add_names([("203.0.113.1", "a.example")])
	module.add_names([("203.0.113.1", "b.example")])
	assert get_state(client)["names"] == {"203.0.113.1": "b.example"}


def test_oldest_name_is_dropped_past_the_limit(server: tuple[ModuleType, TestClient], monkeypatch: pytest.MonkeyPatch) -> None:
	module, client = server
	monkeypatch.setattr(module, "NAMES_KEPT", 1)
	module.add_packet(make_packet(src_ip="203.0.113.1", dst_ip="203.0.113.2"))
	module.add_names([("203.0.113.1", "a.example"), ("203.0.113.2", "b.example")])
	assert get_state(client)["names"] == {"203.0.113.2": "b.example"}

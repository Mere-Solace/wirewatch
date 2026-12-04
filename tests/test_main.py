import importlib
import threading
from collections.abc import Generator, Iterator
from types import ModuleType

import pytest
from builders import make_dns, make_flow, make_packet, make_stats  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package
from fastapi.testclient import TestClient

import wirewatch.frontend.server as server_module
from wirewatch.records import WireRecord

# main.py lists capture interfaces through the compiled extension, so importing it needs the built package
_ = pytest.importorskip("wirewatch.backend._wirewatch", reason="needs the compiled extension: run uv sync to build it")
from wirewatch.frontend import main  # noqa: E402


@pytest.fixture
def client() -> Iterator[TestClient]:
	# reload so each test starts with empty server state; main sees it through the same module object
	module: ModuleType = importlib.reload(server_module)
	with TestClient(module.app) as test_client:
		yield test_client


def stream(records: list[WireRecord]) -> Generator[WireRecord]:
	yield from records


def conversations(client: TestClient) -> list[dict[str, object]]:
	response = client.get("/api/state")
	assert response.status_code == 200
	return response.json()["conversations"]


def test_a_flow_named_by_dns_reaches_the_conversation_list(client: TestClient) -> None:
	records: list[WireRecord] = [make_dns(), make_flow(), make_stats()]
	main.run_capture(stream(records), threading.Event(), server_module.make_server(), replay=True)
	[conversation] = conversations(client)
	assert conversation["device"] == "192.168.1.20"
	assert conversation["name"] == "www.google.com"
	assert conversation["bytes"] == make_flow()["orig_bytes"] + make_flow()["resp_bytes"]


def test_totals_held_back_at_the_end_of_the_stream_are_still_shown(client: TestClient) -> None:
	first = make_flow()
	# within the same second of record time as the first, so only the end-of-stream flush can show it
	second = make_flow(ts=first["ts"] + 0.1, ts_end=first["ts_end"] + 0.1, orig_bytes=100, resp_bytes=0)
	main.run_capture(stream([first, second]), threading.Event(), server_module.make_server(), replay=True)
	[conversation] = conversations(client)
	assert conversation["bytes"] == first["orig_bytes"] + first["resp_bytes"] + 100


def test_health_from_the_records_reaches_the_dashboard(client: TestClient) -> None:
	records: list[WireRecord] = [make_dns(), make_flow(), make_stats()]
	main.run_capture(stream(records), threading.Event(), server_module.make_server(), replay=True)
	health = client.get("/api/state").json()["health"]
	assert health["cause"].startswith("Nothing looks wrong")
	assert health["handshake_rtt_ms"] == make_flow()["handshake_rtt_ms"]
	assert [segment["name"] for segment in health["segments"]] == ["this_pc", "internet", "dns"]


def test_dns_names_reach_the_packet_list(client: TestClient) -> None:
	records: list[WireRecord] = [make_dns(qname="a.example", answers=["203.0.113.1"]), make_packet(dst_ip="203.0.113.1")]
	main.run_capture(stream(records), threading.Event(), server_module.make_server(), replay=True)
	assert client.get("/api/state").json()["names"] == {"203.0.113.1": "a.example"}

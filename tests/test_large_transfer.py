from builders import make_flow, make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.large_transfer import (
	COOLDOWN_SECONDS,
	MIN_SENT_BYTES,
	SEVERITY,
	WINDOW_SECONDS,
	LargeTransferDetector,
	format_bytes,
	local_and_remote,
)
from wirewatch.records import Alert

DEVICE = "192.168.1.20"
REMOTE = "142.250.80.46"  # the make_flow() default; documentation addresses are not global, so they cannot stand in
PIECE_SECONDS = 10.0  # the sensor ends a long flow every 10 s and starts a new one
PIECES = 10  # pieces per upload() call
PIECE_BYTES = MIN_SENT_BYTES // PIECES  # PIECES pieces reach MIN_SENT_BYTES exactly


def upload(
	detector: LargeTransferDetector,
	start: float = 0.0,
	pieces: int = PIECES,
	piece_bytes: int = PIECE_BYTES,
	gap: float = PIECE_SECONDS,
	device: str = DEVICE,
	remote: str = REMOTE,
	started_by_device: bool = True,
	first_flow_id: int = 1,
) -> list[Alert]:
	"""Alerts from an upload of piece_bytes per flow record from device to remote, one record ending every gap
	seconds from start + gap. The device starts the connection, or remote does when started_by_device is False."""
	alerts: list[Alert] = []
	for i in range(pieces):
		ts_end = start + (i + 1) * gap
		ends = {"src_ip": device, "dst_ip": remote, "src_port": 51514, "dst_port": 443}
		sizes = {"orig_bytes": piece_bytes, "resp_bytes": piece_bytes // 100}
		if not started_by_device:
			ends = {"src_ip": remote, "dst_ip": device, "src_port": 443, "dst_port": 51514}
			sizes = {"orig_bytes": piece_bytes // 100, "resp_bytes": piece_bytes}
		flow = make_flow(
			flow_id=str(first_flow_id + i), ts=ts_end - PIECE_SECONDS, ts_end=ts_end, end_reason="active", **ends, **sizes
		)
		alerts += detector.process(flow)
	return alerts


def test_alerts_on_upload() -> None:
	[alert] = upload(LargeTransferDetector())
	assert alert["rule"] == "large_transfer"
	assert alert["severity"] == SEVERITY
	assert alert["device"] == DEVICE
	assert alert["flow_ids"] == [str(n) for n in range(1, PIECES + 1)]
	assert alert["evidence"] == {
		"remote": REMOTE,
		"bytes_sent": MIN_SENT_BYTES,
		"bytes_received": MIN_SENT_BYTES // 100,
		"flows": PIECES,
		"window_seconds": WINDOW_SECONDS,
		"port": 443,
	}
	assert alert["what"] == f"{DEVICE} sent 500 MB to {REMOTE} in the last 10 minutes, and got 5.0 MB back."
	assert "backups" in alert["why"]
	assert f"Check what {DEVICE} was doing" in alert["next"]


def test_alerts_when_remote_started_the_connection() -> None:
	# a device answering an outside connection sends its data as resp_bytes
	[alert] = upload(LargeTransferDetector(), started_by_device=False)
	assert alert["device"] == DEVICE
	assert alert["evidence"]["remote"] == REMOTE
	assert alert["evidence"]["bytes_sent"] == MIN_SENT_BYTES
	assert alert["evidence"]["port"] == 443


def test_quiet_below_min_sent_bytes() -> None:
	assert upload(LargeTransferDetector(), piece_bytes=PIECE_BYTES - 1) == []


def test_quiet_when_spread_past_window() -> None:
	# PIECES pieces spread over twice the window: the window never holds more than about half of them
	assert upload(LargeTransferDetector(), gap=2 * WINDOW_SECONDS / PIECES) == []


def test_quiet_on_download() -> None:
	detector = LargeTransferDetector()
	flows = [
		make_flow(flow_id=str(i), ts_end=i * PIECE_SECONDS, orig_bytes=PIECE_BYTES // 100, resp_bytes=PIECE_BYTES)
		for i in range(PIECES * 2)
	]
	assert [a for f in flows for a in detector.process(f)] == []


def test_quiet_on_lan_copy() -> None:
	assert upload(LargeTransferDetector(), remote="192.168.1.30", pieces=PIECES * 2) == []


def test_quiet_on_ipv6() -> None:
	assert upload(LargeTransferDetector(), device="2001:db8::20", remote="2001:4860::8888", pieces=PIECES * 2) == []


def test_quiet_on_multicast_and_cgnat() -> None:
	detector = LargeTransferDetector()
	assert upload(detector, remote="239.255.255.250", pieces=PIECES * 2) == []
	assert upload(detector, remote="100.64.0.1", pieces=PIECES * 2) == []


def test_quiet_when_split_across_remotes() -> None:
	detector = LargeTransferDetector()
	alerts = upload(detector, pieces=PIECES - 1) + upload(detector, remote="151.101.1.69", pieces=PIECES - 1)
	assert alerts == []


def test_ignores_other_records() -> None:
	assert LargeTransferDetector().process(make_packet(frame_len=MIN_SENT_BYTES)) == []


def test_cooldown() -> None:
	detector = LargeTransferDetector()
	assert len(upload(detector)) == 1
	assert upload(detector, start=WINDOW_SECONDS * 2) == []
	assert len(upload(detector, start=COOLDOWN_SECONDS + WINDOW_SECONDS)) == 1


def test_each_device_and_remote_alerts_separately() -> None:
	detector = LargeTransferDetector()
	alerts = upload(detector) + upload(detector, device="192.168.1.21") + upload(detector, remote="151.101.1.69")
	assert [(a["device"], a["evidence"]["remote"]) for a in alerts] == [
		(DEVICE, REMOTE),
		("192.168.1.21", REMOTE),
		(DEVICE, "151.101.1.69"),
	]


def test_no_port_for_icmp() -> None:
	detector = LargeTransferDetector()
	flows = [
		make_flow(flow_id=str(i), ts_end=i * PIECE_SECONDS, proto="icmp", src_port=None, dst_port=None, orig_bytes=PIECE_BYTES)
		for i in range(PIECES)
	]
	[alert] = [a for f in flows for a in detector.process(f)]
	assert "port" not in alert["evidence"]


def test_local_and_remote() -> None:
	assert local_and_remote(make_flow(src_ip=DEVICE, dst_ip=REMOTE)) == (DEVICE, REMOTE)
	assert local_and_remote(make_flow(src_ip=REMOTE, dst_ip=DEVICE)) == (DEVICE, REMOTE)
	assert local_and_remote(make_flow(src_ip=DEVICE, dst_ip="10.0.0.5")) is None
	assert local_and_remote(make_flow(src_ip="2001:db8::20", dst_ip="2001:4860::8888")) is None
	assert local_and_remote(make_flow(src_ip="not an address")) is None


def test_format_bytes() -> None:
	assert format_bytes(512) == "512 bytes"
	assert format_bytes(850_000) == "850 KB"
	assert format_bytes(4_100_000) == "4.1 MB"
	assert format_bytes(612_000_000) == "612 MB"
	assert format_bytes(1_500_000_000) == "1.5 GB"


def test_forgets_idle_transfers() -> None:
	detector = LargeTransferDetector()
	_ = upload(detector, pieces=PIECES - 1)
	# a flow from another device long after the window sweeps the first transfer away
	_ = detector.process(make_flow(src_ip="192.168.1.21", ts_end=WINDOW_SECONDS * 10))
	assert (DEVICE, REMOTE) not in detector._pieces  # pyright: ignore[reportPrivateUsage] -- checking memory is freed
	assert (DEVICE, REMOTE) not in detector._sent_bytes  # pyright: ignore[reportPrivateUsage] -- checking memory is freed

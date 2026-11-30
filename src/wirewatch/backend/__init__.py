"""Packet-capture backend: device listing (pybind11) + capture (sensor subprocess)."""

import contextlib
import json
import os
import subprocess
from collections.abc import Generator
from importlib import resources
from pathlib import Path
from typing import TypedDict, cast

from ._wirewatch import default_device, list_devices

__all__ = ["default_device", "list_devices", "capture_packets"]

# Starting guess: long enough for the sensor to stop a capture and flush its output.
SENSOR_STOP_TIMEOUT_SECONDS = 5.0

def _sensor_path() -> Path:
	override = os.environ.get("WIREWATCH_SENSOR")
	if override:
		return Path(override)
	else:
		return Path(str(resources.files("wirewatch.backend") / "bin" / "sensor"))


class Packet(TypedDict):
	src: str
	dst: str
	frame_len: int
	cap_len: int
	tv_sec: int
	tv_nsec: int

def _stop_sensor(proc: subprocess.Popen[str]) -> None:
	# Closing stdin is how a live capture is told to stop.
	if proc.stdin is not None:
		with contextlib.suppress(BrokenPipeError):
			proc.stdin.close()
	try:
		_ = proc.wait(timeout=SENSOR_STOP_TIMEOUT_SECONDS)
	except subprocess.TimeoutExpired:
		proc.kill()
		_ = proc.wait()
	if proc.stdout is not None:
		proc.stdout.close()


def capture_packets(interface: str | None = None, pcap: Path | None = None) -> Generator[Packet]:
	"""Yield packets from a live interface or a pcap file; pass exactly one.

	Live capture runs until the generator is closed. Closing it stops the sensor.
	"""
	if interface is not None and pcap is None:
		source = ["--interface", interface]
	elif pcap is not None and interface is None:
		source = ["--read", str(pcap)]
	else:
		raise ValueError("capture_packets needs exactly one of interface or pcap. Pass an interface name to capture live, or a pcap path to replay a file.")

	command = [str(_sensor_path()), *source]
	print("-----------------------------------------")
	proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
	try:
		assert proc.stdout is not None
		for line in proc.stdout:
			print(line)
			yield cast(Packet, json.loads(line))
	finally:
		_stop_sensor(proc)

	if proc.returncode != 0:
		raise RuntimeError(f"sensor exited with code {proc.returncode}")

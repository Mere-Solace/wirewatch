"""Runs the sensor executable as a subprocess and reads its output."""

import contextlib
import os
import subprocess
from collections.abc import Generator
from importlib import resources
from pathlib import Path

from wirewatch.backend.parse import parse_line
from wirewatch.records import WireRecord

# Starting guess: long enough for the sensor to stop a capture and flush its output.
SENSOR_STOP_TIMEOUT_SECONDS = 5.0

def _sensor_path() -> Path:
	override = os.environ.get("WIREWATCH_SENSOR")
	if override:
		return Path(override)
	else:
		return Path(str(resources.files("wirewatch.backend") / "bin" / "sensor"))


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


def read_records(
	interface: str | None = None,
	pcap: Path | None = None,
	sample_every: int = 1,
	realtime: bool = False,
	capture_filter: str | None = None,
	write: Path | None = None,
) -> Generator[WireRecord]:
	"""Yield the sensor's records from a live interface or a pcap file; pass exactly one.

	sample_every N asks the sensor for 1 in N packet records, counting the rest in stats.sampled_out; flow, dns, arp
	and stats records still cover every packet. The sensor accepts 1 to 1000000 and exits with an error otherwise.

	realtime replays pcap at the pace it was captured instead of as fast as it can be read; pcap only.

	capture_filter is a BPF expression, such as "tcp port 443"; the sensor sees only the packets that match it, so every
	record covers only those. write saves every packet that passes the filter to a classic pcap file whose name ends
	in .pcap. The sensor exits with an error for a filter that is not valid BPF or a write path it cannot create.

	Lines that are not valid records are logged and skipped (see parse.parse_line). Live capture runs until the
	generator is closed, and closing it stops the sensor. Raises RuntimeError if the sensor exits with an error.
	"""
	if realtime and pcap is None:
		raise ValueError("read_records got realtime without pcap. A live capture is already in real time; pass realtime only with a pcap to replay.")
	if interface is not None and pcap is None:
		source = ["--interface", interface]
	elif pcap is not None and interface is None:
		source = ["--read", str(pcap), *(["--realtime"] if realtime else [])]
	else:
		raise ValueError("read_records needs exactly one of interface or pcap. Pass an interface name to capture live, or a pcap path to replay a file.")

	command = [
		str(_sensor_path()),
		*source,
		"--sample",
		str(sample_every),
		*(["--filter", capture_filter] if capture_filter else []),
		*(["--write", str(write)] if write is not None else []),
	]
	proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
	try:
		assert proc.stdout is not None
		for line in proc.stdout:
			record = parse_line(line)
			if record is not None:
				yield record
	finally:
		_stop_sensor(proc)

	if proc.returncode != 0:
		raise RuntimeError(
			f"The sensor exited with code {proc.returncode}; its own message is above. "
			+ "Check that it has capture permission (start the app with uv run scripts/dev.py), "
			+ "that the interface exists, that the --read file is a pcap, that a --filter is valid BPF, "
			+ "or that the --write folder exists."
		)

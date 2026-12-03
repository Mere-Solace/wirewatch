"""Stress the sensor's output queue: flood loopback while the reader stops reading, and check the loss is counted.

Runs the sensor live on the loopback interface, floods it with UDP from several processes, reads its output, stops
reading for a while, then reads again. Passes when:
- every line the sensor wrote parses as a wire record
- stats records kept arriving once a second through the stall, so capture and ticks never blocked
- drops_output counted the records lost while the reader was stalled
- packet records from after the stall arrive, so output recovered
- the sensor stopped within the backend's stop timeout once stdin closed

Usage:  uv run scripts/stress_output.py [--stall-seconds 10] [--senders 4]
Needs a sensor with capture permission: run uv run scripts/dev.py once first, which builds it and grants it.
Sends only to 127.0.0.1, to a socket this script opens.
"""

import argparse
import multiprocessing
import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from wirewatch.backend.parse import parse_line
from wirewatch.backend.sensor import SENSOR_STOP_TIMEOUT_SECONDS
from wirewatch.records import Stats

REPO = Path(__file__).resolve().parent.parent
LOOPBACK = "lo0" if sys.platform == "darwin" else "lo"
PAYLOAD = b"x" * 64  # starting guess: small datagrams, so the flood is many packets rather than many bytes
# starting guess: one-second stats with up to ~100 ms tick lateness, plus scheduling noise on a loaded machine
MAX_STATS_GAP_SECONDS = 1.5
STARTUP_TIMEOUT_SECONDS = 10.0


@dataclass
class Run:
	lines: int = 0
	rejected: list[str] = field(default_factory=list)
	stats: list[Stats] = field(default_factory=list)
	packets_after_stall: int = 0


def find_sensor() -> Path:
	override = os.environ.get("WIREWATCH_SENSOR")
	if override:
		return Path(override)
	candidates = [path for path in (REPO / "build").glob("*/bin/**/sensor") if path.is_file()]
	if not candidates:
		sys.exit("stress_output.py: no sensor under build/*/bin. Run uv run scripts/dev.py once to build it.")
	return max(candidates, key=lambda path: path.stat().st_mtime)


def flood(port: int, stop_at: float) -> None:
	"""Send datagrams to 127.0.0.1:port as fast as one process can until stop_at (time.monotonic())."""
	with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
		while time.monotonic() < stop_at:
			for _ in range(1000):
				try:
					_ = sender.sendto(PAYLOAD, ("127.0.0.1", port))
				except (BlockingIOError, ConnectionRefusedError):
					pass  # the sink's buffer is full; the packet was still captured on its way


def read_until(out: IO[str], run: Run, deadline: float, stall_end_wall: float | None) -> None:
	"""Read lines into run until deadline (time.monotonic()), or end of output."""
	while time.monotonic() < deadline:
		line = out.readline()
		if not line:
			return
		record_line(line, run, stall_end_wall)


def record_line(line: str, run: Run, stall_end_wall: float | None) -> None:
	"""Parse line into run. With stall_end_wall (epoch seconds), counts packet records stamped after it."""
	run.lines += 1
	record = parse_line(line)
	if record is None:
		run.rejected.append(line[:200])
	elif record["type"] == "stats":
		run.stats.append(record)
	elif record["type"] == "packet" and stall_end_wall is not None and record["ts"] > stall_end_wall:
		run.packets_after_stall += 1


def check(run: Run, returncode: int | None, stop_seconds: float, stall: tuple[float, float]) -> list[str]:
	"""Failure messages, empty when everything held."""
	failures: list[str] = []
	if run.rejected:
		failures.append(f"{len(run.rejected)} lines did not parse, e.g. {run.rejected[0]!r}")
	if returncode != 0:
		failures.append(f"sensor exited with {returncode}, expected 0")
	if stop_seconds > SENSOR_STOP_TIMEOUT_SECONDS:
		failures.append(f"sensor took {stop_seconds:.1f} s to stop, over the backend's {SENSOR_STOP_TIMEOUT_SECONDS} s")
	gaps = [later["ts"] - earlier["ts"] for earlier, later in zip(run.stats, run.stats[1:])]
	if not gaps or max(gaps) > MAX_STATS_GAP_SECONDS:
		failures.append(f"stats stopped arriving: largest gap {max(gaps, default=0):.2f} s")
	stall_start, stall_end = stall
	during = [stats for stats in run.stats if stall_start < stats["ts"] <= stall_end]
	if not during or min(stats["packets"] for stats in during) == 0:
		failures.append("capture stopped counting packets during the stall")
	if sum(stats["drops_output"] for stats in run.stats) == 0:
		failures.append("drops_output stayed 0 although the reader stalled; flood harder (--senders)")
	if run.packets_after_stall == 0:
		failures.append("no packet records from after the stall arrived; output did not recover")
	return failures


def report(run: Run, stop_seconds: float, elapsed: float) -> None:
	counted = sum(stats["packets"] for stats in run.stats)
	print(f"packets captured  {counted:>12,}  ({counted / elapsed:,.0f}/s)")
	print(f"lines read        {run.lines:>12,}")
	print(f"drops_output      {sum(stats['drops_output'] for stats in run.stats):>12,}")
	print(f"drops_kernel      {sum(stats['drops_kernel'] for stats in run.stats):>12,}")
	print(f"stats records     {len(run.stats):>12,}")
	print(f"after the stall   {run.packets_after_stall:>12,}  packet records")
	print(f"stop time         {stop_seconds:>12.2f}  s")


def main() -> None:
	parser = argparse.ArgumentParser(description="Flood loopback while the reader stalls; check the sensor counts the loss.")
	_ = parser.add_argument("--read-seconds", type=float, default=3.0, help="read before and after the stall")
	_ = parser.add_argument("--stall-seconds", type=float, default=10.0, help="stop reading for this long")
	_ = parser.add_argument("--senders", type=int, default=4, help="flooding processes")
	args = parser.parse_args()
	read_seconds: float = args.read_seconds
	stall_seconds: float = args.stall_seconds
	senders: int = args.senders

	with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
		sink.bind(("127.0.0.1", 0))  # never read: only gives the flood a destination that exists
		port: int = sink.getsockname()[1]
		proc = subprocess.Popen(
			[str(find_sensor()), "--interface", LOOPBACK], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
		)
		assert proc.stdin is not None and proc.stdout is not None  # both are PIPE
		run = Run()
		# the first stats record means capture is running
		start = time.monotonic()
		while not run.stats and time.monotonic() < start + STARTUP_TIMEOUT_SECONDS:
			line = proc.stdout.readline()
			if not line:
				break
			record_line(line, run, None)
		if not run.stats:
			proc.kill()
			sys.exit("stress_output.py: no stats record from the sensor; does it have capture permission?")

		total_seconds = read_seconds * 2 + stall_seconds
		flood_end = time.monotonic() + total_seconds
		workers = [multiprocessing.Process(target=flood, args=(port, flood_end)) for _ in range(senders)]
		for worker in workers:
			worker.start()

		started_wall = time.time()
		read_until(proc.stdout, run, time.monotonic() + read_seconds, None)
		stall_start_wall = time.time()
		print(f"reading stalled for {stall_seconds:g} s", file=sys.stderr)
		time.sleep(stall_seconds)
		stall_end_wall = time.time()
		read_until(proc.stdout, run, time.monotonic() + read_seconds, stall_end_wall)
		for worker in workers:
			worker.join()

		proc.stdin.close()  # how the backend stops a live capture
		stop_started = time.monotonic()
		for line in proc.stdout:
			record_line(line, run, stall_end_wall)
		returncode = proc.wait(timeout=SENSOR_STOP_TIMEOUT_SECONDS * 2)
		stop_seconds = time.monotonic() - stop_started

	report(run, stop_seconds, time.time() - started_wall)
	failures = check(run, returncode, stop_seconds, (stall_start_wall, stall_end_wall))
	for failure in failures:
		print(f"FAIL: {failure}", file=sys.stderr)
	if failures:
		sys.exit(1)
	print("PASS")


if __name__ == "__main__":
	main()

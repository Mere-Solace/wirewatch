# /// script
# requires-python = ">=3.14"
# dependencies = []
# ///
"""Run the demo: replay the threat pcaps in testdata/pcap/ through the app, one scenario after another.

Usage (from anywhere in the repo):  uv run scripts/demo.py [SCENARIO ...] [--fast] [--port N] [--no-browser]
With no scenarios it runs all of them in DEFAULT_ORDER. --list shows them.

Every scenario runs the app through scripts/dev.py on the same dashboard port, so one browser tab follows the whole
demo; the script opens it once. Short scenarios replay at captured speed (--realtime), so alerts arrive while you
talk; long ones replay as fast as possible. After each replay the script reads /api/state and says whether the
expected alerts arrived, then waits for Enter before the next scenario. The dashboard stays up until then.
"""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEV = REPO / "scripts" / "dev.py"
PCAPS = REPO / "testdata" / "pcap"
DEFAULT_PORT = 8000  # the app's own default, so a bookmarked tab still works
STATE_TIMEOUT_SECONDS = 5.0
STOP_TIMEOUT_SECONDS = 10.0  # the app's own stop takes up to 7 s (frontend/main.py CAPTURE_STOP_TIMEOUT_SECONDS)
READY_MARK = "Dashboard: "  # frontend/main.py prints this once the dashboard is listening
FINISHED_MARK = "Replay finished"  # and this once the replay has ended


@dataclass(frozen=True)
class Scenario:
	"""One pcap to replay and the alerts it should give, as (rule, count)."""

	pcap: str
	realtime: bool  # replay at captured speed; only for files short enough to play out while presenting
	expected: tuple[tuple[str, int], ...]
	story: str  # what happens in the file, for the presenter


SCENARIOS: dict[str, Scenario] = {
	"port_scan": Scenario(
		"port_scan.pcap",
		True,
		(("port_scan", 1), ("canary", 1)),
		"One device tries ports 20 to 34 on another in 1.5 s. A port scan alert, MEDIUM, and a canary alert, HIGH, "
		+ "because it tried telnet (port 23).",
	),
	"stealth_scan": Scenario(
		"stealth_scan.pcap",
		False,
		(("stealth_scan", 3),),
		"A Raspberry Pi scans a Dell PC with NULL, FIN and Xmas packets, which normal devices never send. Three "
		+ "stealth scan alerts, HIGH, one per scan type.",
	),
	"host_sweep": Scenario(
		"host_sweep.pcap",
		True,
		(("host_sweep", 1),),
		"A laptop browses 40 sites, which is normal. About 10 s in, a Raspberry Pi tries SSH (port 22) on every device "
		+ "on the network: one host sweep alert, MEDIUM.",
	),
	"syn_flood": Scenario(
		"syn_flood.pcap",
		True,
		(("syn_flood", 2),),
		"20 devices connect to a media server normally. At about 30 s one device floods it with connection requests, "
		+ "and at about 60 s 300 faked addresses do: two SYN flood alerts, HIGH.",
	),
	"arp_spoof": Scenario(
		"arp_spoof.pcap",
		True,
		(("arp_spoof", 1),),
		"The router answers an ARP request, then a second hardware address claims the router's IP three times, as a "
		+ "man-in-the-middle attack does: one ARP spoofing alert, MEDIUM.",
	),
	"dns_failures": Scenario(
		"dns_failures.pcap",
		True,
		(("dns_failures", 1),),
		"12 lookups, one second apart, all answered with a server failure: one DNS failures alert, MEDIUM.",
	),
	"large_transfer": Scenario(
		"large_transfer.pcap",
		False,
		(("large_transfer", 1),),
		"A download and a LAN copy, which are normal, then a Dell PC uploads 600 MB to backup.example.com: one large "
		+ "transfer alert, LOW. 14 minutes of traffic, replayed in seconds.",
	),
	"beaconing": Scenario(
		"beaconing.pcap",
		False,
		(("beaconing", 1),),
		"A Dell PC contacts checkin.example.net every 60 s, as malware checking in does. A device with random gaps and "
		+ "a long download stay quiet: one beaconing alert, LOW. 25 minutes of traffic, replayed in seconds.",
	),
	"new_device": Scenario(
		"new_device.pcap",
		False,
		(("new_device", 2),),
		"A router, PC and printer are learned for 20 minutes. Then a Samsung device joins and browses, and a device "
		+ "with a private (randomized) hardware address joins: two new device alerts, LOW.",
	),
}
# quick, visible attacks first; the slow, quiet ones last
DEFAULT_ORDER = [
	"port_scan",
	"stealth_scan",
	"host_sweep",
	"syn_flood",
	"arp_spoof",
	"dns_failures",
	"large_transfer",
	"beaconing",
	"new_device",
]


def fail(message: str) -> None:
	print(f"demo.py: {message}", file=sys.stderr)
	sys.exit(1)


def check_port_free(port: int) -> None:
	"""Exit with a hint when something already listens on port, such as an app left running from an earlier run."""
	try:
		with socket.create_server(("127.0.0.1", port)):
			pass
	except OSError:
		fail(
			f"port {port} is already in use, probably by an app still running from an earlier run. "
			+ "Stop it with Ctrl+C in its terminal, or pass --port with another number."
		)


def project_env() -> dict[str, str]:
	"""This environment without the throwaway venv uv made for this script, so dev.py uses the project's .venv."""
	env = os.environ.copy()
	_ = env.pop("VIRTUAL_ENV", None)
	return env


class App:
	"""scripts/dev.py replaying one pcap, with its output echoed and watched for READY_MARK and FINISHED_MARK."""

	def __init__(self, scenario: Scenario, port: int, fast: bool) -> None:
		command = ["uv", "run", str(DEV), "--read", str(PCAPS / scenario.pcap), "--port", str(port)]
		if scenario.realtime and not fast:
			command.append("--realtime")
		self.ready: threading.Event = threading.Event()
		self.finished: threading.Event = threading.Event()
		# its own process group, so stop() can end uv, dev.py, the app and the sensor together
		windows = sys.platform == "win32"
		self._proc: subprocess.Popen[str] = subprocess.Popen(
			command,
			cwd=REPO,
			env=project_env(),
			stdout=subprocess.PIPE,
			stderr=subprocess.STDOUT,
			text=True,
			creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0,
			start_new_session=not windows,
		)
		self._reader: threading.Thread = threading.Thread(target=self._echo, daemon=True)
		self._reader.start()

	def _echo(self) -> None:
		stdout = self._proc.stdout
		if stdout is None:
			return
		for line in stdout:
			print(f"  | {line}", end="", flush=True)
			if READY_MARK in line:
				self.ready.set()
			if FINISHED_MARK in line:
				self.finished.set()
		# the app exited: wake anyone waiting
		self.ready.set()
		self.finished.set()

	def running(self) -> bool:
		return self._proc.poll() is None

	def wait_finished(self) -> None:
		"""Block until the replay ends or the app exits. Wakes up regularly so Ctrl+C works on Windows."""
		while not self.finished.wait(0.5):
			pass

	def stop(self) -> None:
		"""End the app and everything it started, and wait until the dashboard port is free again."""
		if not self.running():
			return
		if sys.platform == "win32":
			# taskkill /T ends the whole tree; Ctrl+Break would only reach console processes in the group
			_ = subprocess.run(["taskkill", "/T", "/F", "/PID", str(self._proc.pid)], capture_output=True)
		else:
			os.killpg(self._proc.pid, signal.SIGINT)
		try:
			_ = self._proc.wait(STOP_TIMEOUT_SECONDS)
		except subprocess.TimeoutExpired:
			if sys.platform != "win32":
				os.killpg(self._proc.pid, signal.SIGKILL)
			_ = self._proc.wait()
		self._reader.join(STOP_TIMEOUT_SECONDS)


def alert_counts(port: int) -> dict[str, int] | None:
	"""Alerts per rule on the running dashboard, or None when /api/state can't be read."""
	try:
		with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=STATE_TIMEOUT_SECONDS) as response:
			state = json.load(response)
	except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
		print(f"  Could not read the dashboard state on port {port}: {error}. Check the app output above.")
		return None
	counts: dict[str, int] = {}
	for alert in state["alerts"]:
		counts[alert["rule"]] = counts.get(alert["rule"], 0) + 1
	return counts


def report(scenario: Scenario, counts: dict[str, int]) -> None:
	"""Say whether the expected alerts arrived, and name any that weren't expected."""
	expected = dict(scenario.expected)
	for rule, count in scenario.expected:
		got = counts.get(rule, 0)
		mark = "OK  " if got == count else "MISS"
		print(f"  {mark} {rule}: {got} of {count} expected")
	for rule, got in sorted(counts.items()):
		if rule not in expected:
			print(f"  NOTE {rule}: {got}, not expected for this scenario")


def run(names: list[str], port: int, fast: bool, open_browser: bool) -> None:
	url = f"http://127.0.0.1:{port}"
	print(f"Dashboard for the whole demo: {url}\n")
	for i, name in enumerate(names):
		scenario = SCENARIOS[name]
		speed = "at captured speed" if scenario.realtime and not fast else "as fast as possible"
		print(f"=== {i + 1}/{len(names)} {name}: {scenario.pcap}, {speed}")
		print(f"  {scenario.story}")
		app = App(scenario, port, fast)
		try:
			_ = app.ready.wait()
			if not app.running():
				fail(f"the app stopped before the dashboard came up while replaying {scenario.pcap}. See its output above.")
			if open_browser and i == 0:
				_ = webbrowser.open(url)
			app.wait_finished()
			if app.running():
				counts = alert_counts(port)
				if counts is not None:
					report(scenario, counts)
			else:
				print("  The app stopped before the replay finished. See its output above.")
			last = i == len(names) - 1
			prompt = "Press Enter to stop the dashboard." if last else f"Press Enter for {names[i + 1]}."
			_ = input(f"\n{prompt} (Ctrl+C quits.) ")
		finally:
			app.stop()
		print()


def main() -> None:
	parser = argparse.ArgumentParser(description="Replay the demo pcaps through the app, one scenario at a time.")
	_ = parser.add_argument(
		"scenarios",
		nargs="*",
		metavar="SCENARIO",
		help=f"scenarios to run, in order (default: all). One of: {', '.join(DEFAULT_ORDER)}",
	)
	_ = parser.add_argument(
		"--fast", action="store_true", help="replay every file as fast as possible, none at captured speed"
	)
	_ = parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"dashboard port (default: {DEFAULT_PORT})")
	_ = parser.add_argument("--no-browser", action="store_true", help="don't open the dashboard in a browser")
	_ = parser.add_argument("--list", action="store_true", help="list the scenarios and exit")
	args = parser.parse_args()
	names: list[str] = args.scenarios or DEFAULT_ORDER
	port: int = args.port
	fast: bool = args.fast

	if args.list:
		for name in DEFAULT_ORDER:
			scenario = SCENARIOS[name]
			speed = "captured speed" if scenario.realtime else "fast"
			print(f"{name} ({speed}): {scenario.story}")
		return
	unknown = [name for name in names if name not in SCENARIOS]
	if unknown:
		parser.error(f"no scenario named {', '.join(unknown)}. Pick from: {', '.join(DEFAULT_ORDER)}")
	missing = [SCENARIOS[name].pcap for name in names if not (PCAPS / SCENARIOS[name].pcap).is_file()]
	if missing:
		fail(
			f"missing {', '.join(missing)} in {PCAPS}. Run git pull, or regenerate them with the scripts in "
			+ "src/wirewatch/lab/."
		)
	check_port_free(port)

	try:
		run(names, port, fast, not args.no_browser)
	except KeyboardInterrupt:
		print("\nDemo stopped.")


if __name__ == "__main__":
	main()

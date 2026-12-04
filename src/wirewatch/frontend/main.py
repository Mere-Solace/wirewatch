"""Entry point: start the dashboard, run the sensor, and pass every record to the analysis modules."""

import argparse
import contextlib
import sys
import threading
from collections.abc import Callable, Generator
from pathlib import Path

import uvicorn

from wirewatch.analysis.conversations import ConversationTracker
from wirewatch.analysis.detection.arp_spoof import ArpSpoofDetector
from wirewatch.analysis.detection.beaconing import BeaconingDetector
from wirewatch.analysis.detection.canary import CanaryDetector
from wirewatch.analysis.detection.dns_failures import DnsFailureDetector
from wirewatch.analysis.detection.host_sweep import HostSweepDetector
from wirewatch.analysis.detection.large_transfer import LargeTransferDetector
from wirewatch.analysis.detection.new_device import NewDeviceDetector
from wirewatch.analysis.detection.port_scan import PortScanDetector
from wirewatch.analysis.detection.stealth_scan import StealthScanDetector
from wirewatch.analysis.detection.syn_flood import SynFloodDetector
from wirewatch.analysis.health.metric import HealthMetric
from wirewatch.analysis.names import DnsNames
from wirewatch.backend.devices import default_device, list_devices
from wirewatch.backend.sensor import read_records
from wirewatch.frontend import server
from wirewatch.records import Alert, WireRecord

# Every record goes to each detector's process method, which ignores the types it doesn't use.
DETECTORS: list[Callable[[WireRecord], list[Alert]]] = [
	ArpSpoofDetector().process,
	DnsFailureDetector().process,
	CanaryDetector().process,
	PortScanDetector().process,
	StealthScanDetector().process,
	HostSweepDetector().process,
	SynFloodDetector().process,
	LargeTransferDetector().process,
	BeaconingDetector().process,
	NewDeviceDetector().process,
]

# Starting guess: the sensor writes a stats record every second, so the capture thread sees the stop within about one
# second, then waits up to the sensor's own stop timeout (5 s) for it to exit.
CAPTURE_STOP_TIMEOUT_SECONDS = 7.0


def pick_interface(requested: str | None) -> str:
	names = [name for name, _ in list_devices()]
	if not names:
		sys.exit("No capture interfaces found. On Windows install Npcap; elsewhere check capture permission (see README).")
	# The first interface listed is usually idle (WAN Miniport on Windows, ap1 on macOS),
	# so default to the one with an address and a gateway.
	interface = requested or default_device() or names[0]
	if interface not in names:
		sys.exit(f"No interface named {interface!r}. Pick one of: {', '.join(names)}")
	return interface


def main() -> None:
	parser = argparse.ArgumentParser(description="Wirewatch network health monitor.")
	source = parser.add_mutually_exclusive_group()
	_ = source.add_argument("-i", "--interface", help="interface to capture on (default: the one with an address and a gateway)")
	_ = source.add_argument("--read", type=Path, metavar="PCAP", help="replay a pcap or pcapng file instead of capturing live")
	_ = parser.add_argument(
		"--realtime",
		action="store_true",
		help="with --read, replay at the pace the file was captured instead of as fast as possible",
	)
	_ = parser.add_argument(
		"--sample",
		type=int,
		default=1,
		metavar="N",
		help="show 1 in N packets in the packet feed (default: 1, all); flows, DNS, ARP and stats still see every packet",
	)
	_ = parser.add_argument(
		"--filter",
		metavar="EXPR",
		help="only capture packets matching this BPF filter, e.g. 'tcp port 443' or 'host 10.0.0.5'",
	)
	_ = parser.add_argument(
		"--write",
		type=Path,
		metavar="FILE",
		help="also save every captured packet to FILE, a pcap ending in .pcap that --read can replay later",
	)
	_ = parser.add_argument("--port", type=int, help="dashboard port on 127.0.0.1 (default: 8000, or a free port if 8000 is taken)")
	args = parser.parse_args()
	pcap: Path | None = args.read
	sample_every: int = args.sample
	realtime: bool = args.realtime
	capture_filter: str | None = args.filter
	write: Path | None = args.write
	if realtime and pcap is None:
		parser.error("--realtime only applies to --read: a live capture is already in real time")
	if write is not None and write.suffix != ".pcap":
		parser.error(f"--write saves a classic pcap, so the file name must end in .pcap, got {write}")

	if pcap is not None:
		if not pcap.is_file():
			sys.exit(f"No pcap file at {pcap}. Check the path passed to --read.")
		records = read_records(
			pcap=pcap, sample_every=sample_every, realtime=realtime, capture_filter=capture_filter, write=write
		)
		source_label = f"Replaying {pcap}{' in real time' if realtime else ''}"
	else:
		interface = pick_interface(args.interface)
		records = read_records(interface=interface, sample_every=sample_every, capture_filter=capture_filter, write=write)
		source_label = f"Capturing on {interface}"
	if capture_filter:
		source_label += f", only {capture_filter!r}"
	if write is not None:
		source_label += f", saving to {write}"

	server.set_sample_every(sample_every)
	listener = server.bind(args.port)
	dashboard = server.make_server()
	stop = threading.Event()
	capture = threading.Thread(target=run_capture, args=(records, stop, dashboard, pcap is not None), daemon=True)
	port = listener.getsockname()[1]
	print(f"{source_label}. Dashboard: http://{server.HOST}:{port} (Ctrl+C to stop)", flush=True)

	capture.start()
	try:
		# returns on Ctrl+C, or when the capture thread sets should_exit after a sensor error
		dashboard.run(sockets=[listener])
	except KeyboardInterrupt:
		pass  # uvicorn re-raises the Ctrl+C it caught once it has shut down
	finally:
		stop.set()
		capture.join(CAPTURE_STOP_TIMEOUT_SECONDS)


def run_capture(records: Generator[WireRecord], stop: threading.Event, dashboard: uvicorn.Server, replay: bool) -> None:
	"""Pass every record to the dashboard, detectors, health metric, DNS names and conversation tracker until stop is set or the
	sensor ends. Runs on its own thread.

	Closing records stops the sensor. A sensor error is printed and stops the dashboard too, so the app exits.
	"""
	conversations = ConversationTracker()
	health = HealthMetric()
	names = DnsNames()
	try:
		with contextlib.closing(records):
			for record in records:
				if stop.is_set():
					return
				for detect in DETECTORS:
					for alert in detect(record):
						server.add_alert(alert)
				server.add_names(names.process(record))
				# one per stats record, about once per second of record time
				for latest in health.process(record):
					server.set_health(latest)
				# empty except at most once per second of record time (conversations.EMIT_INTERVAL_SECONDS)
				if top := conversations.process(record):
					server.set_conversations(top)
				# the dashboard doesn't use the other record types yet
				if record["type"] == "packet":
					server.add_packet(record)
				elif record["type"] == "stats":
					server.add_stats(record)
	except RuntimeError as error:
		print(error, file=sys.stderr, flush=True)
		dashboard.should_exit = True
		return
	# the stream ended without a stop: show the totals still held back from the last second
	if top := conversations.flush():
		server.set_conversations(top)
	if replay:
		print("Replay finished. The dashboard keeps the results until Ctrl+C.", flush=True)


if __name__ == "__main__":
	main()

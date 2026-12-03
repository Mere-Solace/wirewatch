"""Entry point: start the dashboard, run the sensor, and pass every record to the analysis modules."""

import argparse
import contextlib
import sys
import time
from collections.abc import Callable
from pathlib import Path

from wirewatch.backend.devices import default_device, list_devices
from wirewatch.backend.sensor import read_records
from wirewatch.frontend import server
from wirewatch.records import Alert, Packet

# Every packet goes to each detector's process method. Empty until a detector is wired in.
DETECTORS: list[Callable[[Packet], list[Alert]]] = []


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
	_ = parser.add_argument("--port", type=int, help="dashboard port on 127.0.0.1 (default: 8000, or a free port if 8000 is taken)")
	args = parser.parse_args()
	pcap: Path | None = args.read

	if pcap is not None:
		if not pcap.is_file():
			sys.exit(f"No pcap file at {pcap}. Check the path passed to --read.")
		records = read_records(pcap=pcap)
		source_label = f"Replaying {pcap}"
	else:
		interface = pick_interface(args.interface)
		records = read_records(interface=interface)
		source_label = f"Capturing on {interface}"

	dashboard = server.serve(args.port)
	print(f"{source_label}. Dashboard: http://127.0.0.1:{dashboard.server_port} (Ctrl+C to stop)", flush=True)

	try:
		with contextlib.closing(records):
			for record in records:
				# other record types have no consumer yet
				if record["type"] == "packet":
					server.add_packet(record)
					for detect in DETECTORS:
						for alert in detect(record):
							server.add_alert(alert)
				elif record["type"] == "stats":
					server.add_stats(record)
		if pcap is not None:
			print("Replay finished.", flush=True)
			while True:
				time.sleep(1)
	except KeyboardInterrupt:
		pass
	finally:
		dashboard.shutdown()


if __name__ == "__main__":
	main()

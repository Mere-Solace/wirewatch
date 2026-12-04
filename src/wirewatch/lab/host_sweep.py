"""Write a pcap of a host sweep: one device tries the same port on many devices, for replaying with --read.

Reserved test addresses only (192.0.2.0/24 and 198.18.0.0/15). Every local device ARPs first, so the dashboard shows
its maker (see frames.py). First, normal browsing: 192.0.2.20 looks up 40 sites and opens port 443 on each, each in a
different network, which should give no alert. Then 192.0.2.66, a Raspberry Pi, probes one port on 192.0.2.1 to
192.0.2.40, 0.05 s apart, which gives one host_sweep alert.

Needs scapy: uv run --group lab python src/wirewatch/lab/host_sweep.py --kind syn --port 22 --out sweep.pcap
"""

import argparse
from pathlib import Path

from scapy.packet import Packet
from scapy.utils import wrpcap

from wirewatch.lab.frames import DNS_LOOKUP_SECONDS, ROUTER_IP, Lan

SCANNER = "192.0.2.66"
BROWSER = "192.0.2.20"
TARGETS = [f"192.0.2.{n}" for n in range(1, 41)]
# 198.18.0.0/15 is set aside for testing: 198.18.0.1, 198.18.1.1, ... are 40 servers in 40 different /24 networks
SERVERS = [f"198.18.{n}.1" for n in range(40)]
GAP_SECONDS = 0.05
START_TS = 1800000000.0
# scapy flag letters for each probe kind; the sensor writes them the same way
KINDS: dict[str, str] = {"syn": "S", "null": "", "fin": "F", "xmas": "FPU"}
TARGET_MAKERS = ["Apple", "Samsung", "Google", "HP", "Intel", "Dell"]  # the swept devices' makers, in turn
LAN = Lan(
	{target: TARGET_MAKERS[i % len(TARGET_MAKERS)] for i, target in enumerate(TARGETS) if target != ROUTER_IP}
	| {BROWSER: "Apple", SCANNER: "Raspberry Pi"}
)


def browsing(ts: float) -> list[Packet]:
	"""BROWSER looks up a site on each of SERVERS and opens port 443 on it, GAP_SECONDS apart from ts."""
	packets: list[Packet] = []
	for i, server in enumerate(SERVERS):
		at = ts + i * GAP_SECONDS
		packets += LAN.dns_lookup(at - DNS_LOOKUP_SECONDS, BROWSER, f"site{i + 1}.example.com", server)
		packets.append(LAN.tcp(at, BROWSER, server, 50000 + i, 443, "S"))
	return packets


def probes(kind: str, port: int, ts: float) -> list[Packet]:
	"""One kind probe from SCANNER to port on each of TARGETS, GAP_SECONDS apart from ts."""
	return [
		LAN.tcp(ts + i * GAP_SECONDS, SCANNER, target, 40000 + i, port, KINDS[kind]) for i, target in enumerate(TARGETS)
	]


def main() -> None:
	parser = argparse.ArgumentParser(description="Write a pcap of a host sweep.")
	_ = parser.add_argument("--kind", choices=list(KINDS), default="syn", help="probe to send (default: syn)")
	_ = parser.add_argument("--port", type=int, default=22, help="port to try on every device (default: 22)")
	_ = parser.add_argument("--out", type=Path, required=True, help="pcap file to write")
	args = parser.parse_args()
	kind = str(args.kind)
	port = int(args.port)
	out = Path(args.out)

	packets = LAN.arp_all(START_TS - 1) + browsing(START_TS) + probes(kind, port, START_TS + 10)
	wrpcap(str(out), packets)
	print(f"Wrote {len(packets)} packets ({kind} sweep of port {port}) to {out}")


if __name__ == "__main__":
	main()

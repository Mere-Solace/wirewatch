"""Write a pcap of a host sweep: one device tries the same port on many devices, for replaying with --read.

Reserved test addresses only (192.0.2.0/24 and 198.18.0.0/15). First, normal browsing: 192.0.2.20 opens port 443 on 40 servers, each in a different
network, which should give no alert. Then 192.0.2.66 probes one port on 192.0.2.1 to 192.0.2.40, 0.05 s apart, which
gives one host_sweep alert.

Needs scapy: uv run --no-sync --with scapy python src/wirewatch/lab/host_sweep.py --kind syn --port 22 --out sweep.pcap
"""

import argparse
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.packet import Packet
from scapy.utils import wrpcap

SCANNER = "192.0.2.66"
BROWSER = "192.0.2.20"
TARGETS = [f"192.0.2.{n}" for n in range(1, 41)]
# 198.18.0.0/15 is set aside for testing: 198.18.0.1, 198.18.1.1, ... are 40 servers in 40 different /24 networks
SERVERS = [f"198.18.{n}.1" for n in range(40)]
GAP_SECONDS = 0.05
START_TS = 1800000000.0
# scapy flag letters for each probe kind; the sensor writes them the same way
KINDS: dict[str, str] = {"syn": "S", "null": "", "fin": "F", "xmas": "FPU"}


def tcp_packet(ts: float, src: str, dst: str, sport: int, dport: int, flags: str) -> Packet:
	"""One IPv4 TCP packet with capture time ts, epoch seconds."""
	packet = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
	packet.time = ts
	return packet


def browsing(ts: float) -> list[Packet]:
	"""BROWSER opens port 443 on each of SERVERS, GAP_SECONDS apart from ts."""
	return [tcp_packet(ts + i * GAP_SECONDS, BROWSER, server, 50000 + i, 443, "S") for i, server in enumerate(SERVERS)]


def probes(kind: str, port: int, ts: float) -> list[Packet]:
	"""One kind probe from SCANNER to port on each of TARGETS, GAP_SECONDS apart from ts."""
	return [
		tcp_packet(ts + i * GAP_SECONDS, SCANNER, target, 40000 + i, port, KINDS[kind]) for i, target in enumerate(TARGETS)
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

	packets = browsing(START_TS) + probes(kind, port, START_TS + 10)
	wrpcap(str(out), packets)
	print(f"Wrote {len(packets)} packets ({kind} sweep of port {port}) to {out}")


if __name__ == "__main__":
	main()

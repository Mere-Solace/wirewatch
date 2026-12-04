"""Write a pcap of a NULL, FIN or Xmas port scan, for replaying through the app with --read.

Documentation addresses only (192.0.2.0/24). Both devices ARP first, so the dashboard shows their makers (see
frames.py). One TCP handshake between them as normal background traffic, then 192.0.2.66, a Raspberry Pi, probes ports
20 to 59 on 192.0.2.50, a Dell PC, 0.05 s apart. Gives one stealth_scan alert per scan kind.

Needs scapy: uv run --group lab python src/wirewatch/lab/stealth_scan.py --kind all --out stealth_scan.pcap
"""

import argparse
from pathlib import Path

from scapy.packet import Packet
from scapy.utils import wrpcap

from wirewatch.lab.frames import Lan

SCANNER = "192.0.2.66"
TARGET = "192.0.2.50"
PORTS = range(20, 60)
GAP_SECONDS = 0.05
START_TS = 1800000000.0
SCAN_SPACING_SECONDS = 120.0  # past the detector's 60 s cooldown, so each scan kind gives its own alert
# scapy flag letters for each scan kind; the sensor writes them as "", "F" and "FPU"
KINDS: dict[str, str] = {"null": "", "fin": "F", "xmas": "FPU"}
LAN = Lan({SCANNER: "Raspberry Pi", TARGET: "Dell"})


def handshake(ts: float) -> list[Packet]:
	"""A normal connection from TARGET to SCANNER on port 443, starting at ts."""
	return [
		LAN.tcp(ts, TARGET, SCANNER, 51514, 443, "S"),
		LAN.tcp(ts + 0.01, SCANNER, TARGET, 443, 51514, "SA"),
		LAN.tcp(ts + 0.02, TARGET, SCANNER, 51514, 443, "A"),
	]


def probes(kind: str, ts: float) -> list[Packet]:
	"""One kind probe from SCANNER to each port in PORTS on TARGET, GAP_SECONDS apart from ts."""
	return [
		LAN.tcp(ts + i * GAP_SECONDS, SCANNER, TARGET, 40000 + i, port, KINDS[kind]) for i, port in enumerate(PORTS)
	]


def main() -> None:
	parser = argparse.ArgumentParser(description="Write a pcap of a NULL, FIN or Xmas port scan.")
	_ = parser.add_argument("--kind", choices=[*KINDS, "all"], default="all", help="scan to write (default: all, in turn)")
	_ = parser.add_argument("--out", type=Path, required=True, help="pcap file to write")
	args = parser.parse_args()
	kind = str(args.kind)
	out = Path(args.out)

	kinds = list(KINDS) if kind == "all" else [kind]
	packets = LAN.arp_all(START_TS - 1) + handshake(START_TS)
	for i, name in enumerate(kinds):
		packets += probes(name, START_TS + 1 + i * SCAN_SPACING_SECONDS)
	wrpcap(str(out), packets)
	print(f"Wrote {len(packets)} packets ({', '.join(kinds)} scan) to {out}")


if __name__ == "__main__":
	main()

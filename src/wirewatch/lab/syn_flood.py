"""Write a pcap of SYN floods against one server, for replaying through the app with --read.

Three parts, one after another:
- 20 devices on the LAN each open a normal connection to port 443 on SERVER within a few seconds: no alert.
- 192.0.2.66 sends FLOOD_SYNS connection requests to port 80 on SERVER in about 1.5 s: one syn_flood alert, all from
  one address.
- FLOOD_SYNS requests to port 443 on SERVER, each from a different made-up address, as a flood with faked senders
  looks: one syn_flood alert, from many addresses.
The flood requests are never answered, as when the server is overwhelmed. Addresses are from the documentation range
192.0.2.0/24 and the 198.18.0.0/15 range set aside for testing.

Needs scapy: uv run --group lab python src/wirewatch/lab/syn_flood.py --out syn_flood.pcap
"""

import argparse
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.packet import Packet
from scapy.utils import wrpcap

SERVER = "192.0.2.10"
FLOODER = "192.0.2.66"
CLIENTS = [f"192.0.2.{n}" for n in range(100, 120)]
# 300 made-up senders: 198.18.0.1 to 198.18.1.44
SPOOFED_SOURCES = [f"198.18.{n // 256}.{n % 256}" for n in range(1, 301)]
FLOOD_SYNS = 300  # three times the detector's MIN_SYNS of 100
FLOOD_GAP_SECONDS = 0.005  # 200 requests a second, so the whole flood fits in the detector's 5 s window
CLIENT_GAP_SECONDS = 0.2  # 20 clients in 4 s: inside the window, but far below MIN_SYNS
START_TS = 1800000000.0
PART_SPACING_SECONDS = 30.0  # quiet time between parts, so each shows up on its own in the dashboard


def tcp_packet(ts: float, src: str, dst: str, sport: int, dport: int, flags: str) -> Packet:
	"""One IPv4 TCP packet with capture time ts, epoch seconds."""
	packet = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
	packet.time = ts
	return packet


def normal_clients(ts: float) -> list[Packet]:
	"""Each of CLIENTS opens a full connection to port 443 on SERVER, CLIENT_GAP_SECONDS apart from ts."""
	packets: list[Packet] = []
	for i, client in enumerate(CLIENTS):
		at = ts + i * CLIENT_GAP_SECONDS
		packets += [
			tcp_packet(at, client, SERVER, 50000 + i, 443, "S"),
			tcp_packet(at + 0.01, SERVER, client, 443, 50000 + i, "SA"),
			tcp_packet(at + 0.02, client, SERVER, 50000 + i, 443, "A"),
		]
	return packets


def flood(ts: float, sources: list[str], port: int) -> list[Packet]:
	"""FLOOD_SYNS unanswered SYNs to port on SERVER, FLOOD_GAP_SECONDS apart from ts, cycling through sources."""
	return [
		tcp_packet(ts + i * FLOOD_GAP_SECONDS, sources[i % len(sources)], SERVER, 1024 + i, port, "S")
		for i in range(FLOOD_SYNS)
	]


def main() -> None:
	parser = argparse.ArgumentParser(description="Write a pcap of normal connections, then two SYN floods.")
	_ = parser.add_argument("--out", type=Path, required=True, help="pcap file to write")
	args = parser.parse_args()
	out = Path(args.out)

	packets = normal_clients(START_TS)
	packets += flood(START_TS + PART_SPACING_SECONDS, [FLOODER], 80)
	packets += flood(START_TS + 2 * PART_SPACING_SECONDS, SPOOFED_SOURCES, 443)
	wrpcap(str(out), packets)
	print(f"Wrote {len(packets)} packets (normal connections, a one-source flood and a faked-source flood) to {out}")


if __name__ == "__main__":
	main()

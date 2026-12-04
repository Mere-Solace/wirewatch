"""Write a pcap of a large upload from a local device to an outside address, for replaying with --read.

Real hundreds of megabytes would make a huge file, so each data packet stores only its headers and records a wire
length of FRAME_BYTES, as large-send offload produces in a capture on the sending computer. The sensor counts the wire
length, so a 600 MB transfer fits in about 750 KB of pcap.

Three transfers of the same size, at the same rate, one after another:
- 192.0.2.21 downloads from OUTSIDE: no alert.
- 192.0.2.22 copies to 192.0.2.30 on the LAN: no alert.
- 192.0.2.20 uploads to OUTSIDE: one large_transfer alert.
The local addresses are documentation addresses, which count as private. The outside address has to be a global one,
and no documentation address is, so it is the same public address tests/builders.py uses.

Needs scapy: uv run --no-sync --with scapy python src/wirewatch/lab/large_transfer.py --out large_transfer.pcap
"""

import argparse
import math
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Packet
from scapy.utils import wrpcap

OUTSIDE = "142.250.80.46"
FRAME_BYTES = 64_000  # wire length of one data packet: a large-send offload frame
RATE_BYTES_PER_SECOND = 2_500_000  # 20 Mbps: 600 MB takes 4 minutes, well inside the detector's 10 minute window
ACK_EVERY = 8  # the receiver sends one ACK per this many data packets
START_TS = 1800000000.0
GAP_SECONDS = 60.0  # quiet time between transfers


def tcp_frame(ts: float, src: str, dst: str, sport: int, dport: int, flags: str, wire_bytes: int | None = None) -> Packet:
	"""One Ethernet TCP frame with headers only and capture time ts. wire_bytes, when given, is the length the frame
	had on the wire; the pcap stores only the headers."""
	packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(
		sport=sport, dport=dport, flags=flags
	)
	packet.time = ts
	if wire_bytes is not None:
		packet.wirelen = wire_bytes
	return packet


def transfer(ts: float, sender: str, receiver: str, total_bytes: int, sender_starts: bool) -> list[Packet]:
	"""A TCP connection that moves total_bytes from sender to receiver at RATE_BYTES_PER_SECOND from ts. The sender
	opens the connection when sender_starts, else the receiver does (a download)."""
	client, server = (sender, receiver) if sender_starts else (receiver, sender)
	client_port, server_port = 51514, 443

	def frame(at: float, src: str, flags: str, wire_bytes: int | None = None) -> Packet:
		dst = server if src == client else client
		sport, dport = (client_port, server_port) if src == client else (server_port, client_port)
		return tcp_frame(at, src, dst, sport, dport, flags, wire_bytes)

	packets = [frame(ts, client, "S"), frame(ts + 0.02, server, "SA"), frame(ts + 0.04, client, "A")]
	data_packets = math.ceil(total_bytes / FRAME_BYTES)
	gap = FRAME_BYTES / RATE_BYTES_PER_SECOND
	for i in range(data_packets):
		at = ts + 0.05 + i * gap
		packets.append(frame(at, sender, "PA", FRAME_BYTES))
		if i % ACK_EVERY == ACK_EVERY - 1:
			packets.append(frame(at + gap / 2, receiver, "A"))
	end = ts + 0.05 + data_packets * gap
	packets += [frame(end, client, "FA"), frame(end + 0.02, server, "FA"), frame(end + 0.04, client, "A")]
	return packets


def main() -> None:
	parser = argparse.ArgumentParser(description="Write a pcap of a large upload, with a download and a LAN copy.")
	_ = parser.add_argument("--megabytes", type=int, default=600, help="size of each transfer in MB (default: 600)")
	_ = parser.add_argument("--out", type=Path, required=True, help="pcap file to write")
	args = parser.parse_args()
	megabytes = int(args.megabytes)
	total_bytes = megabytes * 1_000_000
	out = Path(args.out)

	duration = total_bytes / RATE_BYTES_PER_SECOND
	packets = transfer(START_TS, OUTSIDE, "192.0.2.21", total_bytes, sender_starts=False)
	packets += transfer(START_TS + duration + GAP_SECONDS, "192.0.2.22", "192.0.2.30", total_bytes, sender_starts=True)
	packets += transfer(START_TS + 2 * (duration + GAP_SECONDS), "192.0.2.20", OUTSIDE, total_bytes, sender_starts=True)
	wrpcap(str(out), packets)
	print(f"Wrote {len(packets)} packets (download, LAN copy and upload of {megabytes} MB each) to {out}")


if __name__ == "__main__":
	main()

"""Write a pcap of SYN floods against one server, for replaying through the app with --read.

Every local device ARPs first, so the dashboard shows its maker (see frames.py). Then three parts, one after another:
- 20 devices on the LAN each look up SERVER_NAME and open a normal connection to port 443 on SERVER within a few
  seconds: no alert.
- 192.0.2.66, a Raspberry Pi, sends FLOOD_SYNS connection requests to port 80 on SERVER in about 1.5 s: one syn_flood
  alert, all from one address.
- FLOOD_SYNS requests to port 443 on SERVER, each from a different made-up address, as a flood with faked senders
  looks: one syn_flood alert, from many addresses.
The flood requests are never answered, as when the server is overwhelmed. Addresses are from the documentation range
192.0.2.0/24 and the 198.18.0.0/15 range set aside for testing.

Needs scapy: uv run --group lab python src/wirewatch/lab/syn_flood.py --out syn_flood.pcap
"""

import argparse
from pathlib import Path

from scapy.packet import Packet
from scapy.utils import wrpcap

from wirewatch.lab.frames import DNS_LOOKUP_SECONDS, Lan

SERVER = "192.0.2.10"
SERVER_NAME = "media.home.arpa"  # home.arpa is set aside for names inside a home network
FLOODER = "192.0.2.66"
CLIENTS = [f"192.0.2.{n}" for n in range(100, 120)]
# 300 made-up senders: 198.18.0.1 to 198.18.1.44
SPOOFED_SOURCES = [f"198.18.{n // 256}.{n % 256}" for n in range(1, 301)]
FLOOD_SYNS = 300  # three times the detector's MIN_SYNS of 100
FLOOD_GAP_SECONDS = 0.005  # 200 requests a second, so the whole flood fits in the detector's 5 s window
CLIENT_GAP_SECONDS = 0.2  # 20 clients in 4 s: inside the window, but far below MIN_SYNS
START_TS = 1800000000.0
PART_SPACING_SECONDS = 30.0  # quiet time between parts, so each shows up on its own in the dashboard
CLIENT_MAKERS = ["Apple", "Samsung", "Google", "Intel", "HP"]  # the clients' makers, in turn
LAN = Lan(
	{client: CLIENT_MAKERS[i % len(CLIENT_MAKERS)] for i, client in enumerate(CLIENTS)}
	| {SERVER: "Dell", FLOODER: "Raspberry Pi"}
)


def normal_clients(ts: float) -> list[Packet]:
	"""Each of CLIENTS looks up SERVER_NAME and opens a full connection to port 443 on SERVER, CLIENT_GAP_SECONDS
	apart from ts."""
	packets: list[Packet] = []
	for i, client in enumerate(CLIENTS):
		at = ts + i * CLIENT_GAP_SECONDS
		packets += LAN.dns_lookup(at - DNS_LOOKUP_SECONDS, client, SERVER_NAME, SERVER)
		packets += [
			LAN.tcp(at, client, SERVER, 50000 + i, 443, "S"),
			LAN.tcp(at + 0.01, SERVER, client, 443, 50000 + i, "SA"),
			LAN.tcp(at + 0.02, client, SERVER, 50000 + i, 443, "A"),
		]
	return packets


def flood(ts: float, sources: list[str], port: int) -> list[Packet]:
	"""FLOOD_SYNS unanswered SYNs to port on SERVER, FLOOD_GAP_SECONDS apart from ts, cycling through sources."""
	return [
		LAN.tcp(ts + i * FLOOD_GAP_SECONDS, sources[i % len(sources)], SERVER, 1024 + i, port, "S")
		for i in range(FLOOD_SYNS)
	]


def main() -> None:
	parser = argparse.ArgumentParser(description="Write a pcap of normal connections, then two SYN floods.")
	_ = parser.add_argument("--out", type=Path, required=True, help="pcap file to write")
	args = parser.parse_args()
	out = Path(args.out)

	packets = LAN.arp_all(START_TS - 1) + normal_clients(START_TS)
	packets += flood(START_TS + PART_SPACING_SECONDS, [FLOODER], 80)
	packets += flood(START_TS + 2 * PART_SPACING_SECONDS, SPOOFED_SOURCES, 443)
	wrpcap(str(out), packets)
	print(f"Wrote {len(packets)} packets (normal connections, a one-source flood and a faked-source flood) to {out}")


if __name__ == "__main__":
	main()

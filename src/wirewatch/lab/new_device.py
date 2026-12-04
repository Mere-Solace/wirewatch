"""Write a pcap of devices joining a network, for replaying with --read against the new_device detector.

Only ARP frames, so the file stays a few KB however long the timeline is. Its timeline scales with --learning-seconds,
which should match the detector's learning period (default 1200, the detector's LEARNING_SECONDS):
- In the first half of the learning period: a router, a PC and a printer ARP. Learned, no alert.
- After the learning period plus a short gap:
  - the PC ARPs from a new IP, as after a DHCP renewal: no alert.
  - a new device probes from 0.0.0.0, then announces 192.0.2.50: one new_device alert.
  - it ARPs for the router: no second alert.
  - a second new device with a private (randomized) MAC address ARPs for the router: one new_device alert.
So the detector raises exactly two alerts. Addresses are from the documentation ranges: 192.0.2.0/24 and the
00:00:5e:00:53:xx MACs of RFC 7042.

Needs scapy: uv run --no-sync --with scapy python src/wirewatch/lab/new_device.py --out new_device.pcap
"""

import argparse
from pathlib import Path

from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy.utils import wrpcap

START_TS = 1800000000.0
LEARNING_SECONDS = 1200.0  # the detector's default learning period
GAP_FRACTION = 0.05  # quiet time after learning, as a fraction of the learning period
MIN_GAP_SECONDS = 5.0  # so a short demo period still leaves a clear gap
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"

ROUTER = ("00:00:5e:00:53:01", "192.0.2.1")
PC = ("00:00:5e:00:53:02", "192.0.2.20")
PRINTER = ("00:00:5e:00:53:03", "192.0.2.30")
NEW_DEVICE = ("00:00:5e:00:53:50", "192.0.2.50")
RANDOMIZED_DEVICE = ("02:5e:00:53:00:60", "192.0.2.60")  # locally administered bit set: a private address


def arp_request(ts: float, sender: tuple[str, str], target_ip: str) -> Packet:
	"""A broadcast ARP request from sender, a (MAC, IP) pair, asking for target_ip, with capture time ts."""
	mac, ip = sender
	packet = Ether(src=mac, dst=BROADCAST_MAC) / ARP(
		op="who-has", hwsrc=mac, psrc=ip, hwdst="00:00:00:00:00:00", pdst=target_ip
	)
	packet.time = ts
	return packet


def timeline(learning_seconds: float) -> list[Packet]:
	"""ARP frames for the steps in the module docstring, scaled to learning_seconds."""
	router_ip = ROUTER[1]
	after = START_TS + learning_seconds + max(learning_seconds * GAP_FRACTION, MIN_GAP_SECONDS)
	new_mac, new_ip = NEW_DEVICE
	return [
		arp_request(START_TS, ROUTER, PC[1]),
		arp_request(START_TS + learning_seconds * 0.1, PC, router_ip),
		arp_request(START_TS + learning_seconds * 0.4, PRINTER, router_ip),
		arp_request(after, (PC[0], "192.0.2.21"), router_ip),
		arp_request(after + 1.0, (new_mac, "0.0.0.0"), new_ip),
		arp_request(after + 2.0, NEW_DEVICE, new_ip),
		arp_request(after + 3.0, NEW_DEVICE, router_ip),
		arp_request(after + 4.0, RANDOMIZED_DEVICE, router_ip),
	]


def main() -> None:
	parser = argparse.ArgumentParser(description="Write a pcap of known devices, then two new ones joining.")
	_ = parser.add_argument(
		"--learning-seconds",
		type=float,
		default=LEARNING_SECONDS,
		help=f"the detector's learning period to build the timeline around (default: {LEARNING_SECONDS:g})",
	)
	_ = parser.add_argument("--out", type=Path, required=True, help="pcap file to write")
	args = parser.parse_args()
	learning_seconds = float(args.learning_seconds)
	if learning_seconds <= 0:
		parser.error(f"--learning-seconds must be above 0, got {learning_seconds:g}. Pass the detector's learning period.")
	out = Path(args.out)

	packets = timeline(learning_seconds)
	wrpcap(str(out), packets)
	print(f"Wrote {len(packets)} ARP frames ({learning_seconds:g} s learning period, 2 new devices after it) to {out}")


if __name__ == "__main__":
	main()

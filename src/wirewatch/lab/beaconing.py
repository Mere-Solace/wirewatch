"""Write a pcap of a device checking in with an outside address on a timer, for replaying with --read.

Every local device ARPs first, so the dashboard shows its maker, and each device looks up OUTSIDE_NAME before every
connection, so the dashboard names OUTSIDE (see frames.py). Three local devices, each to OUTSIDE port 443:
- 192.0.2.20 opens a short connection every 60 s, +-5% random jitter, for 12 minutes: one beaconing alert.
- 192.0.2.21 opens as many short connections at random gaps of 20-300 s: no alert.
- 192.0.2.22 holds one download for 3 minutes, which the sensor cuts into 10 s flow pieces: no alert.
The local addresses are documentation addresses, which count as private. The outside address has to be a global one,
and no documentation address is, so it is the same public address tests/builders.py uses.
The random gaps come from a fixed seed, so every run writes the same file.

Needs scapy: uv run --group lab python src/wirewatch/lab/beaconing.py --out beaconing.pcap
"""

import argparse
import random
from pathlib import Path

from scapy.packet import Packet
from scapy.utils import wrpcap

from wirewatch.lab.frames import DNS_LOOKUP_SECONDS, Lan

OUTSIDE = "142.250.80.46"
OUTSIDE_NAME = "checkin.example.net"
START_TS = 1800000000.0
DURATION_SECONDS = 720.0  # 12 minutes: room for 12 check-ins, more than the detector's 8
BEACON_GAP_SECONDS = 60.0
BEACON_JITTER = 0.05  # +-5% of the gap, well inside the detector's limit
RANDOM_GAP_SECONDS = (20.0, 300.0)  # the irregular device's gaps are drawn from this range
DOWNLOAD_SECONDS = 180.0
SEED = 4622
LAN = Lan({"192.0.2.20": "Dell", "192.0.2.21": "Apple", "192.0.2.22": "Samsung"})


def check_in(ts: float, device: str, local_port: int) -> list[Packet]:
	"""One short HTTPS connection from device to OUTSIDE: handshake, a request and reply, and a close, in under 0.2 s."""
	out = [("S", 0.0), ("A", 0.04), ("PA", 0.05), ("FA", 0.12)]
	back = [("SA", 0.02), ("PA", 0.10), ("FA", 0.14)]
	packets = LAN.dns_lookup(ts - DNS_LOOKUP_SECONDS, device, OUTSIDE_NAME, OUTSIDE)
	packets += [LAN.tcp(ts + at, device, OUTSIDE, local_port, 443, flags) for flags, at in out]
	packets += [LAN.tcp(ts + at, OUTSIDE, device, 443, local_port, flags) for flags, at in back]
	packets.append(LAN.tcp(ts + 0.16, device, OUTSIDE, local_port, 443, "A"))
	return packets


def check_ins(device: str, gaps: list[float], first_port: int) -> list[Packet]:
	"""A check_in from device at START_TS and after each gap, on a new local port each time."""
	packets: list[Packet] = []
	ts = START_TS
	for i, gap in enumerate([0.0, *gaps]):
		ts += gap
		packets += check_in(ts, device, first_port + i)
	return packets


def download(device: str) -> list[Packet]:
	"""One connection from device to OUTSIDE with a data packet from OUTSIDE every second for DOWNLOAD_SECONDS."""
	packets = LAN.dns_lookup(START_TS - DNS_LOOKUP_SECONDS, device, OUTSIDE_NAME, OUTSIDE)
	packets += [
		LAN.tcp(START_TS, device, OUTSIDE, 52000, 443, "S"),
		LAN.tcp(START_TS + 0.02, OUTSIDE, device, 443, 52000, "SA"),
		LAN.tcp(START_TS + 0.04, device, OUTSIDE, 52000, 443, "A"),
	]
	for second in range(int(DOWNLOAD_SECONDS)):
		packets.append(LAN.tcp(START_TS + 1 + second, OUTSIDE, device, 443, 52000, "PA"))
		packets.append(LAN.tcp(START_TS + 1.01 + second, device, OUTSIDE, 52000, 443, "A"))
	end = START_TS + 1 + DOWNLOAD_SECONDS
	packets += [LAN.tcp(end, device, OUTSIDE, 52000, 443, "FA"), LAN.tcp(end + 0.02, OUTSIDE, device, 443, 52000, "FA")]
	return packets


def main() -> None:
	parser = argparse.ArgumentParser(description="Write a pcap of a beaconing device, an irregular one and a download.")
	_ = parser.add_argument("--out", type=Path, required=True, help="pcap file to write")
	args = parser.parse_args()
	out = Path(args.out)

	rng = random.Random(SEED)
	beacon_gaps: list[float] = []
	while sum(beacon_gaps) + BEACON_GAP_SECONDS * (1 + BEACON_JITTER) <= DURATION_SECONDS:
		beacon_gaps.append(BEACON_GAP_SECONDS * rng.uniform(1 - BEACON_JITTER, 1 + BEACON_JITTER))
	random_gaps = [rng.uniform(*RANDOM_GAP_SECONDS) for _ in beacon_gaps]

	packets = LAN.arp_all(START_TS - 1)
	packets += check_ins("192.0.2.20", beacon_gaps, 50000)
	packets += check_ins("192.0.2.21", random_gaps, 51000)
	packets += download("192.0.2.22")
	packets.sort(key=lambda p: float(p.time))
	wrpcap(str(out), packets)
	print(
		f"Wrote {len(packets)} packets ({len(beacon_gaps) + 1} timed check-ins, {len(random_gaps) + 1} random ones "
		+ f"and a {DOWNLOAD_SECONDS:g} s download) to {out}"
	)


if __name__ == "__main__":
	main()

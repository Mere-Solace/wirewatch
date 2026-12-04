"""New device detector: alerts when a hardware (MAC) address that wasn't seen before shows up on the local network.

It reads ARP records, the only records that carry a MAC address. A device is told apart by its sender_mac, which stays
the same when DHCP gives it a new IP. Every IPv4 device ARPs for the router when it joins, and requests are broadcast,
so the capturing computer sees them.

For learning_seconds after the first record of any type, every device is learned without an alert, so the devices
already on the network don't each raise one at start-up. After that, each new MAC alerts once.

Limits:
- Devices that only use IPv6 aren't seen: the sensor emits no IPv6 neighbor discovery records.
- What was learned isn't saved between runs, so a device that joins while the app is off is learned silently next time.
- A device that sends no broadcast ARP during learning, such as a phone asleep the whole time, alerts once later.
"""

from wirewatch.records import Alert, Severity, WireRecord

# starting guess: macOS keeps an ARP entry 20 minutes (net.link.ether.inet.max_age = 1200 s), the longest of the common
# defaults (Linux and Windows re-check after 15-45 s), so most devices in use ARP at least once within it. A phone that
# sleeps through the whole period will still show up once as new when it wakes.
LEARNING_SECONDS = 1200.0
SEVERITY: Severity = "LOW"  # a new device is usually a new phone, laptop or guest: a sign to check, not an alarm

_NOT_A_DEVICE_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})


class NewDeviceDetector:
	def __init__(self, learning_seconds: float = LEARNING_SECONDS) -> None:
		"""learning_seconds: how long after the first record every device is learned without an alert."""
		self._learning_seconds: float = learning_seconds
		self._start: float | None = None  # ts of the first record
		self._known: set[str] = set()  # MACs already learned or alerted on

	def process(self, record: WireRecord) -> list[Alert]:
		"""One alert for an ARP record whose sender_mac wasn't seen before, once learning_seconds have passed since the
		first record of any type. Probes from 0.0.0.0 and all-zero or broadcast MACs are skipped. Each MAC alerts at
		most once. Every other record: no alerts, but the first one starts the learning period.
		"""
		ts = record["ts"]
		if self._start is None:
			self._start = ts
		if record["type"] != "arp":
			return []
		ip, mac = record["sender_ip"], record["sender_mac"]
		# a device checking whether an address is free sends 0.0.0.0; it announces its real address right after
		if ip == "0.0.0.0" or mac in _NOT_A_DEVICE_MACS or mac in self._known:
			return []
		self._known.add(mac)
		if ts - self._start < self._learning_seconds:
			return []

		randomized = is_randomized_mac(mac)
		why = (
			"New devices are usually normal: a new phone or laptop, a guest, or a smart-home gadget. Marked low because "
			+ "it's only a sign to check, but it's also how someone who got onto your network without permission would "
			+ "first show up."
		)
		if randomized:
			why += (
				" Its hardware address is a private, randomly chosen one, which phones and laptops use by default, so a "
				+ "device you already own can look new after it picks a new address."
			)
		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": SEVERITY,
				"rule": "new_device",
				"device": ip,
				"title": "New device on the network",
				"what": f"A device that wasn't on the network before showed up: {mac} using {ip}.",
				"why": why,
				"next": (
					f"If you know which device is using {ip}, you can ignore this. If you don't, find {mac} in your "
					+ "router's list of connected devices. If nobody recognizes it, block it on the router and change "
					+ "the Wi-Fi password."
				),
				"flow_ids": [],
				"evidence": {
					"mac": mac,
					"ip": ip,
					"op": record["op"],
					"randomized_mac": randomized,
					"learning_seconds": self._learning_seconds,
				},
			}
		]


def is_randomized_mac(mac: str) -> bool:
	"""True when mac, lowercase and colon-separated, has the locally administered bit set, as the private addresses
	phones and laptops make up do; a maker's built-in address has it clear."""
	return int(mac[:2], 16) & 0x02 != 0

"""ARP spoofing detector: alerts when an IP address moves to a different MAC address.

A DHCP lease handed to another device looks the same, so the alert asks the user to check which device it is.
"""

from wirewatch.records import Alert, WireRecord

COOLDOWN_SECONDS = 60.0  # starting guess: one alert per IP per minute while a spoof keeps going


class ArpSpoofDetector:
	def __init__(self) -> None:
		self._macs: dict[str, str] = {}  # IP -> last MAC seen using it
		self._last_alert: dict[str, float] = {}  # IP -> ts

	def process(self, record: WireRecord) -> list[Alert]:
		if record["type"] != "arp":
			return []
		ip, mac, ts = record["sender_ip"], record["sender_mac"], record["ts"]
		# a device checking whether an address is free sends 0.0.0.0, so many devices share it
		if ip == "0.0.0.0":
			return []

		old_mac = self._macs.get(ip)
		self._macs[ip] = mac
		if old_mac is None or old_mac == mac:
			return []

		last = self._last_alert.get(ip)
		if last is not None and ts - last < COOLDOWN_SECONDS:
			return []
		self._last_alert[ip] = ts

		return [
			{
				"type": "alert",
				"v": 1,
				"ts": ts,
				"severity": "MEDIUM",  # should be HIGH for the router, but no record says which IP that is yet
				"rule": "arp_spoof",
				"device": ip,
				"title": "Possible ARP spoofing",
				"what": f"{ip} moved from {old_mac} to {mac}.",
				"why": "An attacker can claim another device's IP to read its traffic, but a new DHCP lease looks the same.",
				"next": f"Check which of the two devices should have {ip}. If you don't recognize the other, disconnect it.",
				"flow_ids": [],
				"evidence": {"ip": ip, "old_mac": old_mac, "new_mac": mac},
			}
		]

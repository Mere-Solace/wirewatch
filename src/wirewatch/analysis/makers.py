"""Device makers from MAC addresses (issue #80).

DeviceMakers.process takes every wire record. An arp record maps its sender's IP address to the sender's MAC; other
record types are ignored. maker_of then names the vendor that registered the MAC's first three bytes (the OUI), from
oui_vendors.txt, which scripts/make_oui_table.py generates from the IEEE registry.

The maker is "" for a device with no ARP seen, a MAC whose prefix is not in the table, or a randomized MAC. Phones
and laptops now pick a random MAC per network, marked by the locally administered bit (0x02 in the first byte), and
such a MAC names no vendor.
"""

from functools import cache
from importlib import resources

from wirewatch.analysis.names import canonical
from wirewatch.records import WireRecord

MAX_DEVICES = 10_000  # starting guess: bounds the address-to-MAC map; the oldest entry is dropped first
_LOCALLY_ADMINISTERED = 0x02


@cache
def _vendors() -> dict[str, str]:
	"""OUI as six lowercase hex digits -> vendor name, read once from oui_vendors.txt."""
	table: dict[str, str] = {}
	text = resources.files("wirewatch.analysis").joinpath("oui_vendors.txt").read_text(encoding="utf-8")
	for line in text.splitlines():
		if not line or line.startswith("#"):
			continue
		vendor, _, prefixes = line.partition("\t")
		for prefix in prefixes.split():
			table[prefix] = vendor
	return table


def vendor_of(mac: str) -> str:
	"""The vendor for a colon-separated MAC address, or "" when it is randomized, malformed or not in the table."""
	digits = mac.lower().replace(":", "").replace("-", "")
	if len(digits) != 12:
		return ""
	try:
		first_byte = int(digits[:2], 16)
	except ValueError:
		return ""
	if first_byte & _LOCALLY_ADMINISTERED:
		return ""
	return _vendors().get(digits[:6], "")


class DeviceMakers:
	"""Address-to-MAC map from ARP senders, at most MAX_DEVICES entries. Use one instance per capture."""

	def __init__(self) -> None:
		self._macs: dict[str, str] = {}  # canonical address -> latest MAC; insertion order is age

	def process(self, record: WireRecord) -> None:
		"""Remember an arp record's sender; the latest MAC for an address wins."""
		if record["type"] != "arp":
			return
		address = canonical(record["sender_ip"])
		if address == "0.0.0.0":
			return  # an ARP probe: a device checking an address is free before it takes it
		_ = self._macs.pop(address, None)
		self._macs[address] = record["sender_mac"]
		if len(self._macs) > MAX_DEVICES:
			del self._macs[next(iter(self._macs))]

	def maker_of(self, address: str) -> str:
		"""The maker of the device at a canonical address, or "" when it is not known."""
		mac = self._macs.get(address)
		return "" if mac is None else vendor_of(mac)

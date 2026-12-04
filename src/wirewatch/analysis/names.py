"""Names for IP addresses, learned from DNS answers.

DnsNames.process takes every wire record. A dns record maps each address in its answers to the name that was queried;
other record types are ignored. A CNAME answer is a name, not an address, so it maps nothing.

Names are shared by every device: one device's lookup names another device's traffic to the same address, and for an
address several sites share, such as a CDN's, the latest answer wins even when it named a different site.
"""

import ipaddress

from wirewatch.records import WireRecord

MAX_NAMES = 10_000  # starting guess: bounds the address-to-name map; the oldest entry is dropped first


def canonical(address: str) -> str:
	"""address in one text form, so 2001:db8::1 and 2001:0db8:0:0::1 compare equal; unchanged when it is not an IP."""
	try:
		return str(ipaddress.ip_address(address))
	except ValueError:
		return address


class DnsNames:
	"""Address-to-name map from DNS answers, at most MAX_NAMES entries. Use one instance per capture."""

	def __init__(self) -> None:
		self._names: dict[str, str] = {}  # canonical address -> queried name; insertion order is age

	def process(self, record: WireRecord) -> list[tuple[str, str]]:
		"""The (canonical address, name) pairs this record named, in answer order; empty for records that are not
		dns or have no address answers."""
		if record["type"] != "dns":
			return []
		learned: list[tuple[str, str]] = []
		for answer in record["answers"]:
			try:
				address = str(ipaddress.ip_address(answer))
			except ValueError:
				continue  # a CNAME answer is a name, not an address
			# re-insert so a refreshed name counts as the newest entry
			_ = self._names.pop(address, None)
			self._names[address] = record["qname"]
			if len(self._names) > MAX_NAMES:
				del self._names[next(iter(self._names))]
			learned.append((address, record["qname"]))
		return learned

	def name_of(self, address: str) -> str | None:
		"""The latest name for address, or None when no DNS answer named it. address must be canonical."""
		return self._names.get(address)

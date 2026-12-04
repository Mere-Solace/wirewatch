"""Conversations: who each local device talks to, by name rather than IP address.

ConversationTracker.process takes every wire record, in the order they arrive. A dns record maps each IP address in its
answers to the name that was queried. A flow record adds its bytes and packets, both directions, to the conversation
for (local device, remote name, proto). The remote name is the IP address when no DNS answer named it. A flow with a
broadcast, multicast or unspecified address is skipped, since it is not one device talking to one remote. Other record
types only move the clock.

Time comes from the records: ts_end for a flow, because a flow record arrives when the flow ends, and ts for the rest.
The clock is the newest record time seen. A record more than CLOCK_STEP_SECONDS older than that means the clock stepped
back, or an earlier record was far ahead, so the clock restarts from that record.
process returns the top conversations by bytes when a flow has changed the totals and at least EMIT_INTERVAL_SECONDS
of record time have passed since the last return; otherwise it returns an empty list. A change that is held back is
returned by the next record of any type that moves the clock far enough, or by flush() when the stream ends. Returned
records are copies, so later records never change them.

Once MAX_CONVERSATIONS are held, a new conversation drops the one updated longest ago. A conversation dropped this way
starts again at zero if its remote comes back.

Names are shared by every device: one device's lookup names another device's flow to the same address, and for an
address several sites share, such as a CDN's, the latest answer wins even when it named a different site.
"""

import ipaddress

from wirewatch.records import Conversation, Dns, Flow, Proto, WireRecord

# issue #40: at most one dashboard update per second. These are seconds of record time, so a --read replay, which
# runs faster than the wall clock, can return more often than once per wall-clock second.
EMIT_INTERVAL_SECONDS = 1.0
TOP_CONVERSATIONS = 60  # starting guess: what the conversation map can show while each tile stays big enough to hover
MAX_NAMES = 10_000  # starting guess: bounds the address-to-name map; the oldest entry is dropped first
MAX_CONVERSATIONS = 1_000  # starting guess: bounds the totals; the one updated longest ago is dropped first
MAX_FLOW_IDS = 20  # starting guess: enough flows for the page to list a conversation's recent packets
MAX_PORTS = 20  # starting guess: more remote ports than this to one name is a scan or a CDN, not a service list
# starting guess: longer than the flow idle and DNS timeouts, so a record that arrives late is not taken for a step
CLOCK_STEP_SECONDS = 600.0
_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")

type _Key = tuple[str, str, Proto]  # (device, name, proto)


def _canonical(address: str) -> str:
	"""address in one text form, so 2001:db8::1 and 2001:0db8:0:0::1 compare equal; unchanged when it is not an IP."""
	try:
		return str(ipaddress.ip_address(address))
	except ValueError:
		return address


def _is_private(address: str) -> bool:
	try:
		return ipaddress.ip_address(address).is_private
	except ValueError:
		return False  # not an IP address, so not a local device


def _is_unicast(address: str) -> bool:
	"""False for unspecified, multicast and 255.255.255.255, and for a string that is not an IP address. A subnet
	broadcast like 192.168.1.255 needs the netmask, which flows do not carry, so it counts as unicast."""
	try:
		ip = ipaddress.ip_address(address)
	except ValueError:
		return False
	return not (ip.is_unspecified or ip.is_multicast or ip == _LIMITED_BROADCAST)


def _device_and_remote(flow: Flow) -> tuple[str, str, int | None]:
	"""The local device and the remote end of a flow, both canonical, and the remote port (None without ports).

	The device is the private end when exactly one end is private. Otherwise it is the originator, src_ip: both ends
	are private on a LAN, and neither is with global IPv6 addresses.
	"""
	src = _canonical(flow["src_ip"])
	dst = _canonical(flow["dst_ip"])
	if _is_private(dst) and not _is_private(src):
		return dst, src, flow["src_port"]
	return src, dst, flow["dst_port"]


def _record_time(record: WireRecord) -> float:
	return record["ts_end"] if record["type"] == "flow" else record["ts"]


def _empty_conversation(device: str, name: str, proto: Proto) -> Conversation:
	return {
		"type": "conversation",
		"v": 1,
		"device": device,
		"maker": "",  # no MAC address lookup yet
		"name": name,
		"proto": proto,
		"bytes": 0,
		"packets": 0,
		"category": "unknown",
		"reason": "Not classified yet.",
		"flow_ids": [],
		"ports": [],
	}


class ConversationTracker:
	"""Running totals per conversation and the names learned from DNS answers. Use one instance per capture."""

	def __init__(self) -> None:
		self._names: dict[str, str] = {}  # canonical address -> queried name; insertion order is age
		self._totals: dict[_Key, Conversation] = {}  # insertion order is update order
		self._changed: bool = False  # a flow changed the totals since the last return
		self._now: float | None = None  # latest record time seen; moves back only on a clock step (CLOCK_STEP_SECONDS)
		self._last_emit: float | None = None

	def process(self, record: WireRecord) -> list[Conversation]:
		"""The top conversations by bytes, largest first, or an empty list when it is not time to return them."""
		if record["type"] == "dns":
			self._learn_names(record)
		elif record["type"] == "flow":
			self._add_flow(record)

		ts = _record_time(record)
		if self._now is None or ts > self._now:
			self._now = ts
		elif self._now - ts > CLOCK_STEP_SECONDS:
			self._now = ts  # the clock stepped back, or an earlier record was far ahead: time again from here
			self._last_emit = None
		return self._emit()

	def _learn_names(self, dns: Dns) -> None:
		for answer in dns["answers"]:
			try:
				address = str(ipaddress.ip_address(answer))
			except ValueError:
				continue  # a CNAME answer is a name, not an address
			# re-insert so a refreshed name counts as the newest entry
			_ = self._names.pop(address, None)
			self._names[address] = dns["qname"]
			if len(self._names) > MAX_NAMES:
				del self._names[next(iter(self._names))]

	def _add_flow(self, flow: Flow) -> None:
		if not (_is_unicast(flow["src_ip"]) and _is_unicast(flow["dst_ip"])):
			return
		device, remote, port = _device_and_remote(flow)
		name = self._names.get(remote, remote)
		key: _Key = (device, name, flow["proto"])

		# pop and re-insert, so the first entry is always the one updated longest ago
		conversation = self._totals.pop(key, None)
		if conversation is None:
			if len(self._totals) >= MAX_CONVERSATIONS:
				del self._totals[next(iter(self._totals))]
			conversation = _empty_conversation(device, name, flow["proto"])
		self._totals[key] = conversation

		conversation["bytes"] += flow["orig_bytes"] + flow["resp_bytes"]
		conversation["packets"] += flow["orig_packets"] + flow["resp_packets"]
		# new lists, never appended in place, so the shallow copies _publish returned are not changed by later flows
		conversation["flow_ids"] = [*conversation["flow_ids"], flow["flow_id"]][-MAX_FLOW_IDS:]
		if port is not None and port not in conversation["ports"] and len(conversation["ports"]) < MAX_PORTS:
			conversation["ports"] = sorted([*conversation["ports"], port])
		self._changed = True

	def flush(self) -> list[Conversation]:
		"""The top conversations if a change is still held back, else an empty list. Call once when the stream ends.

		A deliberate exception to the one-public-method rule in docs/design/decisions.md (PR #47): without it, the last
		totals of a stream that ends inside EMIT_INTERVAL_SECONDS are never returned.
		"""
		if not self._changed:
			return []
		return self._publish()

	def _emit(self) -> list[Conversation]:
		if not self._changed or self._now is None:
			return []
		if self._last_emit is not None and self._now - self._last_emit < EMIT_INTERVAL_SECONDS:
			return []
		return self._publish()

	def _publish(self) -> list[Conversation]:
		self._changed = False
		self._last_emit = self._now
		top = sorted(self._totals.values(), key=lambda c: c["bytes"], reverse=True)[:TOP_CONVERSATIONS]
		return [conversation.copy() for conversation in top]

"""Builders for test records. Every field has a default; keyword arguments replace any of them.

The defaults describe one connection: a local PC (192.168.1.20) looks up www.google.com through the router, then opens
a TCP connection to the address in the answer. So make_dns() names the remote end of make_flow().
"""

from collections.abc import Mapping
from typing import cast

from wirewatch.records import Arp, Conversation, Dns, Flow, Packet, Stats


def _apply[R: Mapping[str, object]](defaults: R, overrides: dict[str, object], record_name: str) -> R:
	"""A copy of defaults with overrides applied. Raises TypeError for an override that is not a field of the record."""
	unknown = overrides.keys() - defaults.keys()
	if unknown:
		raise TypeError(
			f"{record_name} has no field {', '.join(sorted(unknown))}. "
			+ f"Use one of the {record_name} fields in wirewatch.records, or fix the spelling."
		)
	return cast(R, {**defaults, **overrides})


def make_flow(**overrides: object) -> Flow:
	defaults: Flow = {
		"type": "flow",
		"v": 1,
		"flow_id": "1",
		"ts": 1800000000.5,
		"ts_end": 1800000002.0,
		"src_ip": "192.168.1.20",
		"dst_ip": "142.250.80.46",
		"proto": "tcp",
		"src_port": 51514,
		"dst_port": 443,
		"orig_bytes": 1200,
		"orig_packets": 10,
		"resp_bytes": 48000,
		"resp_packets": 40,
		"handshake_rtt_ms": 24.5,
		"retransmissions": 0,
		"resets": 0,
		"end_reason": "fin",
	}
	return _apply(defaults, overrides, "Flow")


def make_dns(**overrides: object) -> Dns:
	defaults: Dns = {
		"type": "dns",
		"v": 1,
		"ts": 1800000000.0,
		"client_ip": "192.168.1.20",
		"server_ip": "192.168.1.1",
		"txid": 4660,
		"qname": "www.google.com",
		"qtype": "A",
		"rcode": "NOERROR",
		"answers": ["142.250.80.46"],
		"response_ms": 12.5,
	}
	return _apply(defaults, overrides, "Dns")


def make_packet(**overrides: object) -> Packet:
	defaults: Packet = {
		"type": "packet",
		"v": 1,
		"ts": 1800000000.5,
		"src_ip": "192.168.1.20",
		"dst_ip": "142.250.80.46",
		"proto": "tcp",
		"src_port": 51514,
		"dst_port": 443,
		"tcp_flags": "S",
		"frame_len": 74,
		"cap_len": 74,
		"flow_id": "1",  # the make_flow() default, so the two describe the same connection
	}
	return _apply(defaults, overrides, "Packet")


def make_stats(**overrides: object) -> Stats:
	defaults: Stats = {
		"type": "stats",
		"v": 1,
		"ts": 1800000001.0,
		"interval_seconds": 1.0,
		"packets": 51,
		"bytes": 49274,
		"drops_kernel": 0,
		"drops_interface": 0,
		"drops_output": 0,
		"decode_errors": 0,
		"sampled_out": 50,
	}
	return _apply(defaults, overrides, "Stats")


def make_arp(**overrides: object) -> Arp:
	defaults: Arp = {
		"type": "arp",
		"v": 1,
		"ts": 1800000000.0,
		"op": "request",
		"sender_mac": "3c:52:82:aa:bb:cc",
		"sender_ip": "192.168.1.20",
		"target_mac": "00:00:00:00:00:00",
		"target_ip": "192.168.1.1",
	}
	return _apply(defaults, overrides, "Arp")


def make_conversation(**overrides: object) -> Conversation:
	"""The conversation make_flow() starts: the local PC talking HTTPS to www.google.com."""
	defaults: Conversation = {
		"type": "conversation",
		"v": 1,
		"device": "192.168.1.20",
		"maker": "",
		"name": "www.google.com",
		"proto": "tcp",
		"bytes": 49200,
		"packets": 50,
		"category": "unknown",
		"reason": "Not classified yet.",
		"flow_ids": ["1"],
		"ports": [443],
	}
	return _apply(defaults, overrides, "Conversation")

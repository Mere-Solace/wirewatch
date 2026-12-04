"""Ethernet frames on one made-up home network, shared by the lab pcap generators.

A Lan gives each local IPv4 address a MAC address that starts with a real maker's prefix, so a replay shows device
makers on the dashboard once the devices ARP (see analysis/makers.py). A frame to or from an address outside the Lan
carries the router's MAC on that side, as on a real home network. The router also answers DNS lookups, so a replay
names the outside addresses a device looked up (see analysis/names.py).

Needs scapy: the lab dependency group.
"""

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

ROUTER_IP = "192.0.2.1"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
DNS_PORT = 53
DNS_TTL_SECONDS = 300
ARP_GAP_SECONDS = 0.01  # between one device's ARP and the next in arp_all
DNS_RESPONSE_SECONDS = 0.015  # how long the router takes to answer a lookup
DNS_LOOKUP_SECONDS = 0.05  # how long before its connection a device looks a name up
# Prefixes from analysis/oui_vendors.txt, so the dashboard names the maker. The last three bytes are made up.
MAKER_PREFIXES: dict[str, str] = {
	"Apple": "00:03:93",
	"Dell": "00:06:5b",
	"Google": "00:1a:11",
	"HP": "00:01:e6",
	"Intel": "00:12:f0",
	"Raspberry Pi": "b8:27:eb",
	"Samsung": "00:00:f0",
	"TP-Link": "ac:84:c6",
}
ROUTER_MAKER = "TP-Link"


def mac_for(maker: str, ip: str) -> str:
	"""A MAC address with maker's prefix, ending in ip's last byte, so devices in one /24 never share one."""
	last = int(ip.rsplit(".", 1)[1])
	return f"{MAKER_PREFIXES[maker]}:00:53:{last:02x}"


class Lan:
	"""The router and the local devices of one network, and the frames between them and the outside."""

	def __init__(self, devices: dict[str, str]) -> None:
		"""devices: local IPv4 address -> maker, one of MAKER_PREFIXES. The router at ROUTER_IP is always added."""
		self._macs: dict[str, str] = {ROUTER_IP: mac_for(ROUTER_MAKER, ROUTER_IP)}
		self._macs |= {ip: mac_for(maker, ip) for ip, maker in devices.items()}
		self._next_txid: int = 1

	def mac_of(self, ip: str) -> str:
		"""ip's MAC address, or the router's when ip is outside the network."""
		return self._macs.get(ip, self._macs[ROUTER_IP])

	def tcp(
		self, ts: float, src: str, dst: str, sport: int, dport: int, flags: str, wire_bytes: int | None = None
	) -> Packet:
		"""One Ethernet TCP frame with headers only and capture time ts, epoch seconds. wire_bytes, when given, is the
		length the frame had on the wire; the pcap stores only the headers."""
		packet = Ether(src=self.mac_of(src), dst=self.mac_of(dst)) / IP(src=src, dst=dst) / TCP(
			sport=sport, dport=dport, flags=flags
		)
		packet.time = ts
		if wire_bytes is not None:
			packet.wirelen = wire_bytes
		return packet

	def arp_all(self, ts: float) -> list[Packet]:
		"""From ts, each device asks for the router's MAC and the router answers, as devices do when they join, so every
		device's maker is known before its first connection."""
		router_mac = self._macs[ROUTER_IP]
		packets: list[Packet] = []
		for i, (ip, mac) in enumerate(item for item in self._macs.items() if item[0] != ROUTER_IP):
			at = ts + i * ARP_GAP_SECONDS
			request = Ether(src=mac, dst=BROADCAST_MAC) / ARP(
				op="who-has", hwsrc=mac, psrc=ip, hwdst="00:00:00:00:00:00", pdst=ROUTER_IP
			)
			reply = Ether(src=router_mac, dst=mac) / ARP(op="is-at", hwsrc=router_mac, psrc=ROUTER_IP, hwdst=mac, pdst=ip)
			request.time = at
			reply.time = at + ARP_GAP_SECONDS / 2
			packets += [request, reply]
		return packets

	def dns_lookup(self, ts: float, client: str, name: str, answer: str) -> list[Packet]:
		"""client asks the router for name's IPv4 address at ts and gets answer back."""
		txid = self._next_txid
		self._next_txid += 1
		sport = 30000 + txid
		question = DNSQR(qname=name, qtype="A")
		query = (
			Ether(src=self.mac_of(client), dst=self.mac_of(ROUTER_IP))
			/ IP(src=client, dst=ROUTER_IP)
			/ UDP(sport=sport, dport=DNS_PORT)
			/ DNS(id=txid, rd=1, qd=[question])
		)
		response = (
			Ether(src=self.mac_of(ROUTER_IP), dst=self.mac_of(client))
			/ IP(src=ROUTER_IP, dst=client)
			/ UDP(sport=DNS_PORT, dport=sport)
			/ DNS(
				id=txid,
				qr=1,
				rd=1,
				ra=1,
				qd=[question],
				an=[DNSRR(rrname=name, type="A", ttl=DNS_TTL_SECONDS, rdata=answer)],
			)
		)
		query.time = ts
		response.time = ts + DNS_RESPONSE_SECONDS
		return [query, response]

"""Plain-language categories for conversations (issue #60): rule-based, no lookups beyond the tables below.

classify takes a conversation and the Evidence its flows added up to, and returns a category and one sentence naming
the evidence. Rules run in order and the first match wins:
	1. failed: most of its TCP connections were refused or never answered
	2. a known service by port and protocol (SERVICE_PORTS)
	3. a known name suffix (NAME_SUFFIXES)
	4. behavior: long, large and mostly inbound is streaming; large and quick is a file transfer; ports 80 and 443
	   otherwise are web
	5. otherwise unknown, naming the port

A TCP flow counts as failed when no handshake was seen and the other side sent at most one packet, which is a refusal
(a reset) or silence. handshake_rtt_ms alone is not enough: the sensor ends a long connection every 10 s, and the
pieces after the first carry no handshake.

The reason reuses the numbers the rule used, so it never disagrees with the category.
"""

from dataclasses import dataclass

from wirewatch.records import Conversation, ConversationCategory, Flow

# port -> (category, what people call the service). Teammates: add entries here; the logic below needs no change.
SERVICE_PORTS: dict[int, tuple[ConversationCategory, str]] = {
	53: ("dns", "DNS"),
	853: ("dns", "DNS over TLS"),
	123: ("time_sync", "NTP time sync"),
	5353: ("discovery", "mDNS discovery"),
	1900: ("discovery", "SSDP discovery"),
	5355: ("discovery", "LLMNR discovery"),
	22: ("remote_access", "SSH"),
	3389: ("remote_access", "Remote Desktop"),
	5900: ("remote_access", "VNC"),
	25: ("email", "SMTP mail"),
	465: ("email", "SMTP mail"),
	587: ("email", "SMTP mail"),
	993: ("email", "IMAP mail"),
	995: ("email", "POP mail"),
	3478: ("voice_video", "STUN for calls"),
	5349: ("voice_video", "TURN for calls"),
	20: ("file_transfer", "FTP"),
	21: ("file_transfer", "FTP"),
}
# ports a protocol must match for the entry to apply; a port missing here matches any protocol
SERVICE_PROTOS: dict[int, str] = {123: "udp", 5353: "udp", 1900: "udp", 5355: "udp", 3478: "udp"}

# name suffix -> (category, what the host is). Checked on whole labels, so "notyoutube.com" is not "youtube.com".
NAME_SUFFIXES: dict[str, tuple[ConversationCategory, str]] = {
	"googlevideo.com": ("streaming", "YouTube video"),
	"nflxvideo.net": ("streaming", "Netflix video"),
	"ttvnw.net": ("streaming", "Twitch video"),
	"tiktokcdn.com": ("streaming", "TikTok video"),
	"scdn.co": ("streaming", "Spotify audio"),
	"zoom.us": ("voice_video", "Zoom"),
	"discord.media": ("voice_video", "Discord voice"),
	"ntp.org": ("time_sync", "an NTP time server"),
	"time.apple.com": ("time_sync", "Apple's time server"),
	"time.windows.com": ("time_sync", "Windows' time server"),
}

WEB_PORTS = {80: "HTTP", 443: "HTTPS", 8080: "HTTP", 8443: "HTTPS"}

# starting guesses: a video stream runs for minutes, moves megabytes, and nearly all of it arrives
STREAMING_MIN_SECONDS = 60.0
STREAMING_MIN_RECEIVED_BYTES = 10_000_000
STREAMING_MIN_RECEIVED_RATIO = 10.0  # received bytes per sent byte
# starting guess: a download of this size that finished faster than a stream would start counting
FILE_TRANSFER_MIN_BYTES = 20_000_000
# starting guess: "most" connections, so one refused retry in a working conversation doesn't mark it failed
FAILED_MIN_SHARE = 0.5


@dataclass
class Evidence:
	"""What a conversation's flows added up to, from its device's side. One per conversation, updated by add."""

	flows: int = 0
	tcp_flows: int = 0
	failed_flows: int = 0  # TCP flows refused or never answered; see the module docstring
	sent_bytes: int = 0  # from the device
	received_bytes: int = 0  # to the device
	first_ts: float | None = None
	last_ts: float | None = None

	def add(self, flow: Flow, device_is_originator: bool) -> None:
		self.flows += 1
		if flow["proto"] == "tcp":
			self.tcp_flows += 1
			if flow["handshake_rtt_ms"] is None and flow["resp_packets"] <= 1:
				self.failed_flows += 1
		sent, received = flow["orig_bytes"], flow["resp_bytes"]
		if not device_is_originator:
			sent, received = received, sent
		self.sent_bytes += sent
		self.received_bytes += received
		self.first_ts = flow["ts"] if self.first_ts is None else min(self.first_ts, flow["ts"])
		self.last_ts = flow["ts_end"] if self.last_ts is None else max(self.last_ts, flow["ts_end"])

	@property
	def seconds(self) -> float:
		if self.first_ts is None or self.last_ts is None:
			return 0.0
		return max(0.0, self.last_ts - self.first_ts)


def size_text(n: float) -> str:
	"""A byte count for a sentence: 900 B, 3.2 KB, 48 MB."""
	for unit, scale in (("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
		if n >= scale:
			value = n / scale
			return f"{value:.1f} {unit}" if value < 10 else f"{value:.0f} {unit}"
	return f"{n:.0f} B"


def duration_text(seconds: float) -> str:
	"""A duration for a sentence: 35 seconds, 4 minutes, 2 hours."""
	if seconds < 90:
		return f"{seconds:.0f} seconds"
	if seconds < 90 * 60:
		return f"{seconds / 60:.0f} minutes"
	return f"{seconds / 3600:.0f} hours"


def _service(conversation: Conversation) -> tuple[int, ConversationCategory, str] | None:
	for port in conversation["ports"]:
		if port not in SERVICE_PORTS:
			continue
		proto = SERVICE_PROTOS.get(port)
		if proto is None or proto == conversation["proto"]:
			category, label = SERVICE_PORTS[port]
			return port, category, label
	return None


def _named(name: str) -> tuple[str, ConversationCategory, str] | None:
	lowered = name.lower().rstrip(".")
	for suffix, (category, label) in NAME_SUFFIXES.items():
		if lowered == suffix or lowered.endswith("." + suffix):
			return suffix, category, label
	return None


def classify(conversation: Conversation, evidence: Evidence) -> tuple[ConversationCategory, str]:
	"""The category for conversation and one sentence saying why, from the rules in the module docstring."""
	name = conversation["name"]
	if evidence.tcp_flows > 0 and evidence.failed_flows / evidence.tcp_flows > FAILED_MIN_SHARE:
		return "failed", (
			f"{evidence.failed_flows} of {evidence.tcp_flows} connections to {name} were refused or never answered."
		)

	if (service := _service(conversation)) is not None:
		port, category, label = service
		return category, f"{label} to {name} on port {port}."

	if (named := _named(name)) is not None:
		suffix, category, label = named
		return category, f"The name ends in {suffix}, which is {label}."

	received, sent, seconds = evidence.received_bytes, evidence.sent_bytes, evidence.seconds
	total = received + sent
	if (
		seconds >= STREAMING_MIN_SECONDS
		and received >= STREAMING_MIN_RECEIVED_BYTES
		and received >= STREAMING_MIN_RECEIVED_RATIO * max(sent, 1)
	):
		return "streaming", f"{size_text(received)} received over {duration_text(seconds)}, nearly all of it inbound."
	if total >= FILE_TRANSFER_MIN_BYTES and seconds < STREAMING_MIN_SECONDS:
		return "file_transfer", f"{size_text(total)} moved in {duration_text(seconds)}."

	web = next((WEB_PORTS[port] for port in conversation["ports"] if port in WEB_PORTS), None)
	if web is not None:
		return "web", f"{web} to {name}, {size_text(total)} over {duration_text(seconds)}."

	if conversation["proto"] in ("icmp", "icmpv6"):
		return "unknown", "ICMP: pings and network error messages, which no category covers."
	ports = ", ".join(str(port) for port in conversation["ports"][:3])
	where = f"{conversation['proto']} port {ports}" if ports else conversation["proto"]
	return "unknown", f"No rule matches {where}."

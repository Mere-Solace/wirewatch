// Plain-language text for the hover tips: what a TCP flag, protocol, port, health segment or chart reading means.
// Text only; the modules that draw the page decide where it shows.

// flags arrive as set letters in FSRPAUEC order (docs/design/records.md), so these combinations match exactly
const FLAG_COMBOS = {
	S: "SYN: asks to open a connection, the first step of every TCP connection.",
	SA: "SYN-ACK: agrees to open the connection.",
	A: "ACK: \"got it\". The connection is open and this confirms what arrived.",
	PA: "Data, handed to the app right away (PSH), plus an ACK for what arrived.",
	FA: "FIN: done sending, closing the connection politely.",
	F: "FIN: done sending, closing the connection politely.",
	R: "RST: refused or cut off. The port is closed, or one side gave up on the connection.",
	RA: "RST: refused or cut off. The port is closed, or one side gave up on the connection.",
	FPA: "The last data, and done sending: the connection closes after this.",
};
const FLAG_LETTERS = {
	F: "FIN, done sending", S: "SYN, open a connection", R: "RST, refused or cut off", P: "PSH, data for the app now",
	A: "ACK, got it", U: "URG, urgent data", E: "ECE, the network signaled congestion", C: "CWR, slowing down for congestion",
};

const PROTOS = {
	tcp: "TCP: a reliable connection that resends anything lost. Web pages, downloads and most apps use it.",
	udp: "UDP: quick one-off messages with no connection and no resending. DNS, video calls and games use it.",
	icmp: "ICMP: pings and network error messages, such as \"host unreachable\".",
	icmpv6: "ICMPv6: pings, error messages, and how IPv6 devices find each other on the network.",
};

// the ports people recognize; the packet list explains the rest as "an app-chosen port"
const PORTS = {
	20: "FTP data", 21: "FTP", 22: "SSH, remote login", 23: "Telnet, unencrypted remote login", 25: "SMTP mail",
	53: "DNS, name lookups", 67: "DHCP, address assignment", 68: "DHCP, address assignment", 80: "HTTP, unencrypted web",
	110: "POP mail", 123: "NTP, time sync", 143: "IMAP mail", 443: "HTTPS, encrypted web (or QUIC over UDP)",
	445: "SMB, Windows file sharing", 465: "SMTP mail", 587: "SMTP mail", 853: "DNS over TLS", 993: "IMAP mail",
	995: "POP mail", 1900: "SSDP, device discovery", 3389: "Remote Desktop", 3478: "STUN, for calls",
	5353: "mDNS, device discovery", 5355: "LLMNR, name lookups on the LAN", 5900: "VNC, screen sharing",
	8080: "HTTP, often a proxy or dev server", 8443: "HTTPS, alternate port",
};
const EPHEMERAL_MIN_PORT = 32768;  // Linux's default dynamic range starts here; Windows and macOS start at 49152

/** What a packet's TCP flags mean, or null when it has none. */
export function flagsText(flags) {
	if (!flags) return null;
	if (FLAG_COMBOS[flags]) return FLAG_COMBOS[flags];
	return [...flags].map((letter) => FLAG_LETTERS[letter] ?? letter).join("; ") + ".";
}

export function protoText(proto) {
	return PROTOS[proto] ?? `${proto}: a protocol other than TCP, UDP or ICMP.`;
}

/** What a port number usually means, or null for a packet without ports. */
export function portText(port) {
	if (port === null || port === undefined) return null;
	if (PORTS[port]) return `${port}: ${PORTS[port]}`;
	if (port >= EPHEMERAL_MIN_PORT) return `${port}: a temporary port the computer picked for this connection`;
	return `${port}: no well-known service`;
}

export const SEGMENT_TEXT = {
	this_pc: "This PC: whether the capture on this computer kept up. Dropped is the share of packets it missed.",
	internet: "Internet: how fast servers answer new connections (handshake time), and how many packets had to be resent.",
	dns: "DNS: how fast name lookups are answered, and how many fail. When DNS fails, nothing named loads.",
	wifi: "Wi-Fi: the signal and link speed of the wireless connection.",
	router: "Router: the link from this computer to the local router.",
};

export const METRIC_TEXT = {
	rtt: "Handshake RTT: how long a server takes to answer a new connection (SYN to SYN-ACK). Lower is better; under 100 ms feels instant.",
	retransmissions: "Retransmissions: packets TCP had to send again because they were lost. A few is normal; many means a lossy link.",
	dnsFailures: "DNS failures: name lookups that got an error or no answer in the last 30 seconds.",
};

/** The figures for one health segment, labeled for what that segment measures. */
export function segmentFigures(segment) {
	const ms = segment.rtt_ms === null ? null : `${segment.rtt_ms.toFixed(1)} ms`;
	const pct = segment.loss_pct === null ? null : `${segment.loss_pct.toFixed(1)} %`;
	const label = { this_pc: "dropped", internet: "resent", dns: "failed" }[segment.name] ?? "loss";
	return [ms, pct === null ? null : `${pct} ${label}`].filter((part) => part !== null).join(" · ");
}

/** How a value compares with the average, for a chart sentence: "about average", "3× the average". */
export function versusAverage(value, average) {
	if (!(average > 0)) return null;
	const ratio = value / average;
	if (ratio >= 1.5) return `${ratio.toFixed(ratio >= 10 ? 0 : 1)}× the 5-minute average`;
	if (ratio <= 0.5) return `${(average / Math.max(value, 1e-9) >= 10 ? "far" : "well")} below the 5-minute average`;
	return "about the 5-minute average";
}

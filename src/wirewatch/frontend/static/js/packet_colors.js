// Packet list coloring, like Wireshark's coloring rules but fewer: the first rule a packet matches colors its row
// and its line in the overview strip. Color is never the only signal: the protocol and flags are printed in the row.

const has = (packet, flag) => packet.proto === "tcp" && (packet.tcp_flags ?? "").includes(flag);
const onPort = (packet, ports) => ports.includes(packet.src_port) || ports.includes(packet.dst_port);

// cls is the row's class in style.css; color names the CSS token the strip draws with
export const RULES = [
	{ cls: "pk-reset", label: "Reset", detail: "refused or cut off", color: "--bad", test: (p) => has(p, "R") },
	{ cls: "pk-syn", label: "Opening", detail: "SYN without ACK; a scan is many of these", color: "--syn",
		test: (p) => has(p, "S") && !has(p, "A") },
	{ cls: "pk-fin", label: "Closing", detail: "FIN", color: "--muted", test: (p) => has(p, "F") },
	{ cls: "pk-dns", label: "DNS", detail: "name lookups, port 53 or 5353", color: "--dns",
		test: (p) => onPort(p, [53, 5353]) },
	{ cls: "pk-tcp", label: "TCP", detail: "other TCP", color: "--proto-tcp", test: (p) => p.proto === "tcp" },
	{ cls: "pk-udp", label: "UDP", detail: "other UDP", color: "--proto-udp", test: (p) => p.proto === "udp" },
	{ cls: "pk-icmp", label: "ICMP", detail: "pings and errors", color: "--proto-icmp",
		test: (p) => p.proto === "icmp" || p.proto === "icmpv6" },
	{ cls: "pk-other", label: "Other", detail: "any other protocol", color: "--proto-other", test: () => true },
];

/** Index into RULES of the first rule packet matches; the last rule matches everything. */
export function ruleIndex(packet) {
	return RULES.findIndex((rule) => rule.test(packet));
}

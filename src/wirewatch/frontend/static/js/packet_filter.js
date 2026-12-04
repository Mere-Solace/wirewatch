// Packet list filter: the text in the filter box turned into a test for one packet.
//
// Words are separated by spaces and a packet must match every one. A word starting with ! or - must not match.
//   tcp, udp, icmp, icmpv6   the protocol
//   dns, http, https, ...    the service's well-known port, on either end (SERVICE_PORTS)
//   syn, ack, fin, rst, psh  that TCP flag is set
//   a number                 a port on either end
//   anything else            part of either address, or of the DNS name shown for it; case does not matter

const PROTOS = new Set(["tcp", "udp", "icmp", "icmpv6"]);
// the names people type for common services, as Wireshark's display filters call them
const SERVICE_PORTS = {
	dns: [53, 5353], mdns: [5353], http: [80, 8080], https: [443], tls: [443], quic: [443], ssh: [22],
	telnet: [23], ftp: [20, 21], smtp: [25, 465, 587], dhcp: [67, 68], ntp: [123], smb: [445], rdp: [3389],
};
const FLAGS = { syn: "S", ack: "A", fin: "F", rst: "R", reset: "R", psh: "P" };

function wordTest(word) {
	if (PROTOS.has(word)) return (packet) => packet.proto === word;
	if (word in SERVICE_PORTS) {
		const ports = SERVICE_PORTS[word];
		return (packet) => ports.includes(packet.src_port) || ports.includes(packet.dst_port);
	}
	if (word in FLAGS) {
		const flag = FLAGS[word];
		return (packet) => packet.proto === "tcp" && (packet.tcp_flags ?? "").includes(flag);
	}
	if (/^\d+$/.test(word)) {
		const port = Number(word);
		return (packet) => packet.src_port === port || packet.dst_port === port;
	}
	return (packet, names) => [packet.src_ip, packet.dst_ip, names.src, names.dst]
		.some((text) => text !== undefined && text.toLowerCase().includes(word));
}

/**
 * The test for the filter text: (packet, names) => boolean, where names is { src, dst }, the DNS names shown for the
 * packet's addresses (undefined when none). null for empty text, which shows every packet.
 */
export function parseFilter(text) {
	const words = text.trim().toLowerCase().split(/\s+/).filter((word) => word !== "" && word !== "!" && word !== "-");
	if (words.length === 0) return null;
	const tests = words.map((word) => {
		const negated = word.startsWith("!") || word.startsWith("-");
		const test = wordTest(negated ? word.slice(1) : word);
		return negated ? (packet, names) => !test(packet, names) : test;
	});
	return (packet, names) => tests.every((test) => test(packet, names));
}

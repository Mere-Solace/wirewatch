// Plain-language text for the hover tips: what TCP flags, a health segment or a chart reading mean.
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

/** What a packet's TCP flags mean, or null when it has none. */
export function flagsText(flags) {
	if (!flags) return null;
	if (FLAG_COMBOS[flags]) return FLAG_COMBOS[flags];
	return [...flags].map((letter) => FLAG_LETTERS[letter] ?? letter).join("; ") + ".";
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

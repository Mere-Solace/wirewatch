// Live packet list, newest on top. drawPackets takes packets, packets_added, sample_every, packet_total and names from
// /api/state on every poll.
//
// The server keeps the newest RECENT packets, oldest first. Each poll builds rows only for the packets newer than
// the newest row already drawn, and the list keeps at most MAX_ROWS rows, so a busy network costs one batch of new
// rows per poll rather than a rebuild of the whole list.

import { $, bytes, cell, count, dateTime } from "./format.js";
import { flagsText, portText, protoText } from "./explain.js";
import { RULES, ruleIndex } from "./packet_colors.js";
import { parseFilter } from "./packet_filter.js";
import { drawStrip, setUpStrip } from "./packet_strip.js";
import { hideTip, showTip, tipFigures, tipText, tipTitle } from "./tip.js";

const MAX_ROWS = 500;  // server.RECENT: older rows would have no packet behind them on the server
const SCROLL_SLACK_PX = 4;  // scrolled less than this from the top still counts as at the top
// icmpv6 shares icmp's color; anything not listed here gets proto-other
const PROTO_CLASSES = { tcp: "proto-tcp", udp: "proto-udp", icmp: "proto-icmp", icmpv6: "proto-icmp" };

let latest = [];  // packets from the latest poll, oldest first
let names = {};  // address -> DNS name, from the latest poll
let conversationOf = new Map();  // flow id -> the conversation listing it, from the latest poll
let filter = null;  // parseFilter's test for the filter box, null when it is empty
const shownFor = new WeakMap();  // row -> { packet, names: { src, dst } }, what the filter tests
let packetsAdded = 0;  // the server's packets_added from the latest poll
let drawnThrough = 0;  // packets_added when the newest row was drawn
let newestKey = null;  // key of the newest packet drawn; null while the list is empty
let pointerOnList = false;
let wasScrolled = false;

// every field. Only checks that the newest row's packet is where the count says, which fails after an app restart;
// new packets are found by count, since two packets can be identical.
function packetKey(packet) {
	return JSON.stringify(packet);
}

function pad(n, width = 2) {
	return String(n).padStart(width, "0");
}

// local time with milliseconds; the hover tip has the full date
function timeWithMs(ts) {
	const d = new Date(ts * 1000);
	return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

function protoCell(proto) {
	const td = document.createElement("td");
	td.className = "mono";
	// the swatch carries the color; the name beside it stays in text ink, so the protocol never rests on color alone
	const swatch = document.createElement("i");
	swatch.className = `swatch ${PROTO_CLASSES[proto] ?? "proto-other"}`;
	swatch.setAttribute("aria-hidden", "true");
	td.append(swatch, proto);
	return td;
}

// the DNS name when one is known, like Wireshark's name resolution; the hover tip shows the address
function addrCell(address) {
	const name = names[address];
	if (name === undefined) return cell(address, "mono addr");
	const td = cell(name, "mono addr named");
	td.dataset.address = address;
	return td;
}

/** One table row for a packet: time, source, destination, protocol, ports, TCP flags and length. */
export function packetRow(packet) {
	const row = document.createElement("tr");
	const reset = packet.proto === "tcp" && (packet.tcp_flags ?? "").includes("R");
	if (reset) row.className = "reset";
	const rule = ruleIndex(packet);
	row.classList.add(RULES[rule].cls);
	row.dataset.rule = String(rule);
	row.append(
		cell(timeWithMs(packet.ts), "mono"),
		addrCell(packet.src_ip),
		addrCell(packet.dst_ip),
		protoCell(packet.proto),
		cell(packet.src_port === null ? "-" : String(packet.src_port), "mono num"),
		cell(packet.dst_port === null ? "-" : String(packet.dst_port), "mono num"),
		cell(packet.tcp_flags ?? "", reset ? "mono flags-reset" : "mono"),
		cell(count(packet.frame_len), "mono num"),
	);
	shownFor.set(row, { packet, names: { src: names[packet.src_ip], dst: names[packet.dst_ip] } });
	row.hidden = !passes(row);
	return row;
}

function passes(row) {
	const shown = shownFor.get(row);
	return filter === null || shown === undefined || filter(shown.packet, shown.names);
}

function applyFilter() {
	filter = parseFilter($("packet-filter").value);
	for (const row of $("packet-list-rows").rows) row.hidden = !passes(row);
	drawFilterCount();
	drawStrip();
}

function drawFilterCount() {
	const rows = $("packet-list-rows").rows;
	const matched = filter === null ? rows.length : Array.from(rows).filter((row) => !row.hidden).length;
	$("packet-filter-count").textContent = `${count(matched)} of ${count(rows.length)} match`;
	$("packet-filter-count").hidden = filter === null;
	$("no-matches").hidden = filter === null || matched > 0 || rows.length === 0;
}

/**
 * Draw the list from the server's packets, oldest first, and packets_added, its count of every packet it was given.
 * The sampling note comes from the app's --sample N, and the empty message uses the sensor's packet total. names maps
 * an address to its DNS name; a row keeps the names known when it was drawn.
 */
export function drawPackets(packets, added, sampleEvery, packetTotal, packetNames, conversations) {
	latest = packets;
	names = packetNames ?? {};
	conversationOf = new Map((conversations ?? []).flatMap((conversation) =>
		conversation.flow_ids.map((flowId) => [flowId, conversation])));
	packetsAdded = added;
	drawSampling(sampleEvery);
	if (latest.length === 0) {
		// nothing on the server, e.g. a restarted app: start the list again
		$("packet-list-rows").replaceChildren();
		drawFilterCount();
		drawStrip();
		newestKey = null;
		drawnThrough = 0;
		$("packet-list-scroll").hidden = true;
		$("no-packets").textContent = emptyText(packetTotal, sampleEvery);
		$("no-packets").hidden = false;
		$("packet-list-held").hidden = true;
		return;
	}
	$("packet-list-scroll").hidden = false;
	$("no-packets").hidden = true;
	if (held()) {
		drawHeldNote();
		return;
	}
	drawNew();
}

// sampleEvery comes from the server rather than the stats: stats count non-IP frames too, while sampling skips only
// IP packets, so a ratio of stats fields understates N
function drawSampling(sampleEvery) {
	$("packet-list-sampled").textContent = `1 in ${count(sampleEvery)} packets shown`;
	$("packet-list-sampled").hidden = !(sampleEvery > 1);
}

// the header counts every frame the sensor saw, but the list holds only IP packets, and with --sample N only 1 in N
// of them, so the header can show traffic while the list is still empty
function emptyText(packetTotal, sampleEvery) {
	if (!(packetTotal > 0)) return "No packets yet. They appear as soon as the sensor sees traffic.";
	const sampled = sampleEvery > 1 ? `, and all but 1 in ${count(sampleEvery)} IP packets` : "";
	return "No packets listed yet. The packet count at the top includes traffic this list leaves out: "
		+ `frames that aren't IP, such as ARP${sampled}.`;
}

// packets newer than the newest row, oldest first. All of them, with gap set, when more were added since that row
// than the server still holds, so the rows drawn before are no longer next to these, or when the app restarted.
function unseen() {
	if (newestKey === null) return { packets: latest, gap: false };
	const fresh = packetsAdded - drawnThrough;
	const anchor = latest.length - fresh - 1;  // index of the newest row's packet in latest; -1 once it has dropped off
	const restarted = fresh < 0 || (anchor >= 0 && packetKey(latest[anchor]) !== newestKey);
	if (restarted || fresh > latest.length) return { packets: latest, gap: true };
	return { packets: latest.slice(anchor + 1), gap: false };
}

function scrolledDown() {
	return $("packet-list-scroll").scrollTop > SCROLL_SLACK_PX;
}

// new rows wait while the pointer is on the list or it is scrolled down, so rows never move under a click or a read
function held() {
	return pointerOnList || scrolledDown();
}

function drawHeldNote() {
	const { packets, gap } = unseen();
	const when = scrolledDown() ? "shown when the list is scrolled back to the top" : "shown when the pointer leaves the list";
	$("packet-list-held").textContent = `${count(packets.length)}${gap ? "+" : ""} new, ${when}`;
	$("packet-list-held").hidden = packets.length === 0;
}

function drawNew() {
	$("packet-list-held").hidden = true;
	const { packets, gap } = unseen();
	if (packets.length === 0) return;
	const body = $("packet-list-rows");
	// built in full before anything changes, so a packet that fails to draw leaves the list as it was for the next poll
	const rows = document.createDocumentFragment();
	for (let i = packets.length - 1; i >= 0; i -= 1) rows.append(packetRow(packets[i]));
	if (gap) body.replaceChildren();
	body.prepend(rows);
	while (body.rows.length > MAX_ROWS) body.lastElementChild.remove();
	newestKey = packetKey(packets.at(-1));
	drawnThrough = packetsAdded;
	drawFilterCount();
	drawStrip();
}

function release() {
	if (held()) {
		drawHeldNote();
	} else {
		drawNew();
	}
}

// ---- hover: what the packet's fields mean, and the conversation it belongs to ----

function conversationLines(packet) {
	if (packet.flow_id === null) return [tipText("Part of a connection that already ended, so no conversation counts it.")];
	const conversation = conversationOf.get(packet.flow_id);
	if (conversation === undefined) {
		return [tipText("Its conversation is not among the busiest ones the map lists right now.")];
	}
	return [
		tipTitle(`Conversation: ${conversation.name}`),
		tipFigures([
			["Total", bytes(conversation.bytes)],
			["Packets", count(conversation.packets)],
			["Ports", conversation.ports.join(", ") || "-"],
		]),
		tipText(conversation.reason),
	];
}

function packetTip(event, row) {
	const shown = shownFor.get(row);
	if (shown === undefined) return;
	const { packet } = shown;
	const named = (address, name) => (name === undefined ? address : `${name} (${address})`);
	const lines = [
		tipTitle(`${named(packet.src_ip, shown.names.src)} → ${named(packet.dst_ip, shown.names.dst)}`),
		tipText(`${dateTime(packet.ts)}, ${count(packet.frame_len)} bytes on the wire.`),
		tipText(protoText(packet.proto)),
	];
	const flags = flagsText(packet.tcp_flags);
	if (flags !== null) lines.push(tipText(flags));
	for (const port of [packet.src_port, packet.dst_port]) {
		const text = portText(port);
		if (text !== null) lines.push(tipText(`Port ${text}.`));
	}
	showTip(event, [...lines, ...conversationLines(packet)]);
}

$("packet-list-rows").addEventListener("pointermove", (event) => {
	const row = event.target.closest("tr");
	if (row === null) {
		hideTip();
		return;
	}
	packetTip(event, row);
});
$("packet-list-rows").addEventListener("pointerleave", hideTip);

$("packet-filter").addEventListener("input", applyFilter);
setUpStrip($("packet-strip"), $("packet-list-scroll"), packetTip, hideTip);

// the color legend, from the rules, so it can never disagree with the rows
$("packet-legend").replaceChildren(...RULES.map((rule) => {
	const item = document.createElement("span");
	item.className = "legend-item";
	item.title = rule.detail;
	const swatch = document.createElement("i");
	swatch.style.background = `var(${rule.color})`;
	swatch.setAttribute("aria-hidden", "true");
	item.append(swatch, rule.label);
	return item;
}));
$("packet-list-scroll").addEventListener("pointerenter", () => {
	pointerOnList = true;
});
$("packet-list-scroll").addEventListener("pointerleave", () => {
	pointerOnList = false;
	release();
});
// only crossing the top matters; checking on every scroll event would re-read the list many times a second
$("packet-list-scroll").addEventListener("scroll", () => {
	const scrolled = scrolledDown();
	if (scrolled === wasScrolled) return;
	wasScrolled = scrolled;
	release();
}, { passive: true });

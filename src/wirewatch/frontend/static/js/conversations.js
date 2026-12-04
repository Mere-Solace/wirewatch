// Conversation map, its table view, and the conversation detail pane. drawConversations takes the conversations
// from /api/state on every poll.
//
// The server sends running totals, not rates, so the rate is worked out here: how much a conversation's byte total
// grew over the last RATE_WINDOW_S seconds of polls. Totals grow when a flow ends, at least every 10 s for a busy
// connection (the sensor's flow age limit), so a shorter window would flicker between zero and a burst.

import { setDetail, currentDetail } from "./details.js";
import { $, bytes, cell, clockTime, count, dateTime } from "./format.js";

const RATE_WINDOW_S = 15;  // starting guess: longer than the 10 s flow age limit, so one flow ending isn't the whole rate
// the map shows only conversations whose total grew this recently; longer than the 10 s flow age limit, so a busy
// connection never drops off between two flows. The server's conversations.ACTIVE_SECONDS uses the same value.
const ACTIVE_S = 15;
const HISTORY_S = 300;  // how much rate history the detail pane draws
const HEAT_STEPS = 7;  // heat-1 .. heat-7 in style.css; heat-0 is a quiet tile
const QUIET_BYTES_PER_S = 1;  // below this a tile counts as quiet
const GAP_PX = 2;  // surface gap between tiles
const SMALL_TILE = { width: 110, height: 44 };  // below this a tile shows only its name
const TINY_TILE = { width: 40, height: 20 };  // below this a tile shows nothing; hover and the table still name it

// plain-language names for analysis/classify.py's categories
const CATEGORY_LABELS = {
	web: "Web browsing", streaming: "Streaming", dns: "DNS lookups", time_sync: "Time sync", discovery: "Device discovery",
	remote_access: "Remote access", file_transfer: "File transfer", email: "Email", voice_video: "Calls",
	failed: "Failed connections", unknown: "Unclassified",
};

function categoryText(conversation) {
	return CATEGORY_LABELS[conversation.category] ?? conversation.category;
}

// conversation key -> { conversation, samples: [{t, bytes}], firstSeen, lastGrew, peak }. lastGrew is null until the
// page has seen the total grow.
const tracked = new Map();
let polled = false;  // a poll has been recorded since the page loaded
let listed = [];  // keys in the latest poll, largest first
let active = [];  // the keys in listed whose total grew within ACTIVE_S, largest first
let selectedKey = null;
let pointerOnMap = false;
let heldPolls = 0;

function keyOf(conversation) {
	return `${conversation.device}|${conversation.name}|${conversation.proto}`;
}

// ---- rates ----

function record(conversations, now) {
	listed = [];
	for (const conversation of conversations) {
		const key = keyOf(conversation);
		let entry = tracked.get(key);
		if (entry === undefined) {
			// one that turns up later appeared because it grew; one already there when the page loaded may be long quiet
			entry = { conversation, samples: [], firstSeen: now, lastGrew: polled ? now : null, peak: 0 };
			tracked.set(key, entry);
		}
		const previous = entry.samples.at(-1);
		if (previous !== undefined && conversation.bytes > previous.bytes) entry.lastGrew = now;
		entry.conversation = conversation;
		entry.samples.push({ t: now, bytes: conversation.bytes });
		while (entry.samples.length > 0 && now - entry.samples[0].t > HISTORY_S + RATE_WINDOW_S) entry.samples.shift();
		entry.peak = Math.max(entry.peak, rateAt(entry, now));
		listed.push(key);
	}
	polled = true;
	// forget conversations unlisted for longer than the history, except the one being looked at
	for (const [key, entry] of tracked) {
		if (key !== selectedKey && now - (entry.samples.at(-1)?.t ?? now) > HISTORY_S) tracked.delete(key);
	}
}

// bytes per second over the window ending at t
function rateAt(entry, t) {
	const inWindow = entry.samples.filter((sample) => sample.t <= t && t - sample.t <= RATE_WINDOW_S);
	if (inWindow.length < 2) return 0;
	const first = inWindow[0];
	const last = inWindow.at(-1);
	return last.t > first.t ? Math.max(0, last.bytes - first.bytes) / (last.t - first.t) : 0;
}

function heatStep(rate, maxRate) {
	if (rate < QUIET_BYTES_PER_S || maxRate < QUIET_BYTES_PER_S) return 0;
	// log scale: a video stream and a DNS lookup differ by orders of magnitude
	const fraction = Math.log1p(rate) / Math.log1p(maxRate);
	return Math.min(HEAT_STEPS, Math.max(1, Math.ceil(fraction * HEAT_STEPS)));
}

function rateText(rate) {
	return rate < QUIET_BYTES_PER_S ? "quiet" : `${bytes(rate)}/s`;
}

// ---- squarified treemap: rectangles whose areas follow the values, as close to square as the values allow ----

function worst(row, side) {
	const sum = row.reduce((a, b) => a + b, 0);
	const max = Math.max(...row);
	const min = Math.min(...row);
	return Math.max((side * side * max) / (sum * sum), (sum * sum) / (side * side * min));
}

function placeRow(row, rect, out) {
	const sum = row.reduce((a, b) => a + b, 0);
	if (rect.w >= rect.h) {
		const width = sum / rect.h;
		let y = rect.y;
		for (const area of row) {
			out.push({ x: rect.x, y, w: width, h: area / width });
			y += area / width;
		}
		return { x: rect.x + width, y: rect.y, w: rect.w - width, h: rect.h };
	}
	const height = sum / rect.w;
	let x = rect.x;
	for (const area of row) {
		out.push({ x, y: rect.y, w: area / height, h: height });
		x += area / height;
	}
	return { x: rect.x, y: rect.y + height, w: rect.w, h: rect.h - height };
}

// weights largest first; returns one rectangle per weight, in the same order
function treemap(weights, width, height) {
	const total = weights.reduce((a, b) => a + b, 0);
	if (total <= 0 || width <= 0 || height <= 0) return [];
	const areas = weights.map((weight) => (weight / total) * width * height);
	const out = [];
	let rect = { x: 0, y: 0, w: width, h: height };
	let row = [];
	for (let i = 0; i < areas.length;) {
		const side = Math.min(rect.w, rect.h);
		const candidate = [...row, areas[i]];
		if (row.length === 0 || worst(candidate, side) <= worst(row, side)) {
			row = candidate;
			i += 1;
		} else {
			rect = placeRow(row, rect, out);
			row = [];
		}
	}
	if (row.length > 0) placeRow(row, rect, out);
	return out;
}

// ---- drawing ----

/** Take the conversations from /api/state, largest by bytes first or in any order. */
export function drawConversations(conversations) {
	const now = Date.now() / 1000;
	record(conversations.slice().sort((a, b) => b.bytes - a.bytes), now);
	// a quiet conversation keeps its totals here and on the server, so it comes back with them when it grows again
	active = listed.filter((key) => {
		const { lastGrew } = tracked.get(key);
		return lastGrew !== null && now - lastGrew <= ACTIVE_S;
	});
	const quiet = listed.length - active.length;
	$("conversation-count").textContent = listed.length > 0 ? `${active.length} active${quiet > 0 ? `, ${quiet} quiet` : ""}` : "";
	$("no-conversations").textContent = listed.length === 0
		? "No conversations yet. They appear within about 10 seconds of traffic."
		: `Nothing active in the last ${ACTIVE_S} seconds. The ${quiet} quiet conversations are in the table view.`;
	$("no-conversations").hidden = active.length > 0;
	$("map").hidden = active.length === 0;
	drawTable(now);
	if (currentDetail() === "conversation") drawDetail(now);
	if (pointerOnMap) {
		heldPolls += 1;
		$("map-held").textContent = "Paused while the pointer is on the map";
		$("map-held").hidden = false;
		return;
	}
	$("map-held").hidden = true;
	heldPolls = 0;
	drawMap(now);
}

function drawMap(now) {
	const map = $("map");
	const { width, height } = map.getBoundingClientRect();
	const entries = active.map((key) => tracked.get(key));
	const rates = entries.map((entry) => rateAt(entry, now));
	const maxRate = Math.max(0, ...rates);
	$("legend-max").textContent = maxRate >= QUIET_BYTES_PER_S ? `up to ${bytes(maxRate)}/s` : "all quiet";

	// square root of bytes: area still orders by size, but a long video stream doesn't shrink everything else to slivers
	const rects = treemap(entries.map((entry) => Math.sqrt(Math.max(entry.conversation.bytes, 1))), width, height);
	const focusedKey = document.activeElement?.dataset?.key;
	map.replaceChildren(...entries.map((entry, i) => {
		const { conversation } = entry;
		const rect = rects[i];
		const rate = rates[i];
		const key = active[i];
		const tile = document.createElement("button");
		tile.type = "button";
		tile.className = `tile heat-${heatStep(rate, maxRate)}`;
		tile.dataset.key = key;
		tile.setAttribute("role", "listitem");
		tile.setAttribute("aria-pressed", String(key === selectedKey));
		tile.setAttribute("aria-label",
			`${conversation.name}, ${conversation.proto} from ${conversation.device}: ${bytes(conversation.bytes)} total, ${rateText(rate)}`);
		Object.assign(tile.style, {
			left: `${rect.x + GAP_PX / 2}px`,
			top: `${rect.y + GAP_PX / 2}px`,
			width: `${Math.max(0, rect.w - GAP_PX)}px`,
			height: `${Math.max(0, rect.h - GAP_PX)}px`,
		});
		if (rect.w < SMALL_TILE.width || rect.h < SMALL_TILE.height) tile.classList.add("small");
		if (rect.w < TINY_TILE.width || rect.h < TINY_TILE.height) tile.classList.add("tiny");
		const name = document.createElement("span");
		name.className = "name";
		name.textContent = conversation.name;
		const sub = document.createElement("span");
		sub.className = "sub";
		sub.textContent = `${rateText(rate)} · ${bytes(conversation.bytes)}`;
		const who = document.createElement("span");
		who.className = "sub";
		who.textContent = `${categoryText(conversation)} · ${conversation.device}`;
		tile.append(name, sub, who);
		return tile;
	}));
	// keeps keyboard focus on the same conversation; preventScroll, or every poll would scroll the page back to the map
	if (focusedKey !== undefined) map.querySelector(`[data-key="${CSS.escape(focusedKey)}"]`)?.focus({ preventScroll: true });
}

function drawTable(now) {
	$("conversation-rows").replaceChildren(...listed.map((key) => {
		const { conversation } = tracked.get(key);
		const row = document.createElement("tr");
		row.append(
			cell(conversation.device, "mono"),
			cell(conversation.maker || "-"),
			cell(conversation.name, "mono"),
			cell(categoryText(conversation), "", conversation.reason),
			cell(conversation.proto, "mono"),
			cell(bytes(conversation.bytes), "mono num"),
			cell(rateText(rateAt(tracked.get(key), now)), "mono num"),
			cell(count(conversation.packets), "mono num"),
		);
		return row;
	}));
}

function drawSpark(entry, now) {
	const points = [];
	for (let t = now - HISTORY_S; t <= now; t += 5) points.push({ t, rate: rateAt(entry, t) });
	const max = Math.max(...points.map((point) => point.rate), 1);
	const coords = points.map((point) => {
		const x = ((point.t - (now - HISTORY_S)) / HISTORY_S) * 300;
		const y = 58 - (point.rate / max) * 54;
		return `${x.toFixed(1)},${y.toFixed(1)}`;
	});
	const svg = $("conv-spark");
	const baseline = document.createElementNS("http://www.w3.org/2000/svg", "line");
	Object.entries({ x1: 0, y1: 58, x2: 300, y2: 58 }).forEach(([name, value]) => baseline.setAttribute(name, value));
	const line = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
	line.setAttribute("points", coords.join(" "));
	svg.replaceChildren(baseline, line);
	svg.setAttribute("aria-label", `Rate over the last 5 minutes, peaking at ${bytes(max)}/s`);
	$("conv-spark-max").textContent = `${bytes(max)}/s`;
}

function drawDetail(now) {
	const entry = tracked.get(selectedKey);
	if (entry === undefined) {
		setDetail(null);
		return;
	}
	const { conversation } = entry;
	const listedTotal = listed.reduce((sum, key) => sum + tracked.get(key).conversation.bytes, 0);
	const stillListed = listed.includes(selectedKey);
	$("conv-name").textContent = conversation.name;
	$("conv-device").textContent = `device ${conversation.device}`;
	$("conv-proto").textContent = conversation.proto;
	$("conv-category").textContent = categoryText(conversation);
	$("conv-reason").textContent = conversation.reason;
	$("conv-maker").textContent = conversation.maker ? `maker ${conversation.maker}` : "";
	$("conv-rate").textContent = rateText(rateAt(entry, now));
	$("conv-peak").textContent = rateText(entry.peak);
	$("conv-bytes").textContent = bytes(conversation.bytes);
	$("conv-packets").textContent = count(conversation.packets);
	$("conv-avg").textContent = conversation.packets > 0 ? bytes(conversation.bytes / conversation.packets) : "-";
	$("conv-share").textContent = stillListed && listedTotal > 0
		? `${((conversation.bytes / listedTotal) * 100).toFixed(1)} %` : "-";
	$("conv-first").textContent = clockTime(entry.firstSeen);
	$("conv-first").title = dateTime(entry.firstSeen);
	$("conv-last").textContent = entry.lastGrew === null ? "not since the page opened" : clockTime(entry.lastGrew);
	$("conv-gone").hidden = stillListed;
	drawSpark(entry, now);
}

function select(key) {
	if (key === undefined) return;
	selectedKey = key;
	setDetail("conversation");
	for (const tile of $("map").children) tile.setAttribute("aria-pressed", String(tile.dataset.key === key));
	drawDetail(Date.now() / 1000);
}

// ---- events ----

$("map").addEventListener("click", (event) => select(event.target.closest(".tile")?.dataset.key));
$("map").addEventListener("pointerenter", () => {
	pointerOnMap = true;
});
$("map").addEventListener("pointerleave", () => {
	pointerOnMap = false;
	$("map-tip").hidden = true;
	if (heldPolls > 0) {
		heldPolls = 0;
		$("map-held").hidden = true;
		drawMap(Date.now() / 1000);
	}
});
$("map").addEventListener("pointermove", (event) => {
	const tile = event.target.closest(".tile");
	const tip = $("map-tip");
	if (tile === null) {
		tip.hidden = true;
		return;
	}
	const entry = tracked.get(tile.dataset.key);
	const { conversation } = entry;
	const name = document.createElement("div");
	name.className = "tip-name mono";
	name.textContent = conversation.name;
	const why = document.createElement("div");
	why.className = "tip-why";
	why.textContent = conversation.reason;
	const figures = document.createElement("dl");
	for (const [label, value] of [
		["Device", conversation.device],
		["Category", categoryText(conversation)],
		["Protocol", conversation.proto],
		["Rate now", rateText(rateAt(entry, Date.now() / 1000))],
		["Total", bytes(conversation.bytes)],
		["Packets", count(conversation.packets)],
	]) {
		const dt = document.createElement("dt");
		dt.textContent = label;
		const dd = document.createElement("dd");
		dd.className = "mono";
		dd.textContent = value;
		figures.append(dt, dd);
	}
	tip.replaceChildren(name, why, figures);
	tip.hidden = false;
	// keep the tip inside the window
	const { innerWidth, innerHeight } = window;
	const box = tip.getBoundingClientRect();
	tip.style.left = `${Math.min(event.clientX + 14, innerWidth - box.width - 8)}px`;
	tip.style.top = `${Math.min(event.clientY + 14, innerHeight - box.height - 8)}px`;
});
// the map's size follows the window, so lay the tiles out again when it changes
new ResizeObserver(() => {
	if (!pointerOnMap && active.length > 0) drawMap(Date.now() / 1000);
}).observe($("map"));
document.addEventListener("detail-change", (event) => {
	if (event.detail === "conversation") return;
	selectedKey = null;
	for (const tile of $("map").children) tile.setAttribute("aria-pressed", "false");
});

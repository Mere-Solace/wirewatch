// Dashboard page. Asks the server for new data once a second (docs/design/decisions.md: dashboard transport). Text from records
// is set with textContent, never innerHTML, because alert fields can carry names taken from captured traffic.
const POLL_MS = 1000;
// a server that stops answering without closing the connection shows as no connection after this long
const FETCH_TIMEOUT_MS = 3000;

const $ = (id) => document.getElementById(id);

let alerts = [];  // newest first, from the latest poll
let shownAlerts = [];  // what the table shows; falls behind alerts while the pointer is on the table
let selectedKey = null;
let drawnSignature = null;
// the rows hold still under the pointer, so a new alert never moves another row under a click
let pointerOnTable = false;

function pad(n) {
	return String(n).padStart(2, "0");
}

function clockTime(ts) {
	const d = new Date(ts * 1000);
	return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function dateTime(ts) {
	const d = new Date(ts * 1000);
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clockTime(ts)}`;
}

// every field, so two alerts from the same record that differ only in severity or evidence get different keys.
// Alerts that match in every field share a key, which is harmless since their rows and details are the same.
function alertKey(alert) {
	return JSON.stringify(alert);
}

// aria-current rather than aria-selected, which screen readers honor only inside a grid, not a plain table
function markSelected(row) {
	if (row.dataset.key === selectedKey) {
		row.setAttribute("aria-current", "true");
	} else {
		row.removeAttribute("aria-current");
	}
}

function cell(text, className, title) {
	const td = document.createElement("td");
	td.textContent = text;
	if (className) td.className = className;
	if (title) td.title = title;
	return td;
}

function drawHeader(state) {
	// packets holds only the newest few hundred and may be sampled; packet_total comes from stats and counts every one
	$("packet-count").textContent = state.packet_total.toLocaleString("en-US");
	// the newest record of each kind is enough: the server keeps every list in arrival order
	const times = [state.packets.at(-1), state.stats.at(-1), state.health, ...state.alerts].map((record) => record?.ts);
	const last = Math.max(...times.filter(Number.isFinite));
	$("last-record").textContent = Number.isFinite(last) ? dateTime(last) : "none yet";
}

function drawAlerts() {
	if (pointerOnTable) {
		drawHeldNote();
		return;
	}
	$("alerts-held").hidden = true;

	// every key, not just the ends: once the server is full, an alert can drop out of the middle as another arrives
	// there. JSON never contains a raw newline, so the joined string can't match a different list.
	const signature = alerts.map(alertKey).join("\n");
	if (signature === drawnSignature) return;  // unchanged; redrawing would reset hover and focus every second

	const focusedKey = document.activeElement?.dataset?.key;
	$("alert-rows").replaceChildren(...alerts.map((alert) => {
		const row = document.createElement("tr");
		row.dataset.key = alertKey(alert);
		row.tabIndex = 0;
		markSelected(row);
		row.append(
			cell(clockTime(alert.ts), "mono", dateTime(alert.ts)),
			cell(alert.severity, `mono sev-${alert.severity}`),
			cell(alert.device, "mono"),
			cell(alert.title),
		);
		return row;
	}));
	if (focusedKey !== undefined) {
		[...$("alert-rows").rows].find((row) => row.dataset.key === focusedKey)?.focus();
	}
	shownAlerts = alerts;
	$("no-alerts").hidden = alerts.length > 0;
	drawDetail();
	drawnSignature = signature;  // only after a full draw, so a draw that throws is tried again next poll
}

function drawHeldNote() {
	const shown = new Set(shownAlerts.map(alertKey));
	const waiting = alerts.filter((alert) => !shown.has(alertKey(alert))).length;
	$("alerts-held").textContent = `${waiting} new, shown when the pointer leaves the table`;
	$("alerts-held").hidden = waiting === 0;
}

function drawDetail() {
	const alert = shownAlerts.find((candidate) => alertKey(candidate) === selectedKey);
	$("detail").hidden = alert === undefined;
	$("detail-empty").hidden = alert !== undefined;
	if (alert === undefined) return;

	$("detail-title").textContent = alert.title;
	$("detail-severity").textContent = alert.severity;
	$("detail-severity").className = `mono sev-${alert.severity}`;
	$("detail-device").textContent = alert.device;
	$("detail-rule").textContent = alert.rule;
	$("detail-time").textContent = dateTime(alert.ts);
	$("detail-what").textContent = alert.what;
	$("detail-why").textContent = alert.why;
	$("detail-next").textContent = alert.next;

	const evidence = Object.entries(alert.evidence ?? {});
	$("detail-evidence").replaceChildren(...evidence.map(([name, value]) => {
		const row = document.createElement("tr");
		row.append(cell(name, "mono"), cell(String(value), "mono"));
		return row;
	}));
	$("no-evidence").hidden = evidence.length > 0;
}

// marks the row in place instead of redrawing, so selecting never pulls in alerts that are being held back
function select(row) {
	if (row === null) return;
	selectedKey = row.dataset.key;
	for (const other of $("alert-rows").rows) {
		markSelected(other);
	}
	drawDetail();
}

$("alert-table").addEventListener("pointerenter", () => {
	pointerOnTable = true;
});
$("alert-table").addEventListener("pointerleave", () => {
	pointerOnTable = false;
	drawAlerts();
});
$("alert-rows").addEventListener("click", (event) => select(event.target.closest("tr")));
$("alert-rows").addEventListener("keydown", (event) => {
	if (event.key !== "Enter" && event.key !== " ") return;
	event.preventDefault();
	select(event.target.closest("tr"));
});

async function fetchState() {
	const response = await fetch("/api/state", { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
	if (!response.ok) throw new Error(`HTTP ${response.status}`);
	return response.json();
}

async function refresh() {
	let state;
	try {
		state = await fetchState();
	} catch {
		$("connection").hidden = false;  // only a failed request or unreadable reply means no connection
		return;
	}
	$("connection").hidden = true;

	try {
		if ($("raw-panel").open) $("raw").textContent = JSON.stringify(state, null, 2);
		// the server keeps alerts in arrival order; reversed first so equal times show the latest arrival on top
		alerts = state.alerts.slice().reverse().sort((a, b) => b.ts - a.ts);
		drawHeader(state);
		drawAlerts();
	} catch (error) {
		console.error(
			"Could not draw the latest /api/state, probably because a record has an unexpected shape. "
			+ "The page keeps what it last drew and tries again on the next poll. Open 'Raw /api/state' to see the data.",
			error,
		);
	}
}

// waits for each answer before asking again, so a slow server never piles up requests
async function poll() {
	await refresh();
	setTimeout(poll, POLL_MS);
}
poll();

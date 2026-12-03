// Alert table and detail pane. drawAlerts takes the alerts from /api/state on every poll.

import { $, cell, clockTime, dateTime } from "./format.js";

let alerts = [];  // newest first, from the latest poll
let shownAlerts = [];  // what the table shows; falls behind alerts while the pointer is on the table
let selectedKey = null;
let drawnSignature = null;
// the rows hold still under the pointer, so a new alert never moves another row under a click
let pointerOnTable = false;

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

/** Draw the table from the server's alerts, which arrive oldest first. */
export function drawAlerts(serverAlerts) {
	// reversed first so equal times show the latest arrival on top
	alerts = serverAlerts.slice().reverse().sort((a, b) => b.ts - a.ts);
	$("alert-count").textContent = alerts.length > 0 ? String(alerts.length) : "";
	draw();
}

function draw() {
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
	$("alert-table").hidden = alerts.length === 0;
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
	$("detail-evidence").closest("table").hidden = evidence.length === 0;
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
	draw();
});
$("alert-rows").addEventListener("click", (event) => select(event.target.closest("tr")));
$("alert-rows").addEventListener("keydown", (event) => {
	if (event.key !== "Enter" && event.key !== " ") return;
	event.preventDefault();
	select(event.target.closest("tr"));
});

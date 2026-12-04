// Dashboard entry point. Asks the server for new data once a second (docs/design/decisions.md: dashboard transport)
// and hands each part of /api/state to the module that draws it.

import { drawAlerts } from "./js/alerts.js";
import { drawCharts, rebuildCharts } from "./js/charts.js";
import { $, count, dateTime } from "./js/format.js";
import { drawConversations } from "./js/conversations.js";
import { drawPackets } from "./js/packets.js";
import { drawHealth } from "./js/panels.js";

const POLL_MS = 1000;
// a server that stops answering without closing the connection shows as no connection after this long
const FETCH_TIMEOUT_MS = 3000;
const THEME_KEY = "wirewatch-theme";

function drawHeader(state) {
	// packets holds only the newest few hundred and may be sampled; packet_total comes from stats and counts every one
	$("packet-count").textContent = count(state.packet_total);
	// the newest record of each kind is enough: the server keeps every list in arrival order
	const times = [state.packets.at(-1), state.stats.at(-1), state.health, ...state.alerts].map((record) => record?.ts);
	const last = Math.max(...times.filter(Number.isFinite));
	$("last-record").textContent = Number.isFinite(last) ? dateTime(last) : "none yet";
}

// ---- theme: follows the system until the button picks one, which is remembered in this browser ----

function currentTheme() {
	const chosen = document.documentElement.dataset.theme;
	if (chosen) return chosen;
	return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function showThemeButton() {
	const other = currentTheme() === "dark" ? "light" : "dark";
	$("theme-toggle").textContent = `${other[0].toUpperCase()}${other.slice(1)} theme`;
}

function setTheme(theme) {
	document.documentElement.dataset.theme = theme;
	localStorage.setItem(THEME_KEY, theme);
	showThemeButton();
	rebuildCharts();
}

const savedTheme = localStorage.getItem(THEME_KEY);
if (savedTheme === "light" || savedTheme === "dark") document.documentElement.dataset.theme = savedTheme;
showThemeButton();
$("theme-toggle").addEventListener("click", () => setTheme(currentTheme() === "dark" ? "light" : "dark"));
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
	if (document.documentElement.dataset.theme) return;  // a chosen theme wins over the system
	showThemeButton();
	rebuildCharts();
});

// ---- polling ----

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
		drawHeader(state);
		drawCharts(state.stats);
		drawAlerts(state.alerts);
		drawHealth(state.health);
		drawConversations(state.conversations);
		drawPackets(state.packets, state.packets_added, state.sample_every, state.packet_total, state.names, state.conversations);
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

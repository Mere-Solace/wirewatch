// Small DOM and formatting helpers shared by the dashboard modules. Pure apart from $ and cell, which touch the DOM.

export const $ = (id) => document.getElementById(id);

// Record text goes in with textContent, never innerHTML: names and addresses come from captured traffic.
export function cell(text, className, title) {
	const td = document.createElement("td");
	td.textContent = text;
	if (className) td.className = className;
	if (title) td.title = title;
	return td;
}

function pad(n) {
	return String(n).padStart(2, "0");
}

// ts is epoch seconds, shown in the browser's local time
export function clockTime(ts) {
	const d = new Date(ts * 1000);
	return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function dateTime(ts) {
	const d = new Date(ts * 1000);
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clockTime(ts)}`;
}

export function count(n) {
	return Math.round(n).toLocaleString("en-US");
}

// one decimal below 10 so slow rates don't all read as 0 or 1
export function rate(n) {
	return n < 10 ? n.toFixed(1) : count(n);
}

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"];

// decimal units, as network tools use
export function bytes(n) {
	let unit = 0;
	while (n >= 1000 && unit < BYTE_UNITS.length - 1) {
		n /= 1000;
		unit += 1;
	}
	return `${unit === 0 ? Math.round(n) : n.toFixed(1)} ${BYTE_UNITS[unit]}`;
}

const SHORT_UNITS = ["", "k", "M", "G", "T"];

// compact axis labels: 1200 -> 1.2k; the panel heading names the unit
export function short(n) {
	let unit = 0;
	while (Math.abs(n) >= 1000 && unit < SHORT_UNITS.length - 1) {
		n /= 1000;
		unit += 1;
	}
	const digits = Number.isInteger(n) || Math.abs(n) >= 10 ? 0 : 1;
	return `${n.toFixed(digits)}${SHORT_UNITS[unit]}`;
}

// axis ticks: seconds only when ticks are closer than a minute apart
export function tickTimes(ticks) {
	const withSeconds = ticks.length > 1 && ticks[1] - ticks[0] < 60;
	return ticks.map((ts) => (withSeconds ? clockTime(ts) : clockTime(ts).slice(0, 5)));
}

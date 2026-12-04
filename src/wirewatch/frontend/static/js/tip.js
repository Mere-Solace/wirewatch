// The one hover tip the page shares (#tip): the conversation map and the packet list fill it and place it here.

import { $ } from "./format.js";

const OFFSET_PX = 14;  // from the pointer, so the tip never sits under it
const EDGE_PX = 8;  // kept clear of the window's edges

/** Show the tip near the pointer of event, holding nodes. */
export function showTip(event, nodes) {
	const tip = $("tip");
	tip.replaceChildren(...nodes);
	tip.hidden = false;
	const { innerWidth, innerHeight } = window;
	const box = tip.getBoundingClientRect();
	tip.style.left = `${Math.min(event.clientX + OFFSET_PX, innerWidth - box.width - EDGE_PX)}px`;
	tip.style.top = `${Math.min(event.clientY + OFFSET_PX, innerHeight - box.height - EDGE_PX)}px`;
}

export function hideTip() {
	$("tip").hidden = true;
}

/** A tip line: a bold title, muted text, or a label/value list, built from text only. */
export function tipTitle(text) {
	const div = document.createElement("div");
	div.className = "tip-name mono";
	div.textContent = text;
	return div;
}

export function tipText(text) {
	const div = document.createElement("div");
	div.className = "tip-why";
	div.textContent = text;
	return div;
}

export function tipFigures(pairs) {
	const list = document.createElement("dl");
	for (const [label, value] of pairs) {
		const dt = document.createElement("dt");
		dt.textContent = label;
		const dd = document.createElement("dd");
		dd.className = "mono";
		dd.textContent = value;
		list.append(dt, dd);
	}
	return list;
}

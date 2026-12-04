// Overview strip beside the packet list, like Wireshark's packet map scrollbar: one line per shown row, top to
// bottom in list order, colored by its rule, with a box for the part of the list in view. Clicking scrolls there,
// and hovering a line hands its row to onHover.

import { RULES } from "./packet_colors.js";

const VIEW_BOX_PX = 1.5;  // outline width of the in-view box

let scroll = null;
let strip = null;
let shownRows = [];  // the rows drawn, in list order
let onHoverRow = () => {};
let onLeave = () => {};

function token(name) {
	return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function rowAt(event) {
	if (shownRows.length === 0) return null;
	const box = strip.getBoundingClientRect();
	const i = Math.floor(((event.clientY - box.top) / box.height) * shownRows.length);
	return shownRows[Math.min(shownRows.length - 1, Math.max(0, i))];
}

/** Attach the strip to its canvas and the list's scroll container; call once. */
export function setUpStrip(canvas, scrollContainer, hover, leave) {
	strip = canvas;
	scroll = scrollContainer;
	onHoverRow = hover;
	onLeave = leave;
	strip.addEventListener("click", (event) => {
		const row = rowAt(event);
		if (row !== null) row.scrollIntoView({ block: "center" });
	});
	strip.addEventListener("pointermove", (event) => {
		const row = rowAt(event);
		if (row !== null) onHoverRow(event, row);
	});
	strip.addEventListener("pointerleave", () => onLeave());
	scroll.addEventListener("scroll", () => drawStrip(), { passive: true });
	new ResizeObserver(() => drawStrip()).observe(scroll);
	// the colors are theme tokens, so redraw when the theme changes
	new MutationObserver(() => drawStrip()).observe(document.documentElement, { attributeFilter: ["data-theme"] });
	matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => drawStrip());
}

/** Redraw from the list's rows that are not hidden; rows carry their rule's index in data-rule. */
export function drawStrip() {
	if (strip === null) return;
	shownRows = Array.from(scroll.querySelectorAll("tbody tr")).filter((row) => !row.hidden);
	strip.hidden = scroll.hidden || shownRows.length === 0;
	if (strip.hidden) return;

	const ratio = window.devicePixelRatio || 1;
	const height = scroll.clientHeight;
	const width = strip.clientWidth;
	strip.style.height = `${height}px`;
	strip.width = Math.round(width * ratio);
	strip.height = Math.round(height * ratio);
	const ctx = strip.getContext("2d");
	ctx.scale(ratio, ratio);
	ctx.fillStyle = token("--panel-head");
	ctx.fillRect(0, 0, width, height);

	const colors = RULES.map((rule) => token(rule.color));
	const lineHeight = height / shownRows.length;
	shownRows.forEach((row, i) => {
		ctx.fillStyle = colors[Number(row.dataset.rule)] ?? colors.at(-1);
		ctx.fillRect(0, i * lineHeight, width, Math.max(lineHeight, 1));
	});

	// the in-view box, as a share of the whole list
	const top = (scroll.scrollTop / scroll.scrollHeight) * height;
	const boxHeight = Math.min(height, (scroll.clientHeight / scroll.scrollHeight) * height);
	ctx.strokeStyle = token("--fg");
	ctx.lineWidth = VIEW_BOX_PX;
	ctx.strokeRect(VIEW_BOX_PX / 2, top + VIEW_BOX_PX / 2, width - VIEW_BOX_PX, Math.max(boxHeight - VIEW_BOX_PX, 2));
}

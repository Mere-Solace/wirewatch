// Health and conversation panels. Both stay on their empty state until the analysis modules produce the records.

import { $, bytes, cell, count, dateTime } from "./format.js";

// Starting guess for coloring the score; the health module owns what the score means
const SCORE_OK_MIN = 80;
const SCORE_DEGRADED_MIN = 50;

const SEGMENT_LABELS = { this_pc: "This PC", wifi: "Wi-Fi", router: "Router", internet: "Internet", dns: "DNS" };
const STATUS_LABELS = { ok: "OK", degraded: "Degraded", bad: "Bad" };

/** Draw the latest health record, or the empty state when there is none (null). */
export function drawHealth(health) {
	$("health").hidden = health === null;
	$("no-health").hidden = health !== null;
	if (health === null) return;

	const status = health.score >= SCORE_OK_MIN ? "ok" : health.score >= SCORE_DEGRADED_MIN ? "degraded" : "bad";
	$("health-score").textContent = String(health.score);
	$("health-score").className = `score mono status-${status}`;
	$("health-cause").textContent = health.cause;
	$("health-time").textContent = dateTime(health.ts);
	$("health-rtt").textContent = health.handshake_rtt_ms === null ? "-" : `${health.handshake_rtt_ms.toFixed(1)} ms`;
	$("health-retransmissions").textContent = count(health.retransmissions);
	$("health-dns-failures").textContent = count(health.dns_failures);

	$("health-segments").replaceChildren(...health.segments.map((segment) => {
		const row = document.createElement("tr");
		row.append(
			cell(SEGMENT_LABELS[segment.name] ?? segment.name),
			cell(STATUS_LABELS[segment.status] ?? segment.status, `status-${segment.status}`),
			cell(segment.rtt_ms === null ? "-" : `${segment.rtt_ms.toFixed(1)} ms`, "mono num"),
			cell(segment.loss_pct === null ? "-" : `${segment.loss_pct.toFixed(1)} %`, "mono num"),
		);
		return row;
	}));
	$("health-segments").closest("table").hidden = health.segments.length === 0;
}

let drawnConversations = null;

/** Draw the conversation list, largest by bytes first. */
export function drawConversations(conversations) {
	const signature = JSON.stringify(conversations);
	if (signature === drawnConversations) return;  // unchanged; a redraw would lose the scroll position

	const sorted = conversations.slice().sort((a, b) => b.bytes - a.bytes);
	$("conversation-count").textContent = sorted.length > 0 ? String(sorted.length) : "";
	$("conversation-rows").replaceChildren(...sorted.map((conversation) => {
		const row = document.createElement("tr");
		row.append(
			cell(conversation.device, "mono"),
			cell(conversation.maker || "-"),
			cell(conversation.name, "mono"),
			cell(conversation.proto, "mono"),
			cell(bytes(conversation.bytes), "mono num"),
			cell(count(conversation.packets), "mono num"),
		);
		return row;
	}));
	$("conversation-table").hidden = sorted.length === 0;
	$("no-conversations").hidden = sorted.length > 0;
	drawnConversations = signature;
}

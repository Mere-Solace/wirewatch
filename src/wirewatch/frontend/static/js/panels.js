// Health bar, under the live charts. It stays on its empty state until the health module produces records.

import { METRIC_TEXT, SEGMENT_TEXT, segmentFigures } from "./explain.js";
import { $, count, dateTime } from "./format.js";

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
		const item = document.createElement("li");
		item.className = `segment status-${segment.status}`;
		const name = document.createElement("span");
		name.className = "segment-name";
		name.textContent = SEGMENT_LABELS[segment.name] ?? segment.name;
		const status = document.createElement("span");
		status.className = "segment-status";
		status.textContent = STATUS_LABELS[segment.status] ?? segment.status;
		const figures = document.createElement("span");
		figures.className = "segment-figures mono";
		figures.textContent = segmentFigures(segment);
		item.append(name, status, figures);
		item.title = SEGMENT_TEXT[segment.name] ?? "";
		return item;
	}));
	$("health-segments").hidden = health.segments.length === 0;
}

// the metric labels explain themselves on hover; set once, since the labels never change
for (const [id, text] of [["health-rtt", METRIC_TEXT.rtt], ["health-retransmissions", METRIC_TEXT.retransmissions],
	["health-dns-failures", METRIC_TEXT.dnsFailures]]) {
	$(id).parentElement.title = text;
}

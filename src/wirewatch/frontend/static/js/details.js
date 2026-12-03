// The Details pane shows one thing at a time: the conversation or the alert selected last, or a hint when neither is.
// Each module draws its own article; this only says which one is visible, and tells the others when it changes.

import { $ } from "./format.js";

const ARTICLES = { conversation: "conversation-detail", alert: "detail" };
let current = null;

export function currentDetail() {
	return current;
}

/** Show the article for kind ("conversation" or "alert"), or the hint for null. */
export function setDetail(kind) {
	for (const [name, id] of Object.entries(ARTICLES)) $(id).hidden = name !== kind;
	$("detail-empty").hidden = kind !== null;
	if (kind === current) return;
	current = kind;
	document.dispatchEvent(new CustomEvent("detail-change", { detail: kind }));
}

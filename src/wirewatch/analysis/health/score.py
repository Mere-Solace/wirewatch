"""Health scoring: turns the measured inputs into a 0-100 score, one sentence naming the worst input, and a status for
each input. Pure functions; HealthMetric in metric.py measures the inputs from records.
"""

from typing import Literal

from wirewatch.records import SegmentStatus

type Input = Literal["handshake_rtt_ms", "retransmit_pct", "dns_fail_pct", "drop_pct"]

# input: (weight, value at which it counts as fully bad). Weights are relative; inputs that were not measured are left
# out and the rest rescaled. Starting guesses from #38 (Connor's first version), with ping removed (passive inputs
# only, docs/design/decisions.md) and drops taking its place:
# - handshake_rtt_ms: 200 ms is a slow connection start to a person; a nearby server answers in tens of ms
# - retransmit_pct: TCP throughput falls off sharply past a few percent loss, so 5% is already bad
# - dns_fail_pct: one lookup in ten failing breaks pages visibly
# - drop_pct: share of packets the capture missed; past 5% this PC can't keep up and the other inputs undercount
INPUTS: dict[Input, tuple[float, float]] = {
	"handshake_rtt_ms": (25, 200.0),
	"retransmit_pct": (35, 5.0),
	"dns_fail_pct": (20, 10.0),
	"drop_pct": (20, 5.0),
}
# starting guess: an input is degraded from half its fully bad value, and bad at it
DEGRADED_FRACTION = 0.5

_PROBLEMS: dict[Input, str] = {
	"handshake_rtt_ms": "Connections are slow to start, with a median TCP handshake of {v:.0f} ms.",
	"retransmit_pct": "{v:.1f}% of TCP packets are resends, which usually means loss on the path.",
	"dns_fail_pct": "{v:.1f}% of DNS lookups are failing, so sites may not load by name.",
	"drop_pct": "The capture is missing {v:.1f}% of packets, so this PC is too busy to see all traffic.",
}
_NORMAL: dict[Input, str] = {
	"handshake_rtt_ms": "a median TCP handshake of {v:.0f} ms",
	"retransmit_pct": "{v:.1f}% TCP resends",
	"dns_fail_pct": "{v:.1f}% failed DNS lookups",
	"drop_pct": "{v:.1f}% of packets missed by the capture",
}


def _badness(name: Input, value: float) -> float:
	"""0 for a perfect value, 1 at or past the fully bad value."""
	return min(value / INPUTS[name][1], 1.0)


def status(name: Input, value: float) -> SegmentStatus:
	"""ok, degraded or bad for one measured input."""
	badness = _badness(name, value)
	if badness >= 1.0:
		return "bad"
	return "degraded" if badness >= DEGRADED_FRACTION else "ok"


def health_score(values: dict[Input, float | None]) -> tuple[int, str] | None:
	"""The score from 0 (bad) to 100 (perfect), and one sentence naming the worst input and its value.

	values holds each input in its unit (see INPUTS); None means not measured, and it is left out of the score.
	Returns None when no input was measured.
	"""
	measured: dict[Input, float] = {name: value for name, value in values.items() if value is not None}
	if not measured:
		return None

	total_weight = sum(INPUTS[name][0] for name in measured)
	penalties = {name: INPUTS[name][0] * _badness(name, value) for name, value in measured.items()}
	score = round(100 - 100 * sum(penalties.values()) / total_weight)

	# the worst input by its own scale, so a heavily weighted input that is fine doesn't hide a light one that is bad
	worst = max(measured, key=lambda name: _badness(name, measured[name]))
	value = measured[worst]
	if status(worst, value) == "ok":
		cause = f"Nothing looks wrong; the weakest sign is {_NORMAL[worst].format(v=value)}."
	else:
		cause = _PROBLEMS[worst].format(v=value)
	return score, cause

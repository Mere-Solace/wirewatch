// Time-series charts from the sensor's stats records, drawn with uPlot (loaded as a global by index.html).
// Each stats record covers one interval, so a rate is the record's count divided by its interval_seconds.

import { versusAverage } from "./explain.js";
import { $, bytes, clockTime, count, rate, short, tickTimes } from "./format.js";

const CHART_HEIGHT_PX = 150;

// colors name CSS tokens in style.css, read when a chart is built so the theme applies
const CHARTS = [
	{
		id: "packets",
		format: rate,
		series: [{ label: "Packets/s", color: "--accent", value: packetRate }],
	},
	{
		id: "bytes",
		format: (n) => `${bytes(n)}/s`,
		series: [{ label: "Bytes/s", color: "--accent", value: byteRate }],
	},
	{
		id: "drops",
		format: rate,
		series: [
			{ label: "Kernel", color: "--bad", value: (s) => s.drops_kernel / s.interval_seconds },
			{ label: "Interface", color: "--warn", value: (s) => s.drops_interface / s.interval_seconds },
			{ label: "Output", color: "--accent", value: (s) => s.drops_output / s.interval_seconds },
		],
	},
];

const BITS_PER_BYTE = 8;

function packetRate(s) {
	return s.packets / s.interval_seconds;
}

function byteRate(s) {
	return s.bytes / s.interval_seconds;
}

function dropRate(s) {
	return (s.drops_kernel + s.drops_interface + s.drops_output) / s.interval_seconds;
}

function average(values) {
	return values.length === 0 ? 0 : values.reduce((a, b) => a + b, 0) / values.length;
}

// bits per second, the unit internet plans are sold in: "12 Mbit/s", "4.8 kbit/s"
function bitRate(bytesPerSecond) {
	const bits = bytesPerSecond * BITS_PER_BYTE;
	const [value, unit] = bits >= 1e6 ? [bits / 1e6, "Mbit/s"] : [bits / 1e3, "kbit/s"];
	return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)} ${unit}`;
}

// one sentence for the moment at stats[i]: the reading in words and how it compares with the window
const MOMENT = {
	packets: (s, i) => {
		const value = packetRate(s[i]);
		const versus = versusAverage(value, average(s.map(packetRate)));
		return `At ${clockTime(s[i].ts)}: ${rate(value)} packets a second${versus ? `, ${versus}` : ""}.`;
	},
	bytes: (s, i) => {
		const value = byteRate(s[i]);
		const versus = versusAverage(value, average(s.map(byteRate)));
		return `At ${clockTime(s[i].ts)}: ${bytes(value)}/s, about ${bitRate(value)}${versus ? `, ${versus}` : ""}.`;
	},
	drops: (s, i) => {
		const r = s[i];
		if (dropRate(r) === 0) return `At ${clockTime(r.ts)}: nothing dropped. The capture saw every packet.`;
		const parts = [
			[r.drops_kernel, "by the kernel, which ran out of buffer"],
			[r.drops_interface, "by the network card"],
			[r.drops_output, "by the sensor, because the app fell behind"],
		].filter(([n]) => n > 0).map(([n, where]) => `${count(n)} ${where}`);
		return `At ${clockTime(r.ts)}: ${parts.join(", ")}. Those packets are missing from every count.`;
	},
};

// one sentence for the whole window, shown when the pointer is not on the chart
const SUMMARY = {
	packets: (s) => peakSummary(s, packetRate, (v) => `${rate(v)}/s`),
	bytes: (s) => peakSummary(s, byteRate, (v) => `${bytes(v)}/s (${bitRate(v)})`),
	drops: (s) => {
		const seconds = s.filter((r) => dropRate(r) > 0).length;
		return seconds === 0
			? "No drops in this window: the capture saw every packet. Hover the chart to read a moment."
			: `Drops in ${count(seconds)} of the last ${count(s.length)} intervals. Hover the chart to see where.`;
	},
};

function peakSummary(s, valueOf, format) {
	const values = s.map(valueOf);
	const peak = Math.max(...values);
	const at = s[values.indexOf(peak)].ts;
	return `Average ${format(average(values))}, peak ${format(peak)} at ${clockTime(at)}. Hover the chart to read a moment.`;
}

function explain(chart, idx) {
	const text = stats.length === 0 ? "" : idx === null || idx === undefined || stats[idx] === undefined
		? SUMMARY[chart.id](stats) : MOMENT[chart.id](stats, idx);
	$(`${chart.id}-explain`).textContent = text;
}

let stats = [];
let drawnKey = null;
const plots = new Map();  // chart id -> uPlot

// the chart's div has no padding of its own, so its content width is the canvas width
function chartWidth(chart) {
	return $(`${chart.id}-chart`).getBoundingClientRect().width;
}

function token(name) {
	return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function columns(chart) {
	return [stats.map((s) => s.ts), ...chart.series.map((series) => stats.map(series.value))];
}

function build(chart) {
	const wrap = $(`${chart.id}-chart`);
	const axisFont = `11px ${token("--mono")}`;
	const axis = {
		stroke: token("--muted"),
		font: axisFont,
		grid: { stroke: token("--line"), width: 1 },
		ticks: { stroke: token("--line"), width: 1 },
	};
	const options = {
		width: chartWidth(chart),
		height: CHART_HEIGHT_PX,
		padding: [8, 32, 0, 0],  // top, right: room for half of the last time label
		legend: { show: chart.series.length > 1 },
		cursor: { drag: { x: false, y: false } },
		hooks: { setCursor: [(plot) => explain(chart, plot.cursor.idx)] },
		scales: {
			x: { time: true },
			// from zero, so a quiet network reads as low rather than as noise stretched to fill the chart
			y: { range: (_plot, _min, max) => [0, Math.max(max, 1) * 1.1] },
		},
		axes: [
			{ ...axis, values: (_plot, ticks) => tickTimes(ticks) },
			{ ...axis, size: 48, values: (_plot, ticks) => ticks.map(short) },
		],
		series: [
			{ value: (_plot, ts) => (ts == null ? "-" : clockTime(ts)) },
			...chart.series.map((series) => ({
				label: series.label,
				stroke: token(series.color),
				width: 1.5,
				value: (_plot, v) => (v == null ? "-" : chart.format(v)),
			})),
		],
	};
	plots.get(chart.id)?.destroy();
	plots.set(chart.id, new uPlot(options, columns(chart), wrap));
}

/** Draw the charts from the server's stats records, oldest first. Skips the redraw when nothing new arrived. */
export function drawCharts(serverStats) {
	stats = serverStats;
	const key = `${stats.length}:${stats.at(-1)?.ts}`;
	if (key === drawnKey) return;

	const latest = stats.at(-1);
	for (const chart of CHARTS) {
		$(`${chart.id}-empty`).hidden = stats.length > 0;
		$(`${chart.id}-now`).textContent = latest === undefined
			? ""
			: chart.series.map((series) => chart.format(series.value(latest))).join(" / ");
		if (plots.has(chart.id)) {
			plots.get(chart.id).setData(columns(chart));
		} else {
			build(chart);
		}
		explain(chart, plots.get(chart.id).cursor.idx);
	}
	drawHeaderRates(latest);
	drawnKey = key;
}

function drawHeaderRates(latest) {
	$("packet-rate").textContent = latest === undefined ? "-" : `${rate(latest.packets / latest.interval_seconds)}/s`;
	$("throughput").textContent = latest === undefined ? "-" : `${bytes(latest.bytes / latest.interval_seconds)}/s`;
	const dropped = stats.reduce((sum, s) => sum + s.drops_kernel + s.drops_interface + s.drops_output, 0);
	$("dropped").textContent = count(dropped);
	$("dropped").classList.toggle("bad", dropped > 0);
}

/** Rebuild every chart, so a theme change reaches the canvas, which does not read CSS. */
export function rebuildCharts() {
	for (const chart of CHARTS) build(chart);
}

const resize = new ResizeObserver(() => {
	for (const chart of CHARTS) {
		plots.get(chart.id)?.setSize({ width: chartWidth(chart), height: CHART_HEIGHT_PX });
	}
});
for (const chart of CHARTS) resize.observe($(`${chart.id}-chart`));

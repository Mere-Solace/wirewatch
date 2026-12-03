// Time-series charts from the sensor's stats records, drawn with uPlot (loaded as a global by index.html).
// Each stats record covers one interval, so a rate is the record's count divided by its interval_seconds.

import { $, bytes, clockTime, count, rate, short, tickTimes } from "./format.js";

const CHART_HEIGHT_PX = 150;

// colors name CSS tokens in style.css, read when a chart is built so the theme applies
const CHARTS = [
	{
		id: "packets",
		format: rate,
		series: [{ label: "Packets/s", color: "--accent", value: (s) => s.packets / s.interval_seconds }],
	},
	{
		id: "bytes",
		format: (n) => `${bytes(n)}/s`,
		series: [{ label: "Bytes/s", color: "--accent", value: (s) => s.bytes / s.interval_seconds }],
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

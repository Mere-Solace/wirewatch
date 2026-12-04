// Wirewatch: implementation phase pitch deck (CS4622, December 4 2026)
// Build: typst compile docs/slides/main.typ   (live preview: typst watch)
// CI builds the PDF: a pull request gets it as an artifact, and a slides-* tag publishes it as a release
// (.github/workflows/slides.yml).
// Screenshots in img/ come from the real app replaying a capture of ordinary browsing, with the synthetic
// port scan and ARP spoof pcaps from testdata/ merged in.

#import "@preview/touying:0.8.0": *
#import themes.metropolis: *
#import "@preview/fletcher:0.5.8" as fletcher: diagram, node, edge

// ---- palette: dark slate with a navy tint, and the logo's sky blue ----

#let bg = rgb("#111821")
#let surface = rgb("#18222f")  // header bar, cards
#let raised = rgb("#22303f")  // lines
#let node-fill = rgb("#173a5e")  // diagram boxes: the team deck's blue, darkened
#let fg = rgb("#e4e8ee")
#let muted = rgb("#8d97a5")
#let sky = rgb("#5ec0f5")  // the logo's circle
#let sky-dim = rgb("#2b5f80")
#let orange = rgb("#f2a65a")
#let rust = rgb("#a9542a")

#let logo(size) = box(image("logo.png", width: size, height: size))

#show: metropolis-theme.with(
  aspect-ratio: "16-9",
  header: self => text(fill: fg, utils.display-current-heading(depth: self.slide-level)),
  header-right: self => logo(1.3em),
  footer: self => text(size: 0.7em)[Wirewatch · CS4622],
  config-info(
    title: text(size: 1.6em, weight: "bold")[Wirewatch],
    subtitle: [*A friendlier Wireshark.* Why is my network slow?],
    date: [CS 4622 · Kennesaw State University · December 4, 2026],
    logo: logo(4.2cm),
  ),
  config-colors(
    primary: sky,
    primary-light: sky-dim,
    secondary: surface,
    neutral-lightest: bg,
    neutral-dark: surface,
    neutral-darkest: fg,
  ),
)

#set text(font: ("Segoe UI", "Helvetica Neue", "Arial"), size: 19pt)
#set par(leading: 0.6em)
#show raw: set text(font: ("Cascadia Mono", "Consolas", "Menlo"), size: 0.8em)
#show strong: set text(fill: sky)
#set list(marker: text(fill: sky)[▸], spacing: 0.8em)
#set enum(spacing: 0.8em)

// ---- helpers ----

#let card(title: none, height: auto, body) = block(
  width: 100%, height: height, inset: 14pt, radius: 6pt, fill: surface, stroke: (left: 3pt + sky),
)[
  #if title != none { block(below: 0.6em, text(weight: "bold", fill: sky, title)) }
  #body
]

#let why(body) = card[#text(weight: "bold", fill: sky)[Why:] #body]

#let note(body) = text(size: 11pt, fill: muted, body)

#let shot(path, width: 100%) = box(
  width: width, radius: 6pt, clip: true, stroke: 1pt + raised, image(path, width: 100%),
)

#let code-card(body) = block(width: 100%, inset: 12pt, radius: 6pt, fill: rgb("#0b0f15"), stroke: 1pt + raised, body)

#let data-table(columns, header, ..cells) = table(
  columns: columns,
  inset: (x: 9pt, y: 6pt),
  fill: (_, y) => if y == 0 { sky-dim.darken(30%) } else if calc.odd(y) { surface } else { none },
  stroke: (x, y) => (bottom: 0.5pt + raised),
  table.header(..header.map(h => text(weight: "bold", fill: fg, h))),
  ..cells,
)

// ---- diagram vocabulary (fletcher) ----

#let step(pos, title, detail: none, fill: node-fill, stroke: sky-dim, width: auto, name: none) = node(
  pos,
  align(center, {
    text(weight: "bold", size: 14pt, fill: fg, title)
    if detail != none { linebreak(); text(size: 11pt, fill: muted.lighten(30%), detail) }
  }),
  fill: fill, stroke: 1pt + stroke, corner-radius: 7pt, inset: 11pt, width: width, name: name,
)
#let flow-arrow = (stroke: 1.6pt + sky, marks: "-|>")
#let label(pos, body, fill: sky, name: none) = node(pos, text(size: 11pt, weight: "bold", fill: fill, body), stroke: none, name: name)
#let group(nodes, paint) = node(enclose: nodes, stroke: (paint: paint, thickness: 1.2pt, dash: "dashed"), corner-radius: 10pt, inset: 12pt)


// =====================================================================
// 1-4. title, audience, pain, fix
// =====================================================================

#title-slide(extra: {
  set text(size: 15pt)
  v(0.2em)
  grid(
    columns: (auto, auto, auto, auto),
    column-gutter: 1.4em,
    row-gutter: 0.5em,
    ..("Brendan Moore", "Joshua Young", "Evan McIntyre", "Kai Glaza", "Juan D. Ferreira", "Connor Jusino", "Maitri Patel")
      .map(n => text(fill: fg, n)),
  )
})

== Who it's for

#grid(
  columns: (1fr, 1fr),
  column-gutter: 1cm,
  card(title: [Target market], height: 6.6cm)[
    - Students, home users and small offices
    - Anyone who has asked "is it me or the internet?"
    - People Wireshark is too much for
  ],
  card(title: [Value proposition], height: 6.6cm)[
    - Watches traffic *passively*, on your own machine
    - Explains what it sees in *plain language*
    - Points at *where* the problem is: this PC, the internet or DNS
  ],
)

== The pain

#grid(
  columns: (0.85fr, 1.4fr),
  column-gutter: 0.8cm,
  align: horizon,
  [
    - "The internet is slow" could be five different things
    - Speed tests measure one link, once
    - Wireshark shows *every packet*, and assumes you can read them
    - Router pages show lights, not reasons
  ],
  block(width: 100%, radius: 6pt, clip: true, stroke: 1pt + raised, fill: rgb("#f4f5f7"))[
    #block(width: 100%, inset: (x: 8pt, y: 5pt), fill: rgb("#dfe3e8"))[
      #text(size: 8pt, fill: rgb("#555"))[● ● ● #h(1fr) the first 22 of 70,712 packets from 105 seconds of browsing #h(1fr)]
    ]
    #block(inset: (x: 6pt, y: 5pt))[
      #show raw: set text(font: ("Cascadia Mono", "Consolas", "Menlo"), size: 6.3pt, fill: rgb("#1b1f24"))
      #set par(leading: 0.5em)
      #raw(read("img/wireshark.txt"), block: true)
    ]
  ],
)

== How we fix it

#v(0.4cm)
#align(center, diagram(
  spacing: (1.1cm, 1cm),
  step((0, 0), [Capture], detail: [every packet, \ in C++], width: 4.4cm),
  edge((0, 0), (1, 0), ..flow-arrow),
  step((1, 0), [Summarize], detail: [flows, DNS, ARP, \ per-second stats], width: 4.4cm),
  edge((1, 0), (2, 0), ..flow-arrow),
  step((2, 0), [Judge], detail: [health score \ and detectors], width: 4.4cm),
  edge((2, 0), (3, 0), ..flow-arrow),
  step((3, 0), [Explain], detail: [what, why, \ what next], width: 4.4cm),
))
#v(0.9cm)
#card[
  Wireshark answers "what packets went by?" \
  Wirewatch answers "*is my network okay, and if not, why?*"
]


// =====================================================================
// 5-8. key features
// =====================================================================

= Key features

== Health score

#grid(
  columns: (1fr, 1.35fr),
  column-gutter: 0.9cm,
  align: horizon,
  [
    #set text(size: 17pt)
    - One 0–100 score and a sentence saying why
    - A status for each segment: this PC, internet, DNS
    - Passive inputs over a 30 s window: capture drops, TCP handshake RTT, retransmissions, DNS failures
    - A full-width bar above the map; hover a segment for what it means
    #why[users want a verdict first, details second]
  ],
  shot("img/health.png"),
)

== Conversation map

#grid(
  columns: (1.2fr, 1fr),
  column-gutter: 0.9cm,
  align: horizon,
  [
    #set text(size: 17pt)
    - One tile per device-to-service conversation, active in the last 15 s
    - Area is total bytes, color is the current rate
    - A plain-language category with the reason: web, streaming, DNS, email, failed...
    - The device's maker, from its MAC address
    - Select a tile for its rate history and totals
    #why[a picture of who is using the network, not a list of 5-tuples]
  ],
  align(center, shot("img/map.png", width: 8.6cm)),
)

== Threat detection

#grid(
  columns: (1.25fr, 1fr),
  column-gutter: 0.8cm,
  align: horizon,
  [
    #set text(size: 11.5pt)
    #data-table(
      (auto, 1fr),
      ([Detector], [Catches]),
      [Port scan], [one host probing many ports in a short window],
      [Stealth scan], [NULL, FIN and Xmas probes only scanning tools send],
      [Host sweep], [one port tried on many devices in one network],
      [SYN flood], [far more connection attempts on one service than any client sends],
      [ARP spoofing], [an IP address that moves to a different MAC address],
      [New device], [a MAC address never seen on the network before],
      [Beaconing], [contacts on a steady timer, the way malware checks in],
      [Large transfer], [a device uploading an unusual amount to one address],
      [DNS failures], [lookups that time out, or that the server refuses],
      [Canary port], [any connection to a port nothing normal uses (telnet)],
    )
  ],
  shot("img/alerts.png"),
)
#v(0.2cm)
#card[Every alert says *what* happened, *why* it matters, and what to do *next*]

== Live packets

#[
  #set text(size: 14.5pt)
  #align(center, shot("img/packets.png", width: 70%))
  #v(-0.1cm)
  #grid(
    columns: (1fr, 1fr),
    column-gutter: 1cm,
    [
      - Newest first, with DNS names instead of IPs
      - Filter like Wireshark: `dns`, `443`, `syn`, `!udp`
      - Rows colored by kind, with a legend and an overview strip; hover the flags for what they mean
    ],
    [
      - `--sample N` shows 1 in N packets; flows, DNS, ARP and stats still see every packet
      - Save a capture with `--write`, replay it with `--read`
      - Capture only what you need: `--filter 'tcp port 443'`
      - Runs on Windows, macOS and Linux with one command
    ],
  )
  #why[the detail is there when you want it, and it never slows the rest down]
]


// =====================================================================
// 9-12. status, demo, team
// =====================================================================

= Where we are

== Where we started

#grid(
  columns: (1fr, 1fr),
  column-gutter: 1cm,
  align: horizon,
  [
    The first prototype, October 8: \
    a C++ loop printing one JSON object per TCP packet
    #code-card[
      ```json
      {"src":"10.0.0.12","dst":"142.250.65.78",
       "frame_len":66,"cap_len":66,
       "tv_sec":1759900913,"tv_nsec":482113000}
      ```
    ]
    Very basic, but it proved the whole idea: \
    *capture in C++, think in Python*
  ],
  card(title: [What that line grew into])[
    #set text(size: 17pt)
    - 5 record types with JSON schemas
    - Flow tracking, DNS matching, ARP and stats in the sensor
    - 10 detectors and a health score
    - A live dashboard
    - 287 Python tests and 133 C++ test cases
    - About 13,500 lines of code, 51 merged PRs
  ],
)

== Current status

#[
  #set text(size: 17pt)
  #grid(
    columns: (1fr, 1fr),
    column-gutter: 1cm,
    card(title: [Working], height: 7cm)[
      - Live capture and pcap replay
      - Flow, DNS, ARP and stats records
      - Health score, 10 detectors, a demo pcap for each new one
      - Conversation categories and device makers
      - Dashboard: health, map, alerts, packets, charts
    ],
    card(title: [In progress], height: 7cm)[
      - Port scan detection from flow records (issue 39)
      - Lab traffic generator in Docker (issue 28)
      - Tuning detector thresholds on real traffic
    ],
  )
]

== Demo

#grid(
  columns: (1.75fr, 1fr),
  column-gutter: 0.9cm,
  align: horizon,
  [
    #shot("img/dashboard-detail.png")
    #note[Replay of 105 s of real browsing. The port scan and ARP spoof are sample traffic.]
  ],
  [
    + Start Wirewatch
    + Browse normally: the map fills in
    + Break DNS: the score drops and says why
    + Run a port scan: an alert appears
  ],
)

== Team contributions

#[
  #set text(size: 13.5pt)
  #data-table(
    (auto, auto, auto, auto, 1fr),
    ([Member], [Team], [Commits], [PRs merged], [Contributed]),
    [Brendan Moore], [Capture & Metrics], [102], [40], [Sensor, record format, dashboard, health score, categories],
    [Connor Jusino], [Capture & Metrics], [3], [1], [First version of the health score],
    [Kai Glaza], [Threat Detection], [15], [5], [4 detectors, first dashboard server, project management],
    [Evan McIntyre], [Threat Detection], [3], [1], [Test traffic generator],
    [Maitri Patel], [Threat Detection], [22], [1], [6 detectors, lab generators, demo pcaps, first port scan rule],
    [Joshua Young], [Data & Dashboard], [9], [3], [Conversation tracker, live packet list],
    [Juan D. Ferreira], [Data & Dashboard], [-], [-], [Design deck, app mockups, MVP requirements],
  )
]
#v(0.2cm)
#note[Commits on all GitHub branches (merges and the honors branch left out) and merged PRs, as of December 4. Research, testing, design and slides count too. We used AI coding assistants for parts of the code, docs and slides.]


// =====================================================================
// 13-14. business model, what's next
// =====================================================================

== Business model

#grid(
  columns: (1fr, 1fr),
  column-gutter: 1cm,
  card(title: [Today], height: 6cm)[
    - Free and open source
    - Runs locally: no account, no cloud, no data leaves the machine
  ],
  card(title: [If it had to pay for itself], height: 6cm)[
    - Free for home use
    - Paid support and fleet setup for small offices and schools
  ],
)

== What's next

#[
  #set text(size: 16pt)
  #grid(
    columns: (1fr, 1fr, 1fr),
    column-gutter: 0.6cm,
    card(title: [Technical], height: 6.2cm)[
      - Wi-Fi link readings in the health score
      - Port scan detection from flow records
      - IPv6 for new device, beaconing, large transfer
    ],
    card(title: [Validation], height: 6.2cm)[
      - Lab traffic generator in Docker
      - Replay the demo pcaps in CI
      - Compare scores against real outages
    ],
    card(title: [Market], height: 6.2cm)[
      - Start with students in networking courses
      - Then small offices and schools
    ],
  )
]
#v(0.2cm)
#block(width: 100%, inset: 14pt, radius: 6pt, fill: sky-dim.darken(25%), stroke: 1pt + sky)[
  *Our ask:* let one KSU networking class run Wirewatch for a week and tell us which explanations don't make sense.
]


// =====================================================================
// 15-19. how it works
// =====================================================================

= How it works

== The whole system

#v(0.3cm)
#align(center, diagram(
  spacing: (1.5cm, 0.25cm),
  group((<l-sensor>, <sensor>), orange),
  group((<l-python>, <backend>, <server>), sky),
  group((<l-browser>, <dashboard>), muted),
  label((0, 0), [Sensor process], fill: orange, name: <l-sensor>),
  label((2, 0), [Python process], name: <l-python>),
  label((4, 0), [Browser], fill: muted, name: <l-browser>),
  step((0, 1), [Sensor], detail: [C++20, captures \ packets], width: 3.6cm, name: <sensor>),
  step((1, 1), [Backend], detail: [reads and \ checks records], width: 3.6cm, name: <backend>),
  step((2, 1), [Analysis], detail: [detectors, \ health], width: 3.6cm),
  step((3, 1), [Server], detail: [FastAPI \ + uvicorn], width: 3.6cm, name: <server>),
  step((4, 1), [Dashboard], detail: [JS, polls \ every second], width: 3.6cm, name: <dashboard>),
  edge((0, 1), (1, 1), ..flow-arrow),
  edge((1, 1), (2, 1), ..flow-arrow),
  edge((2, 1), (3, 1), ..flow-arrow),
  edge((3, 1), (4, 1), ..flow-arrow),
))
#v(0.6cm)
- Only the sensor needs capture privileges; it is a separate executable, not a library call
- Every boundary passes the same typed records, defined once

== The sensor (C++20)

#align(center, diagram(
  spacing: (1.3cm, 0.3cm),
  step((0, 1.5), [Input], detail: [live capture or \ pcap replay], width: 4cm),
  step((1, 1.5), [Decode], detail: [PcapPlusPlus], width: 4cm),
  step((2, 0), [Flow table], width: 4.4cm),
  step((2, 1), [DNS tracker], width: 4.4cm),
  step((2, 2), [ARP decode], width: 4.4cm),
  step((2, 3), [Stats, sampler], width: 4.4cm),
  node(enclose: ((2, 0), (2, 3)), stroke: none, name: <stack>),
  step((3, 1.5), [Output], detail: [records to stdout], width: 4cm),
  edge((0, 1.5), (1, 1.5), ..flow-arrow),
  edge((1, 1.5), <stack>, ..flow-arrow),
  edge(<stack>, (3, 1.5), ..flow-arrow),
))
#v(0.4cm)
- Per-packet work stays here: Python never sees line rate
- Flows carry handshake RTT, retransmissions and resets when they end

== The record contract

#grid(
  columns: (1fr, 1.15fr),
  column-gutter: 1cm,
  align: horizon,
  text(size: 16pt, data-table(
    (auto, 1fr),
    ([Record], [What it holds]),
    [`packet`], [one sampled packet],
    [`flow`], [a finished bidirectional flow],
    [`stats`], [counters for about one second],
    [`dns`], [a query matched to its answer],
    [`arp`], [one ARP request or reply],
  )),
  [
    #code-card[
      #set text(size: 13pt)
      ```json
      {"type":"flow","v":1,"ts":1764720301.2,
       "src_ip":"10.0.0.12",
       "dst_ip":"142.250.65.78",
       "proto":"tcp","dst_port":443,
       "orig_bytes":1840,"resp_bytes":52210,
       "handshake_rtt_ms":18.4,
       "retransmissions":0,"resets":0, ...}
      ```
    ]
    #set text(size: 16pt)
    - `schemas/` is the source of truth
    - `records.py` mirrors it as TypedDicts
    - Pydantic checks each line; a bad line is logged and dropped
  ],
)

== The server

#align(center, diagram(
  spacing: (1.3cm, 0.25cm),
  group((<l-capture>, <records>), sky),
  group((<l-main>, <fastapi>), sky),
  label((0, 0), [Capture thread], name: <l-capture>),
  label((2, 0), [Main thread: uvicorn], name: <l-main>),
  step((0, 1), [Sensor records], detail: [detectors, health, \ conversations], width: 5.6cm, name: <records>),
  step((1, 1), [Shared state], detail: [deques + lock], fill: rust.darken(35%), stroke: orange, width: 4cm),
  step((2, 1), [FastAPI], detail: [`/api/state` sends \ JSON to the page], width: 5.6cm, name: <fastapi>),
  edge((0, 1), (1, 1), ..flow-arrow),
  edge((1, 1), (2, 1), ..flow-arrow),
))
#v(0.5cm)
#[
  #set text(size: 17pt)
  - uvicorn owns the main thread; the capture loop runs beside it
  - Bounded deques: the newest 500 packets and alerts, 5 minutes of stats
  - Bound to 127.0.0.1 only: captured traffic is never served to the network
  - One endpoint, polled every second; simpler than websockets, fast enough
]

== The frontend

#grid(
  columns: (1fr, 1.45fr),
  column-gutter: 0.9cm,
  align: horizon,
  [
    #set text(size: 17pt)
    - Plain HTML, CSS and JS modules, no build step
    - One poll feeds every panel: charts, conversations, alerts, packets
    - Rates are worked out in the page from running totals
    - The map holds still while the pointer is on it
  ],
  shot("img/dashboard-top.png"),
)


// =====================================================================
// close
// =====================================================================

#focus-slide[
  #logo(4cm)
  #v(0.4em)
  #text(fill: fg)[Questions?]
  #v(0.2em)
  #text(size: 0.5em, fill: muted)[github.com/Mere-Solace/wirewatch]
]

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
  #set align(top + left)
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
#let wire(from, to, body, side: left, marks: "-|>") = edge(
  from, to, text(size: 11pt, fill: orange, body), label-side: side, label-sep: 6pt, label-fill: none,
  stroke: flow-arrow.stroke, marks: marks,
)
#let label(pos, body, fill: sky, name: none) = node(pos, text(size: 11pt, weight: "bold", fill: fill, body), stroke: none, name: name)
#let group(nodes, paint) = node(enclose: nodes, stroke: (paint: paint, thickness: 1.2pt, dash: "dashed"), corner-radius: 10pt, inset: 12pt)


// =====================================================================
// 1-3. title, pain, fix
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
// 4-6. target market
// =====================================================================

= Target market

== Who it's for

#[
  #set text(size: 14.5pt)
  #grid(
    columns: (1fr, 1fr, 1fr),
    column-gutter: 0.6cm,
    card(title: [Networking students], height: 9.4cm)[
      *Our first market*
      - Learning TCP, DNS and ARP from slides and textbooks
      - Wireshark is the lab tool, and it is a wall of packets
      - Wirewatch shows the same traffic as conversations and alerts, with the packets one click away
      - Replay a port scan or ARP spoof safely
    ],
    card(title: [Gamers and streamers], height: 9.4cm)[
      *"Why did I just lag?"*
      - Care about latency and loss, not packets
      - Want to know if it is their PC, their home network, or the internet
      - The map shows what else is eating bandwidth: an update, a stream, a call
      - The health score names the cause: slow handshakes, resends, failing DNS
    ],
    card(title: [Curious home users], height: 9.4cm)[
      *Slightly technical, never used Wireshark*
      - Run the home Wi-Fi for the family
      - "What is on my network, and is any of it odd?"
      - Every device named by its maker
      - Alerts for new devices, beaconing and large uploads, in plain language
    ],
  )
]

== Why they'd pick it

#grid(
  columns: (1.5fr, 1fr),
  column-gutter: 0.8cm,
  align: horizon,
  [
    #set text(size: 13.5pt)
    #let y = text(fill: sky, weight: "bold")[yes]
    #let n = text(fill: muted)[no]
    #let p = text(fill: orange)[partly]
    #data-table(
      (auto, auto, auto, auto, auto),
      ([], [Wireshark], [Speed \ test], [Router \ page], [Wirewatch]),
      [Says what is wrong], n, p, n, y,
      [Plain language], n, y, p, y,
      [Watches all the time], y, n, p, y,
      [Shows every device and app], p, n, p, y,
      [Packet detail when you want it], y, n, n, y,
      [Free, local, no account], y, y, y, y,
    )
  ],
  [
    #set text(size: 16pt)
    #card(title: [Value proposition])[
      - Watches traffic *passively*, on your own machine
      - Explains what it sees in *plain language*
      - Points at *where* the problem is: this PC, the internet or DNS
    ]
    #v(0.3cm)
    #card(title: [How we reach them])[
      - Networking courses and labs, starting at KSU
      - Gaming and home-network communities: Discord, #box[r/HomeNetworking]
      - Open source on GitHub
    ]
  ],
)


// =====================================================================
// 7-10. key features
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
    - Passive inputs over a 30 s window, weighted: retransmissions 35, handshake RTT 25, DNS failures 20, capture drops 20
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
#card[Every alert says *what* happened and *why* it matters.]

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
  #set text(size: 14.5pt)
  #grid(
    columns: (1fr, 1fr, 1fr),
    column-gutter: 0.6cm,
    card(title: [Working], height: 9.6cm)[
      - Live capture and pcap replay, with `--filter` and `--write`
      - Flow, DNS, ARP, stats and sampled packet records
      - Health score and 10 detectors, each with a demo pcap
      - Dashboard: health bar, conversation map with categories and makers, alerts, colored packet list, charts
      - Demo script replays each threat and checks its alert
    ],
    card(title: [In progress], height: 9.6cm)[
      - Port scan detector on flow records (issues 27, 39)
      - Synthetic traffic generator for the lab (issue 28)
      - Tuning detector thresholds on real traffic
    ],
    card(title: [Planned: LLM assistant], height: 9.6cm)[
      - *Overview:* a few sentences on the last few minutes, written from the health score, alerts and conversations
      - *Next steps:* for each alert, what to check or fix on this network
      - Reads records, never raw packets
      - Local model by default, so traffic still stays on the machine
    ],
  )
]

== Demo

#grid(
  columns: (1.5fr, 1fr),
  column-gutter: 0.9cm,
  align: horizon,
  [
    #shot("img/demo.png")
    #note[Replay of lab traffic: a home network browsing, streaming and on a call, then DNS failures, a port scan and an ARP spoof. The animated version is `img/demo.gif`.]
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
  #set text(size: 15pt)
  #data-table(
    (auto, auto, 1fr),
    ([Member], [Team], [Contributed]),
    [Brendan Moore], [Capture & Metrics], [Sensor, record format, dashboard, health score, categories],
    [Connor Jusino], [Capture & Metrics], [First version of the health score],
    [Kai Glaza], [Threat Detection], [4 detectors, first dashboard server, project management],
    [Evan McIntyre], [Threat Detection], [Test traffic generator],
    [Maitri Patel], [Threat Detection], [6 detectors, lab generators, demo pcaps, first port scan rule],
    [Joshua Young], [Data & Dashboard], [Conversation tracker, live packet list],
    [Juan D. Ferreira], [Data & Dashboard], [Design deck, app mockups, MVP requirements],
  )
]
#v(0.2cm)
#note[Research, testing, design and slides count too.]


// =====================================================================
// 13-14. business model, what's next
// =====================================================================

== Business model

#grid(
  columns: (1fr, 1fr),
  column-gutter: 1cm,
  card(title: [Today], height: 8.4cm)[
    - Free and open source
    - Runs locally: no account, no cloud, no data leaves the machine
  ],
  card(title: [If it had to pay for itself], height: 8.4cm)[
    - Free for students, gamers and home use
    - Paid lab packs for courses: scenario pcaps, guided exercises, instructor view
    - Paid support and setup for small offices
  ],
)

== What's next

#[
  #set text(size: 16pt)
  #grid(
    columns: (1fr, 1fr, 1fr),
    column-gutter: 0.6cm,
    card(title: [Technical], height: 6.2cm)[
      - LLM overview and "next steps" recommendations
      - Wi-Fi link readings in the health score
      - IPv6 for new device, beaconing, large transfer
    ],
    card(title: [Validation], height: 6.2cm)[
      - Lab traffic generator in Docker
      - Replay the demo pcaps in CI pipeline
      - Compare scores against real outages
    ],
    card(title: [Market], height: 6.2cm)[
      - Start with students in networking courses
      - Then gamers and home users, through their communities
      - Then small offices
    ],
  )
]



// =====================================================================
// 15-19. how it works
// =====================================================================

= How it works

== The whole system

#v(0.1cm)
#align(center, diagram(
  spacing: (2.9cm, 0.9cm),
  group((<l-sensor>, <sensor>, <nic>), orange),
  group((<l-python>, <backend>, <server>), sky),
  group((<l-browser>, <dashboard>), muted),
  label((0, 0), [Sensor process], fill: orange, name: <l-sensor>),
  label((2, 0), [Python process], name: <l-python>),
  label((4, 0), [Browser], fill: muted, name: <l-browser>),
  step((0, 1), [Sensor], detail: [C++20, PcapPlusPlus], width: 2.8cm, name: <sensor>),
  step((1, 1), [Backend], detail: [subprocess, \ Pydantic], width: 2.8cm, name: <backend>),
  step((2, 1), [Analysis], detail: [health, detectors, \ conversations], width: 3.1cm),
  step((3, 1), [Server], detail: [FastAPI \ + uvicorn], width: 2.8cm, name: <server>),
  step((4, 1), [Dashboard], detail: [JS modules, \ uPlot], width: 2.8cm, name: <dashboard>),
  step((0, 2), [NIC or .pcap], detail: [libpcap / Npcap], width: 2.8cm, fill: surface, stroke: raised, name: <nic>),
  wire((0, 2), (0, 1), [packets], side: right),
  wire((0, 1), (1, 1), [NDJSON \ on stdout]),
  wire((1, 1), (2, 1), [typed \ records]),
  wire((2, 1), (3, 1), [shared \ state]),
  wire((3, 1), (4, 1), [JSON \ every 1 s]),
))
#v(0.3cm)
#[
  #set text(size: 16pt)
  - Only the sensor needs capture privileges: setcap on Linux, ChmodBPF on macOS, Npcap on Windows
  - Every boundary passes the same typed records, defined once in `schemas/`
]

== The stack

#[
  #set text(size: 12.5pt)
  #data-table(
    (auto, 1.3fr, 1fr),
    ([Layer], [Tools], [Why]),
    [Sensor], [C++20, PcapPlusPlus over libpcap / Npcap, nlohmann/json, fmt], [per-packet speed; one capture API on three OSes],
    [Build], [CMake + vcpkg, scikit-build-core + pybind11, uv], [`uv run scripts/dev.py` builds and runs everything],
    [Backend, analysis], [Python 3.14, Pydantic, TypedDicts], [every line checked; detectors are pure functions],
    [Server], [FastAPI + uvicorn, bound to 127.0.0.1], [one JSON endpoint; traffic never leaves the machine],
    [Dashboard], [HTML, CSS, JS modules, uPlot, our own squarified treemap], [no build step, no framework],
    [Tests], [pytest, doctest, basedpyright, pcap fixtures], [287 Python and 133 C++ test cases],
    [Lab], [scapy], [synthetic attack pcaps for each detector],
    [Docs, CI], [GitHub Actions, Typst], [this deck is built from the repo],
  )
]

== The sensor (C++20)

#align(center, diagram(
  spacing: (1.75cm, 0.35cm),
  step((0, 1.5), [Input], detail: [live interface \ or pcap replay], width: 3.6cm),
  step((1, 1.5), [Decode], detail: [PcapPlusPlus: \ Ethernet, IP, TCP, UDP], width: 4cm),
  step((3, 0), [Flow table], detail: [RTT, resends, resets], width: 4.6cm),
  step((3, 1), [DNS tracker], detail: [query matched to answer], width: 4.6cm),
  step((3, 2), [ARP decode], detail: [who has, is at], width: 4.6cm),
  step((3, 3), [Stats, sampler], detail: [per second, 1 in N], width: 4.6cm),
  step((5, 1.5), [Output], detail: [nlohmann/json, \ one line each], width: 3.6cm),
  edge((0, 1.5), (1, 1.5), ..flow-arrow),
  ..range(4).map(i => edge((1, 1.5), (2, 1.5), (2, i), (3, i), ..flow-arrow)),
  ..(([flow], 0), ([dns], 1), ([arp], 2), ([stats \ packet], 3)).map(((t, i)) => (
    wire((3, i), (4, i), t, marks: "-"),
    edge((4, i), (4, 1.5), (5, 1.5), ..flow-arrow),
  )).flatten(),
))
#v(0.3cm)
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
  spacing: (2.8cm, 0.25cm),
  group((<l-capture>, <records>), sky),
  group((<l-main>, <fastapi>), sky),
  label((0, 0), [Capture thread], name: <l-capture>),
  label((2, 0), [Main thread: uvicorn], name: <l-main>),
  step((0, 1), [Sensor records], detail: [detectors, health, \ conversations], width: 4.4cm, name: <records>),
  step((1, 1), [Shared state], detail: [deques + lock], fill: rust.darken(35%), stroke: orange, width: 4cm),
  step((2, 1), [FastAPI], detail: [`/api/state` sends \ JSON to the page], width: 4.4cm, name: <fastapi>),
  wire((0, 1), (1, 1), [append]),
  wire((1, 1), (2, 1), [snapshot]),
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
  columns: (1fr, 1.15fr),
  column-gutter: 0.8cm,
  align: horizon,
  [
    #set text(size: 15pt)
    - Plain HTML, CSS and JS modules, no build step
    - One poll of `/api/state` feeds every panel: charts, health, map, details, alerts, packets
    - Rates are worked out in the page from running totals
    - Devices named by their maker, from the MAC address prefix (IEEE OUI list)
    - The table view lists every conversation, quiet ones too
    - The map holds still while the pointer is on it
  ],
  shot("img/app.png"),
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

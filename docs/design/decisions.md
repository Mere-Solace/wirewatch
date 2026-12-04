# Decisions

These are settled for the current milestones. A PR that conflicts with one of them changes this file first, in its own PR, with the reason.

## Analysis

- **Detector and metric interface:** a class with one public method, `process(record) -> list[...]`, which returns an empty list when nothing happened. No I/O, printing, or clock reads; time comes from the record's `ts`. A shared `Protocol` types `DETECTORS` in `main.py`.
- **Field names:** `src/wirewatch/records.py` is authoritative: `src_ip`, `dst_ip`, `ts`, `dst_port`, `tcp_flags`. Severity is `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. Alert text fields are `what`, `why` and `next`.
- **Port scan input:** the first version consumes `packet` records, counting SYN-only packets (`tcp_flags == "S"`). It moves to `flow` records once the sensor emits them.
- **Health inputs:** passive only. These are sensor drops from `stats`, handshake RTT and retransmissions from `flow`, and DNS failures from `dns`. No active ping.

## Sensor

- **CLI:** `sensor --interface NAME` or `sensor --read FILE`, where `FILE` is a pcap or pcapng file, with optional `--sample N` and `--stats-interval SECONDS`, and `--realtime` with `--read` to replay at the pace the file was captured. `--filter EXPR` applies a BPF capture filter to either source, and `--write FILE` also saves every packet that passes the filter to `FILE`, a classic pcap named `.pcap`, which `--read` can replay. It runs until stopped: at the end of the file on `--read`, or when stdin closes or Ctrl+C is pressed on a live capture or a `--realtime` replay. There are no max packets or timeout arguments.
- **Sampling:** the sensor emits 1 in N packets with `--sample N` (default 1, every packet) and counts the skipped ones in `stats.sampled_out`. Flows, stats, DNS and ARP always see every packet. The app passes `--sample` through from its own flag of the same name.
- **Pcap replay:** the sensor reads pcap files. The lab generator writes pcaps into `testdata/` and the app replays them with `--read`, adding `--realtime` to show them at captured speed. This is also the fallback if live capture fails during the demo.

## App

- **Process layout:** uvicorn runs on the main thread. The capture and analysis loop runs on a background thread.
- **Dashboard transport:** the page polls `GET /api/state` every second. Switch to SSE only if polling proves too slow.
- **Parse validation:** a Pydantic `TypeAdapter` over the `records.py` types at the parse boundary. A malformed line is logged and dropped.
- **Scapy:** lives in an optional `lab` dependency group, never in core dependencies. Generator code goes in `src/wirewatch/lab/`.

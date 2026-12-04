All usable testdata

- `tcp_handshake.pcap`: one TCP connection (SYN, SYN-ACK, ACK, FIN) and a DNS packet with no question.
- `dns_arp.pcap`: synthetic, documentation addresses only. An ARP request and reply, a DNS query answered with a CNAME
  and an A record, an NXDOMAIN, and a query that is never answered; an ICMP packet 6 s later passes its timeout.
- `pcap/arp_spoof.pcap`: synthetic, documentation addresses only. The router answers an ARP request, then a second MAC
  claims the router's IP three times. Gives one `arp_spoof` alert.
- `pcap/dns_failures.pcap`: synthetic, documentation addresses only. 12 lookups, one second apart, all answered SERVFAIL.
  Gives one `dns_failures` alert.
- `pcap/port_scan.pcap`: synthetic, documentation addresses only. One device tries ports 20 to 34 on another in 1.5 s.
  Gives a `port_scan` alert, and a `canary` alert for port 23.

Demo pcaps for the threat detectors

Replay one with `uv run scripts/dev.py --read testdata/pcap/<file>`. Each is made by the script of the same name in
`src/wirewatch/lab/`. Names and IP addresses are reserved example ones, apart from one public address for the outside server. Devices ARP and look names up first, from
MAC addresses with real makers' prefixes, so the dashboard shows makers and names (see `src/wirewatch/lab/frames.py`).

- `pcap/syn_flood.pcap`: one device floods port 80 on a server, then 300 faked addresses flood port 443. Gives two
  `syn_flood` alerts, HIGH; 20 normal connections in the same file give none.
- `pcap/stealth_scan.pcap`: NULL, FIN and Xmas scans. Gives three `stealth_scan` alerts, HIGH.
- `pcap/host_sweep.pcap`: one device tries port 22 on 40 devices. Gives one `host_sweep` alert, MEDIUM; normal browsing
  in the same file gives none.
- `pcap/large_transfer.pcap`: a 600 MB upload. Gives one `large_transfer` alert, LOW; a download and a LAN copy of the
  same size give none.
- `pcap/new_device.pcap`: two new devices after the learning period. Gives two `new_device` alerts, LOW. Built for the
  detector's default 1200 s learning period, so replay it without `--realtime`.
- `pcap/beaconing.pcap`: one device checks in every 60 s. Gives one `beaconing` alert, LOW; a device with random gaps
  and a long download give none.

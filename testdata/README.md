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

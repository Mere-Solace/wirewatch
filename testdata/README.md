All usable testdata

- `tcp_handshake.pcap`: one TCP connection (SYN, SYN-ACK, ACK, FIN) and a DNS packet with no question.
- `dns_arp.pcap`: synthetic, documentation addresses only. An ARP request and reply, a DNS query answered with a CNAME
  and an A record, an NXDOMAIN, and a query that is never answered; an ICMP packet 6 s later passes its timeout.

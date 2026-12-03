# Kai: status

Updated Dec 3, 2026.

## Working on
- ARP spoofing detector (#56), PR #62. Works on a replayed pcap, not tried on a live network.
- DNS failure detector (#57), branch `feat/dns-failures`, built on #62. Also only tried on a replayed pcap.

## Merged
- Honors detector in `honors/` (#21). It stays separate from the app.
- First version of the dashboard server. Brendan has since moved it to FastAPI (#53).

## Good to know
- On that branch, `DETECTORS` in `main.py` gets every record, not only packets. A detector has to skip the types it doesn't use. Maitri, this affects #27.
- `dns_arp.pcap` is listed in `testdata/README.md` but isn't in the repo. `.gitignore` skips pcaps outside `testdata/pcap/`.
- On macOS with a VPN on, live capture crashes at startup with `sockaddr family is not AF_INET`. It comes from PcapPlusPlus reading the default route. Turn the VPN off, or use `--read`.

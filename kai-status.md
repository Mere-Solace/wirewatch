# Kai: status

Updated Dec 3, 2026.

## Working on
All four work on live traffic except ARP, which I only tried on a replayed pcap. Each branch includes the one before it.
- ARP spoofing (#56), PR #62
- DNS failures (#57), PR #63
- Port scan and canary port, branch `feat/scan-alerts`. Port scan overlaps Maitri's #27, so it's the last commit and can be dropped.

## Merged
- Honors detector in `honors/` (#21). It stays separate from the app.
- First version of the dashboard server. Brendan has since moved it to FastAPI (#53).

## Good to know
- On that branch, `DETECTORS` in `main.py` gets every record, not only packets. A detector has to skip the types it doesn't use. Maitri, this affects #27.
- `dns_arp.pcap` is listed in `testdata/README.md` but isn't in the repo. `.gitignore` skips pcaps outside `testdata/pcap/`.
- On macOS with a VPN on, live capture crashes at startup with `sockaddr family is not AF_INET`. It comes from PcapPlusPlus reading the default route. Turn the VPN off, or use `--read`.

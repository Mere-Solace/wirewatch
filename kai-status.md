# Kai: status

Updated Dec 3, 2026.

## Working on
- ARP spoofing detector (#56), branch `feat/arp-spoofing`. Works on a replayed pcap, not tried on a live network.

## Merged
- Honors detector in `honors/` (#21). It stays separate from the app.
- First version of the dashboard server. Brendan has since moved it to FastAPI (#53).

## Good to know
- On that branch, `DETECTORS` in `main.py` gets every record, not only packets. A detector has to skip the types it doesn't use. Maitri, this affects #27.
- `dns_arp.pcap` is listed in `testdata/README.md` but isn't in the repo. `.gitignore` skips pcaps outside `testdata/pcap/`.

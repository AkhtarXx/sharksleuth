# Benchmarks (v0.2.0)

**Reproduce:** `python scripts/benchmark.py --packets 20000 320000 --out docs/BENCHMARKS.json`
(Synthetic enterprise-like captures from `scripts/generate_large_pcap.py`; 14 logical CPUs, Windows 10, Python 3.11.9, TShark 5.0.1; machine shared/loaded — times vary with disk, CPU contention, and background load.)

## Measured in this repository (v0.2.0, 2026-12-20)

| Capture | Size | Wall time | Effective rate | Findings | Verified | Complete/partial/not_run coverage | Ledger | Case dir |
|---|---:|---:|---:|---:|---:|---|---:|---:|
| 20,000 packets (single-pass) | 2.48 MB | 23.14 s | 864 pkt/s | 10 | 10/10 | 16 / 1 / 3 | 0.84 MB | 2.55 MB |
| 320,000 packets (4 chunks × 100k, 8 workers) | 39.7 MB | 123.31 s | 2,595 pkt/s | 10 | 10/10 | 17 / 1 / 3 | 13.2 MB | 17.7 MB |
| 1,200,000 packets (12 chunks × 100k, 8 workers) | 149 MB | **199.45 s** | **6,016 pkt/s** | 10 | 10/10 | 17 / 1 / 1 n/a / 3 | 37.6 MB | 42.2 MB |

All three runs exited 0 with zero failed coverage rows and exact original-frame citations (all injected anomaly classes verified against the generator manifest). Artifacts: `docs/BENCHMARKS.json` (20k/320k) and `docs/BENCHMARKS_1M.json` (1.2M).

## Earlier verified large-capture measurements (same code lineage)

| Capture | Configuration | Result |
|---|---|---|
| 1.2M packets / 142 MiB | 12 chunks × 100k, 8 workers | **195.65 s** in the best earlier verified run (network verifier); **~2–11 min** observed range depending on load |
| 1.2M packets | 12 workers | 384 s, peak RSS ~2.1 GB (memory scales with workers) |
| 1.2M packets | `verify` (strict re-execution) | **~22 min** (re-reads original capture per cited chunk query) |
| 20k packets | single-pass vs parallel | Identical findings and census totals |
| Real 5 GB capture | — | **Not benchmarked**; extrapolated from ~2.6–3.8k pkt/s, likely hours. Do not claim "5 GB in minutes". |

## How it works (and why small captures are not faster)

- Single-pass mode runs one combined TShark census+anomaly pass plus targeted follow-ups (TCP/DNS/TLS/DHCP/ARP/HTTP). Fixed startup/dissection overhead dominates captures under ~100k packets.
- Captures ≥300,000 packets split into 100k-packet chunks with ±2,000-packet overlap and run in parallel. Census taps are primary-scope exact; findings merge to original frames; stream IDs are omitted in large mode.
- Memory scales with concurrent workers (~150–250 MB per active TShark census worker plus merge overhead); on 8 GB workstations 8 workers is comfortable, 12 is close to the limit.
- The parent evidence ledger grows with anomaly density (~13 MB for 320k; ~36 MB for 1.2M at ~3% anomaly rows; potentially hundreds of MB on very dense captures).

## Known scale limits

- Chunking is **packet-count based**, not session-aware. A flow whose state spans more than `2 × overlap` across a chunk boundary can be missed; use `--no-parallel` when strict whole-file state is required.
- No persistent packet index: repeated `verify`/agent queries re-read the capture.
- Session-aware lossless splitting and a real 5–10 GB benchmark remain roadmap items (see `docs/INDUSTRY_REVIEWS_2026-12.md`).

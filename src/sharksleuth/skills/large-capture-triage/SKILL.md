---
name: large-capture-triage
description: "Triage captures too large for one pass by splitting into bounded chunks or time windows, running per-chunk census, reconciling the chunk-to-original-frame map, and reporting hotspots, budgets, and cross-chunk gaps."
---

# Large Capture Triage

## When to use / trigger symptoms

Use for multi-GB captures, very high packet counts, or multi-file sets where full-file commands time out or threaten memory/context budgets. Triggers: `tshark` runs for minutes, JSON/PDML/`-V` output explodes, `capinfos` is slow, an 80 GB pcapng will not open, or chunks lack a frame map. Also use before full scans when the incident window is narrow.

## Inputs and required scope

- Manifest, original capture hash, packet count, size, duration, incident window, tool versions, existing chunk map.
- Compute/time/token budget, output caps, disk headroom, whether cross-chunk TCP/TLS analysis or decryption is required, retention rules for sensitive chunks.
- Scope: every original frame assigned to exactly one chunk or explicit exclusion. State split strategy and unprocessed regions.

## Procedure

1. **Validate and size.** Confirm hash, count, duration, size, incident window; estimate disk for chunks plus headroom. Record deadline, max tool calls, row/byte/token caps, stop conditions.
2. **Choose split strategy.** Packet-count chunks (`-c`) for full census; time intervals (`-i`) for coarse windows; absolute `-A`/`-B` for a narrow incident. If cross-chunk TCP reassembly, handshakes, or TLS decryption matter, prefer the original or one time-window working copy; splitting breaks those analyses.
3. **Create chunks and map frames.** Write to a new case directory; never modify the original. `editcap` adds sequence/time infixes, so list the directory for exact names; verify timestamp formats/timezone with `editcap -h` before `-A`/`-B`. For contiguous packet-count chunks, `original_frame = cumulative_prior_packet_count + chunk_frame`; verify `capinfos -c` per chunk and sum equality, spot-checking boundary frames/hashes. For time-based/out-of-order selections, build the map with a script from exported frame numbers/timestamps; never guess ranges. Record path, SHA-256, count, first/last timestamps, original frame range, exclusions.
4. **Run bounded census per chunk.** Protocol hierarchy, per-second volume, top conversations/endpoints, expert summaries. Aggregate hotspots in a script. Chunk-local `tcp.stream` IDs are not global; never compare stream 5 across chunks.
5. **Disclose cross-chunk limits.** Splitting renumbers streams/frames, separates handshakes from data, breaks reassembly, `tcp.completeness`, contiguity, TLS decryption, and limits `-2` to chunk-local knowledge. For flows spanning chunks, analyze a merged/time-window working copy or original within budget; otherwise mark unresolved.
6. **Enforce budget honesty and reconcile coverage.** Cap rows/bytes; return `matched`, `returned`, `truncated: true`, `next_cursor`. On deadline, stop cleanly and mark unprocessed chunks/checks `not_run`/`partial`. Show every original frame assigned to a chunk or exclusion, sum reconciliation, processed vs unprocessed chunks, cross-chunk flows, decryption coverage, sampling limits. Store the chunk map; cite original frames via the map.
7. **Rank hotspots and manage retention.** Top talkers, time-bin spikes, protocol shifts, expert errors, rare protocols, long flows, each with a benign alternative; hand to `anomaly-hunt`, `slow-app-triage`, or protocol skills. Hash chunks, restrict access, delete per policy; never share unsanitized chunks.

## Key TShark commands / display filters

```bash
# Split by packet count into a new working directory (editcap adds infixes; list outputs)
editcap -c 500000 capture.pcapng chunks/chunk.pcapng
# Split by time interval, or extract an absolute window (verify format/timezone with editcap -h)
editcap -i 60 capture.pcapng chunks/window.pcapng
editcap -A "2026-12-18T10:00:00Z" -B "2026-12-18T10:05:00Z" capture.pcapng chunks/incident.pcapng
# Per-chunk metadata and census (run for each actual chunk file; tshark takes one -r input)
capinfos -TmQ -c -s -a -e -S -u -o -l -E -H -K chunks/chunk_00000_...pcapng
tshark -n -q -r chunks/chunk_00000_...pcapng -z io,phs -z "io,stat,1,COUNT(frame) frame" -z conv,tcp -z endpoints,ip -z expert
```

**Notes.** Verify version-dependent fields/preferences with `tshark -G fields,<prefix>` and `tshark -G currentprefs`. `-2` works on seekable chunks but sees only that chunk; `-M` resets state at boundaries, conflicts with `-2`, and loses cross-chunk context. `-z` ignores `-Y`; embed filters inside `-z`. `-c` counts packets read, not matches. `editcap` has no display-filter option; to select by display filter, write a working copy with `tshark -Y ... -w` (dependency frames and stream renumbering apply) or extract time windows. On PowerShell, quote `-E "separator=,"`, pass argv arrays, and never pipe binary pcap through Windows PowerShell 5.1 `|`; use files or a byte-oriented subprocess pipe.

## Decision tree / what evidence distinguishes hypotheses

| Observation | Interpretation | Action |
|---|---|---|
| Full scan times out or output explodes | Exceeds single-pass budget | Split/time-window; reduce fields; mark partial |
| Sum of chunk counts ≠ original | Missing chunk, exclusion, or mapping bug | Fix mapping/exclusions; never cite unmapped frames |
| Incident window narrow | Full capture unnecessary for the question | Extract `-A`/`-B` window; disclose unprocessed context |
| Flow spans chunk boundary; TLS handshake in one chunk, data in another | Chunk-local TCP/TLS analysis invalid; decryption fails in data chunk | Analyze merged window/original, or mark unresolved/disclose gap |
| `tcp.stream` differs across chunks | Stream IDs are assignment-order artifacts | Cite endpoints/frames and original map, not chunk stream ID |
| Output hits cap/deadline | Coverage partial | Return truncation/cursor metadata; mark unprocessed chunks `not_run` |

## Common false leads

- Assuming frame numbers and `tcp.stream` IDs are consistent across chunks; they reset/renumber. Map to original frames.
- Using `-M` to "fix" memory and losing cross-packet state; `-M` conflicts with `-2`. `-2` cannot run on pipes/live inputs.
- Treating `-c` as a match limit, using top-level `-Y` with `-z`, or assuming `editcap` supports display filters. Guessing `editcap -c`/`-i` output names or timezone for `-A`/`-B`; list outputs and check `editcap -h`.
- Summing protocol-hierarchy child counts; treating percentages as unique frame coverage; claiming full coverage after selected chunks/windows or ignoring cross-chunk flows and decryption gaps.
- Piping binary captures through Windows PowerShell 5.1 native `|`, which decodes stdout as text and corrupts pcap.

## Evidence and reporting requirements

Report chunk manifest (path, hash, count, time range, original frame range, exclusions), reconciliation arithmetic, processed vs unprocessed chunks, budget/truncation records, query IDs, aggregated hotspots, and original-frame citations via the map. State cross-chunk TCP/TLS/reassembly/decryption limits and unprocessed regions explicitly. Never cite chunk-local frame numbers without mapping.

## Safety and approval notes

Read-only originals; write only new working paths under the case workspace. Treat chunks as raw sensitive captures with restrictive ACLs and retention limits. Bound disk, CPU, runtime, and output; no arbitrary shell. Binary pipes must be byte-oriented (Python/Node subprocess or files), never PowerShell 5.1 text pipelines. Decryption, live capture, and external sharing remain approval-gated.

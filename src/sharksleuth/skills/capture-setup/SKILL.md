---
name: capture-setup
description: "Plan and run an approval-gated, bounded live capture: choose vantage, interface, and BPF filter; set duration, size, ring, buffer, and snaplen limits; and produce capture files with a manifest of filter, drops, and hashes."
---

# Capture Setup

## When to use / trigger symptoms

Use when the user asks for a live capture or trace around an intermittent problem, when an existing capture lacks the right vantage/context, or when planning a two-point capture. Triggers: "can you capture?", "take a trace," "it only fails sometimes," "capture the handshake," or a prior analysis concluded a new capture is needed. This skill is approval-gated.

## Inputs and required scope

- Symptom/event, target hosts/ports, window, vantage (closest to complaint; both directions; keep DNS/ARP/ICMP/TLS handshake context).
- Interface name from broker or `dumpcap -D` (never volatile indices), allowlist status, BPF filter (`-f`), duration/packet/size limits, ring/kernel buffers, snaplen, protected spool path.
- Explicit human approval for interface, filter, bounds, promiscuous/monitor/remote mode, data class, retention, and payload need. Missing approval or changed scope fails closed.

## Procedure

1. **Design from the symptom.** Turn the complaint into one observable event; choose the closest vantage, include both directions and supporting DNS/ARP/ICMP/TLS handshake traffic, decide whether payload is needed, and plan two synchronized points if one cannot answer the question.
2. **Pass the approval gate.** Present interface, BPF, duration, ring/size caps, snaplen, spool, data class, retention, and privacy risk (captures may hold credentials/PII). Record approval ID/scope. Use the privileged broker; the agent never runs as root/Administrator.
3. **Discover and validate.** List interfaces with `dumpcap -D`; record and confirm the allowlisted name. Compile BPF with `dumpcap -i <iface> -f "<bpf>" -d` (exits after validation). BPF cannot see `http.request`, `tcp.stream`, reassembly, or DNS rcodes; keep it narrow enough to bound volume, broad enough for context.
4. **Bound and start.** Require a stop condition (`-a duration:N` or `-c N`); for longer jobs use a ring (`-b filesize:<kB> -b files:<N>`; 102400 kB ≈ 100 MB per file). Use `-B <MB>` for the kernel buffer. Choose `-s <snaplen>` only if payload is unnecessary (truncation breaks reassembly, object extraction, decryption). Use `--process-info=basic` only on 5.0+ if needed; `full` adds paths, commands, parents, users and is sensitive. Write to a new spool path with restrictive ACLs and no overwrite; prefer `dumpcap`; never use display filter `-Y` with live `-w`.
5. **Verify, manifest, hand off.** Collect all ring files. Confirm they open with `capinfos`; record count, time range, order, snaplen, interfaces, DSB count, SHA-256 hashes, and drop counters from broker/dumpcap logs or "unknown" (never zero by default). Zero packets means diagnose interface/filter/privileges, not "no traffic." Manifest: files/hashes/counts/time ranges, interface, BPF, tool versions, start/stop, duration, `-B`, `-s`, ring settings, process-info mode, approval ID, authorization, data class, retention, drops, vantage, clock sync, remote sensor. Hand to `capture-intake`/`coverage-audit`. Remote capture uses key-only SSH/forced command, excludes SSH traffic, and prefers remote ring buffers over lossy streaming.

## Key TShark commands / display filters

```bash
# List interfaces and compile-check the BPF capture filter (then exits)
dumpcap -D
dumpcap -i <iface> -f "tcp port 443 and host 10.0.0.5" -d
# Bounded ring capture: 60 s max, five ~100 MB files, 64 MB kernel buffer
dumpcap -i <iface> -f "tcp port 443 or udp port 53" -a duration:60 -b filesize:102400 -b files:5 -B 64 -w C:/caps/job-001/cap.pcapng -q
# Post-capture verification
capinfos -TmQ -c -s -a -e -S -u -o -l -E -H -K C:/caps/job-001/cap.pcapng
capinfos -I -D C:/caps/job-001/cap.pcapng
```

**Notes.** Optional metadata-only snaplen: add `-s 96` to dumpcap (justify; truncation breaks payload/reassembly/decryption). A TShark live alternative uses `tshark -i <iface> -f "<bpf>" -a duration:60 -w <file> -q`; `-Y` is unsupported with live `-w`. `--process-info` and some options are 5.0-era; feature-detect via `dumpcap --help`/`-v`, and verify follow-up fields/preferences with `tshark -G fields,<prefix>` / `tshark -G currentprefs`. `-z` ignores `-Y`; `-2` needs seekable files. On PowerShell, quote filters/paths and avoid unquoted comma options or binary pipelines.

## Decision tree / what evidence distinguishes hypotheses

| Observation | Interpretation | Action |
|---|---|---|
| `dumpcap -D` fails/permission denied | Capture rights/broker issue (group/caps/Npcap/BPF) | Fix broker permissions; never auto-elevate or `sudo tshark` |
| BPF `-d` fails | Invalid capture-filter syntax | Correct BPF; do not paste display-filter expressions |
| Zero packets after capture | Wrong interface/filter, link down, no traffic, privileges | Verify link/filter; new approval if scope widens; never infer no incident |
| Ring files rotated; drops/buffer pressure | Bounded window or incomplete capture | Collect all files; map time ranges; narrow filter/adjust `-B` within limits; record drops |
| Snaplen > 0; monitor mode needed; `--process-info=full` used | Payload limited; Ethernet capture lacks 802.11 headers; paths/users stored | Disclose; explicit approval for monitor mode/Radiotap; strip process info before sharing |

## Common false leads

- Capturing on the agent host, container, or wrong VLAN instead of the complaint path; Docker Desktop host networking cannot see physical host NICs.
- Confusing `-f` BPF with `-Y`; live `-w` does not apply display filters. `port 443` includes all TCP 443 packets, and a narrow filter can omit DNS/ARP/ICMP context.
- Quiet mode does not mean zero drops; pcapng may lack drop counters. `-B` is the kernel buffer, not the file ring; `filesize` is kB. Npcap admin-only mode can break standard-user Wireshark; do not elevate the agent.
- Truncated snaplen or missing handshakes break later analysis; two capture points may have clock skew; streaming SSH captures lose in-flight packets on disconnect, while remote ring buffers survive.

## Evidence and reporting requirements

Produce a capture manifest with every file's path, SHA-256, count, time range, interface, BPF, tool versions, start/stop, limits (`-a`, `-b`, `-B`, `-s`), approval ID, authorization, data class, retention, and drops or "unknown". Record vantage and clock-sync assumptions. Capture setup makes no diagnostic findings; it hands verifiable artifacts to intake and census.

## Safety and approval notes

Live capture (including promiscuous, monitor, remote) is Tier 1 and requires explicit human approval with durable scope/bounds. Use a capture broker with minimal privileges; analysis workers stay unprivileged. Always bound duration/disk; never run unbounded. Scope changes need new approval. Protect spool ACLs, minimize retention, treat `--process-info=full` as sensitive, and never inject, replay, or probe.

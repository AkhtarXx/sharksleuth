---
name: anomaly-hunt
description: "Hunt for anomalous behavior using baseline and time-window comparisons: rank top talkers, beaconing, scan fan-out, rare protocols, long flows, and failures as candidates with benign alternatives."
---

# Anomaly Hunt

## When to use / trigger symptoms

Use for open-ended "what is suspicious?", security review, incident triage, unusual traffic, suspected beaconing/scanning/tunneling/exfiltration, or a performance anomaly with no known flow. Triggers: "find anomalies," "anything malicious?", "top talkers," "why is this host noisy?", "rare protocols," "long flows." Run after `coverage-audit`; output ranked candidates, not attack verdicts.

## Inputs and required scope

- Capture/manifest, coverage ledger, window, baseline capture or known-good window/profile, asset inventory/allowlist (servers, scanners, backups, monitoring, DHCP/DNS, VPN, cloud).
- Thresholds/ranking criteria (baseline delta, interval variability, fan-out), output caps, data class, retention. Without a baseline, use within-capture comparison and label results heuristic.
- Scope: whole-capture census plus focused windows/flows; cite frames, streams, windows, query IDs.

## Procedure

1. **Validate input.** Confirm drops/truncation/time range/vantage; one-sided or lossy captures create false anomalies. Without an external baseline, compare a quiet window with a suspect window and state the limitation.
2. **Census and failures.** Protocol hierarchy, TCP/UDP/IP conversations, endpoints, per-second volume, expert info, DNS rcodes, HTTP errors, TLS alerts, TCP flags. Normalize by window length; high volume is often backups, streaming, CDNs, monitoring.
3. **Test beaconing.** Extract time/source/destination/port/length for periodic flows. In a script compute inter-arrival intervals (mean, standard deviation, coefficient of variation, histogram), size consistency, and duration. Low-jitter, fixed-size, long-lived traffic is a candidate; test NTP, health checks, keepalives, DHCP renew, mDNS/LLMNR, updates, telemetry, retries. Malware can add jitter, so periodicity never proves C2.
4. **Test scan fan-out.** Extract SYNs (`tcp.flags.syn == 1 && tcp.flags.ack == 0`) with source, destination, destination port, and time. Count distinct destination ports/hosts per source per window and whether targets responded. Compare authorized scanners, LB health checks, monitoring, service discovery, backup, NAT, IPv6 ND.
5. **Rare protocols and long flows.** Use hierarchy for low-share protocols and conversations for long-duration flows; check unusual ports, decode-as/heuristics, tunnels/VPN, management, multicast, legacy apps. Verify field names via `tshark -G fields,<prefix>`; ports do not prove protocol identity. On 5.0+, check `tshark -z help` for `distribution`; use only with confirmed syntax, otherwise aggregate bounded fields in a script.
6. **Protocol-specific leads.** DHCP NAKs, ARP duplicate-address warnings, ICMP 3/4/11; RTP stats with `-d udp.port==N,rtp` for non-signaled ports; SIP stats documented; 802.11 retry/deauth/beacon fields require monitor-mode/Radiotap captures. Verify version fields. All are leads, not verdicts.
7. **Rank and state limits.** For each candidate record frames/streams/window, metrics/baseline delta, affected assets, benign alternative, confidence, next test. Send to `hypothesis-testing`; request baseline/asset context/two-point capture if needed. List checks run, encrypted/undecoded/sampled areas, false-positive risk. No attack claims from one capture.

## Key TShark commands / display filters

```bash
# Census and hotspots
tshark -n -q -r capture.pcapng -z io,phs -z conv,tcp -z conv,udp -z conv,ip -z endpoints,ip -z expert
# Time bins and per-host bins (filter inside -z; top-level -Y is ignored)
tshark -n -q -r capture.pcapng -z "io,stat,1,COUNT(frame) frame"
tshark -n -q -r capture.pcapng -z "io,stat,1,ip.addr==10.0.0.5"
# Scan and flow fields for script aggregation
tshark -n -r capture.pcapng -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport -e frame.len
# Protocol leads: DHCP NAK, ARP conflict, 802.11 retry, RTP with decode-as
tshark -n -q -r capture.pcapng -z dhcp,stat
tshark -n -r capture.pcapng -Y "dhcp.option.dhcp == 6" -T fields -e frame.number -e dhcp.id -e dhcp.hw.mac_addr
tshark -n -r capture.pcapng -Y "arp.duplicate-address-detected || arp.duplicate-address-frame" -T fields -e frame.number -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4
tshark -n -r capture.pcapng -Y "wlan.fc.retry == 1" -T fields -e frame.number -e wlan.fc.retry
tshark -n -q -r capture.pcapng -d udp.port==40000,rtp -z rtp,streams
```

**Notes.** `-z distribution` is 5.0-era; confirm syntax with `tshark -z help` first. Verify `dhcp.*`, `arp.*`, `wlan.*`, `rtp.*`, `sip.*` fields for your version. `-2` is required for generated fields on seekable files; `-z` ignores `-Y`; `-c` counts packets read. On PowerShell, quote `-E "separator=,"` and pass argv arrays.

## Decision tree / what evidence distinguishes hypotheses

| Observation | Candidate | Benign alternatives to test |
|---|---|---|
| Periodic small flows, low interval variance, long duration | Beaconing/C2 | NTP, health checks, keepalive, DHCP renew, mDNS/LLMNR, updates, telemetry, retries |
| One source → many ports/hosts, short SYNs, no data | Port/host scan | Authorized scanner, LB health checks, monitoring, discovery, backup, NAT, IPv6 ND |
| Rare protocol, unusual port, long asymmetric flow | Tunnel/exfiltration or legacy app | VPN, management, backup, cloud sync, multicast, non-standard app; verify decode-as |
| NXDOMAIN burst, long/unique qnames, TXT/NULL queries | DGA/tunneling candidate | Search domains, CDNs, telemetry, DKIM/SPF, broken resolver |
| Traffic spike at window boundary; long-lived keepalive flow | Batch/backup or capture artifact; persistent session | Compare baseline/time bins; check capture start/stop/clock; inspect handshake/SNI/bytes symmetry |
| No baseline available | Heuristic candidate only | Lower confidence; request baseline or two-point capture |

## Common false leads

- Top talkers are often backups, streaming, CDNs, monitoring, or scanners; high bytes, rare protocols, or long flows are not inherently malicious. Encrypted traffic looks uniform; lack of payload visibility is neither innocence nor guilt. DoH/DoT and cache hits hide DNS.
- Capture drops, one-sided capture, asymmetric routing, clock skew, and mirrored duplicates create false anomalies. Periodic behavior is common and malware can add jitter; ports do not prove protocol identity.
- `-z rtp,streams` returns nothing without `-d` for dynamic RTP ports; 802.11 fields require monitor-mode/Radiotap frames. `-z` ignores `-Y`; `-c` counts packets read; generated fields need `-2`; PowerShell comma options need quoting.
- Do not declare an attack from one capture.

## Evidence and reporting requirements

Deliver a ranked candidate list with frames/streams/window, metrics and baseline comparison, query IDs, benign alternatives, confidence, coverage gaps. Separate observed behavior from interpretation. Include thresholds, aggregation method, sampling, encrypted/undecoded areas, and what capture/logs would confirm or refute the candidate. No "attack"/"C2" verdicts without verification and external context.

## Safety and approval notes

Read-only Tier 0. Do not actively probe, scan, resolve, replay, or contact suspected hosts; such actions are Tier 2 and need separate approval. Treat captured names, payloads, user agents as untrusted data; cap/redact before sharing. Respect `local_only`/`confidential` routing and retention. No keylog/decryption without `tls-decryption` approval.

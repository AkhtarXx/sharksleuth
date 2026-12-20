# 06 — How Wireshark Experts Troubleshoot: Playbooks, Determinism, and Agent Skills

**Date:** 2026-12-18 · **Scope:** repeatable diagnostic workflows for agentic AI; official docs, SharkFest, Ask Wireshark, blogs, vendor docs.
**Legend:** **[V]** = executed on TShark 5.0.1 (official installer) against synthetic Scapy pcaps (HTTP loss + zero window, TLS alerts, MTU black hole + fragments, DHCP DORA/NAK, RTP loss, DNS errors) and upstream `arp.pcap`/`arp-dup-storm.pcap`. **[D]** = documented only. Fields checked via `tshark -G fields`/`-G currentprefs`.

## 1. Executive summary

1. **Experts run a hypothesis funnel, not a packet tour.** Turn the complaint into one observable event, capture where it is visible, validate the capture, then bisect: protocol hierarchy → conversations/endpoints → one stream → expert info → timing/TCP → second capture point. Laura Chappell's "Golden Rule" (*ask once, get what you ask for in a timely manner*) names the signals: repeats (retransmissions, dup ACKs, repeated DNS/SYN) and silences (gaps).
2. **Flags are hints, not verdicts.** The User's Guide calls Expert Information "only a hint"; flags depend on capture location, completeness, offloads, and classification heuristics.
3. **Location beats filter cleverness.** "Previous segment not captured" can be real loss or capture drop; "ACKed unseen segment" usually means the capture missed data (or asymmetric routing); one capture point cannot prove what the far side received. Ask for **two-point captures** and check **drop counters** first.
4. **Agent leverage is deterministic evidence gathering, not verdicts.** Statistics, extraction, filtering, streams, export, and counting are scriptable; placement, thresholds, benign-vs-fault calls, and attribution are judgment-heavy. Live capture, decryption, secret handling, and host/network changes are dangerous without authorization.
5. **TShark 5.0.1 sharp edges (verified):** `-z expert` ignores `-Y`; generated fields (`dns.response_in`, `dns.response_missing`, `tcp.completeness`) need `-2`; `-z rtp,streams` needs `-d udp.port==N,rtp`; `http.time` includes the reassembled transfer.

## 2. The expert workflow

Synthesized from Chappell, SharkFest methodology talks (Bae 2015; Chappell/DuBois 2008; Palm 2016), Greer, Ask Wireshark, PacketSafari, and IBM:

1. **Define** the symptom as one testable event (who, destination/port, when, reproducible action).
2. **Plan** the capture: vantage point nearest the complaint, both directions, DNS/ARP/ICMP/TLS context, ring buffer (e.g. `tshark -i 1 -f "host 192.0.2.10" -b filesize:100000 -b files:10 -w cap.pcapng` **[D]**; dumpcap preferred for long runs), bounded duration, justified snaplen, synced clocks.
3. **Validate** with `capinfos`, drop counters, coverage window, handshake/both directions present, offload artifacts; capture drops outrank expert flags as first suspect.
4. **Triage broadly**: protocol hierarchy, conversations/endpoints (bytes, duration), I/O stats, Expert Info as leads.
5. **Narrow** to one stream; follow it; use `tcp.time_delta` and fields `tcp.stream`, `tcp.analysis.ack_rtt`, `tcp.analysis.bytes_in_flight`, `tcp.window_size`.
6. **Ask "who waits on whom?"** — split delay into DNS, TCP connect, TLS, request-to-first-byte, transfer, client think time.
7. **Prove or bound** — frames, timestamps, rates, stated limits, and the next capture that decides remaining hypotheses.

## 3. Playbooks

### Playbook 1 — "Network/application is slow" triage funnel
- **Ask:** DNS, connect, TLS, server think time, or transfer? One destination or all?
- **Run [V]:** `-q -z io,phs`; `-q -z conv,tcp`; `-q -z endpoints,ip`; `-q -z expert`; `-q -z io,stat,1,"COUNT(frame) frame"`; `-Y "tcp.stream == N && tcp.time_delta > 0.2" -T fields -e frame.number -e tcp.time_delta -e _ws.col.Info`; `-Y "tcp.stream == N" -q -z follow,tcp,ascii,N`.
- **Tree:** dominant flow by bytes/duration → gap before SYN = resolution/app start; SYN→SYN-ACK = reachability; request→first response byte = think time; stalls during data = loss/window (P2–P3); many low-RTT turns = application turns. Around a `tcp.time_delta` outlier: silence before server response = think time; silence then retransmit = loss/RTO; zero window before silence = receiver not reading.
- **Traps:** average bits/s diluted by idle time; `http.time` on reassembled downloads; window updates colored "Bad TCP".
- **Proof:** frame ranges/timestamps per component summing to the user delay; healthy baseline flow.

### Playbook 2 — Packet loss, retransmissions, duplicate ACKs, out-of-order
- **Ask:** capture drops? one-directional? bursty or steady? fast retransmit or RTO?
- **Run [V]:** `-Y "tcp.analysis.flags && !tcp.analysis.window_update" -T fields -e frame.number -e frame.time_relative -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e _ws.col.Info`; then single flags `tcp.analysis.retransmission`, `.fast_retransmission`, `.duplicate_ack`, `.lost_segment`, `.ack_lost_segment`, `.out_of_order`, `.spurious_retransmission`.
- **Tree (reproduced synthetically):** gap (`Previous segment not captured`) → dup ACKs with unchanged ACK + SACK → `Fast Retransmission` → cumulative ACK jumps. ACK for absent data (`ACKed unseen segment`) → capture drop/asymmetric path. Late arrival, no retransmit → `Out-Of-Order`. Retransmit after data ACKed → `Spurious Retransmission`.
- **Traps:** capture drops; SPAN oversubscription; `.retransmission` matches fast retransmits; sender-side captures show retransmits, receiver-side show dup ACKs/out-of-order; plain "Retransmission" on long-RTT dup-ACK recovery. Heuristic **[D]**: <1% good, 1–5% acceptable, >5% bad.
- **Proof:** same sequence range resent at sender point, missing/resent at receiver point; zero capture drops; rate over conversation; tcptrace flat spots aligned with retransmits.

### Playbook 3 — Zero window, window full, throughput ceiling
- **Run [V]:** `-Y "tcp.analysis.zero_window" -T fields -e frame.number -e ip.src -e tcp.window_size_value`; `-Y "tcp.analysis.window_full"`; `-Y "tcp.analysis.bytes_in_flight" -T fields -e frame.number -e tcp.analysis.bytes_in_flight`; `-Y "tcp.flags.syn == 1" -T fields -e tcp.options.mss_val -e tcp.options.wscale.shift -e tcp.options.sack_perm` (e.g. `1460 7 0402`).
- **Tree:** window → 0 → receiving app stopped reading; `ZeroWindowProbe`/`ZeroWindowProbeAck` until `Window Update`. `Window Full` = sender exhausted advertised window. In-flight far below scaled window without zero window → loss/congestion limiting cwnd. In-flight pinned at window with high RTT → BDP/window-scaling limit.
- **Traps:** `tcp.window_size_value == 0` also matches RSTs; zero window normal for printers/slow consumers; missing handshake → scale unknown (`tcp.window_size_scalefactor == -1`).
- **Proof:** zero-window frames + duration; receiver CPU/disk/app metrics; handshake options; in-flight vs window vs throughput.

### Playbook 4 — Connection failures: SYN unanswered, RST, mid-stream resets
- **Run [V]:** `-Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e frame.number -e ip.src -e tcp.dstport -e tcp.analysis.retransmission`; `-Y "tcp.flags.reset == 1" -T fields -e frame.number -e ip.src -e tcp.dstport -e _ws.col.Info`; `-2 -Y "tcp.completeness.syn == 1 && tcp.completeness.syn-ack == 0"`.
- **Tree:** repeated SYN, no reply → silent drop (firewall/route), server down, or broken return path. Server-side capture: no SYN → forward path; SYN, no SYN-ACK → listener/host policy; SYN-ACK sent, client missed it → return path. SYN → RST-ACK → closed port/REJECT (TTL unlike real server packets hints at middlebox). Mid-stream RST → sender + preceding event (crash, timeout, proxy/LB reset, abort). `tcp.completeness` bits: 1 SYN, 2 SYN-ACK, 4 ACK, 8 DATA, 16 FIN, 32 RST **[V, `-2`]**.
- **Traps:** SYN retransmission alone doesn't prove firewall drop; mid-stream captures lack handshakes; RST source can be spoofed.
- **Proof:** two-point capture where SYN stops / RST originates; listener state (`ss -lntp`, `netstat -anob`); RST TTL; timing vs idle timeouts.

### Playbook 5 — DNS resolution issues
- **Run [V]:** `-Y "dns.flags.rcode != 0" -T fields -e frame.number -e dns.qry.name -e dns.flags.rcode` (2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED); `-Y "dns.time > 0.5" -T fields -e frame.number -e dns.qry.name -e dns.time`; `-Y "dns.retransmission" -T fields -e dns.qry.name`; `-2 -Y "dns.flags.response == 0 && !dns.response_in"`; `-2 -Y "dns.response_missing"`; `-q -z dns,tree`.
- **Tree:** no response (retry same/fallback resolver) → resolver path/server; NXDOMAIN → absent name or search-domain; SERVFAIL → resolver/upstream/DNSSEC; REFUSED → ACL; high `dns.time` aligned with user delay → slow resolution; `dns.flags.truncated == 1` → TCP fallback **[D]**.
- **Traps:** cache hits produce no packets; DoH/DoT (443/853) invisible as DNS; `rcode != 0` finds errors, not slow successes; absent response may be capture gap.
- **Verified caveat:** without `-2`, `!dns.response_in` matched every query and `dns.response_missing` matched nothing; with `-2` both isolated the unanswered query.
- **Proof:** query/response pairs by transaction ID and timing; retries + resolver addresses; alternate-resolver success; resolver capture.

### Playbook 6 — TLS handshake failures and decryption
- **Run [V]:** `-Y "tls.alert_message" -T fields -e frame.number -e ip.src -e tls.alert_message.level -e tls.alert_message.desc` (test: 2/40 handshake_failure from server; 2/48 unknown_ca from client); `-Y "tls.handshake.type == 1" -T fields -e frame.number -e tls.handshake.extensions_server_name`; `-Y "tls.handshake.type == 2" -T fields -e frame.number -e tls.handshake.version -e tls.handshake.ciphersuite`.
- **Decryption [D]:** `SSLKEYLOGFILE` before client starts; `tshark -r f -o tls.keylog_file:<path> -Y "http || http2"`; embed keys `editcap --inject-secrets tls,keys.txt in.pcap out.pcapng`; RSA key only for non-(EC)DHE TLS ≤1.2; `tls.debug_file` exists.
- **Tree:** ClientHello → RST, no ServerHello → pre-TLS/middlebox/listener; alert 40/70 → version/cipher/parameter mismatch; 42/45/46/48 after Certificate → chain/trust/expiry/hostname (client-sent alert = client rejected chain); 112 → SNI/vhost; 116 → missing client cert; ClientHello retransmitted, no reply → reachability/MTU/filtering, not TLS. Compare with a known-good ClientHello.
- **Traps:** alert 40 doesn't name the parameter; one bad chain yields 42/46/48 across client libraries; late keylog or missing handshake breaks decryption; TLS 1.3 alerts may show as "Encrypted Alert".
- **Proof:** alert frame, sender, stage, last handshake; SNI; offered vs selected version/cipher; decrypted HTTP with full-session keylog.

### Playbook 7 — HTTP/HTTPS errors, streams, object export
- **Run [V]:** `-Y "http.response" -T fields -e frame.number -e http.response.code -e http.time -e http.request_in -e http.content_length`; `-Y "http.response.code >= 400"`; `-Y "http.time > 1"`; `-q -z http,tree`; `-q -z follow,http,ascii,N`; `--export-objects http,<dir> -q` (extracted `index.html`, 14000 bytes).
- **Tree:** 4xx → client/request; 5xx → server/app; request with no response → server or loss; high `http.time` with large body → transfer time; reset mid-response → P4.
- **Verified trap:** `http.time` runs to the frame displaying the response — the **last** reassembled segment with TCP reassembly on. Synthetic capture: `http.time = 1.189 s` because the final segment arrived at 1.210 s after loss recovery and a zero-window stall, not server think time. Disable "Allow subdissector to reassemble TCP streams" for time-to-first-byte.
- **Proof:** paired request/response (`http.request_in`/`http.response_in`; `-2` if empty **[D]**); status codes; exported size/hash vs `http.content_length`.

### Playbook 8 — MTU, fragmentation, PMTUD black holes
- **Run [V]:** `-Y "ip.flags.mf == 1 || ip.frag_offset > 0" -T fields -e frame.number -e ip.id -e ip.flags.mf -e ip.frag_offset -e ip.len`; `-Y "icmp.type == 3 && icmp.code == 4" -T fields -e frame.number -e ip.src -e icmp.type -e icmp.code -e icmp.mtu` (test: 1400); `-Y "tcp.stream == 0 && tcp.analysis.retransmission" -T fields -e frame.number -e ip.len -e ip.flags.df`.
- **Tree:** MSS-sized retransmits while small packets pass, ICMP 3/4 present → sender ignoring PMTUD or ICMP filtered downstream; full-size retransmits with no ICMP → black hole; fragment offset gaps → lost fragment; handshake OK then stall on full MSS → classic PMTUD black hole.
- **Traps:** offload-induced fragmentation at capture host; `ip.frag_offset` counts 8-byte units (details show bytes); reassembled upper-layer decode appears on the final fragment.
- **Proof:** repeated identical-length large segments with no ACK progress; ICMP 3/4 with next-hop MTU; small-packet success; two-point capture; `ping -f -l`/`-M do`.

### Playbook 9 — Latency and jitter (RTT, stream delta, UDP)
- **Run [V]:** `-Y "tcp.stream == 0" -T fields -e frame.number -e tcp.analysis.ack_rtt -e tcp.time_delta` (`tcp.calculate_timestamps` defaults TRUE in 5.0.1; older versions need `-o tcp.calculate_timestamps:TRUE`); `-q -z io,stat,1,"COUNT(frame) frame"`; GUI Statistics → TCP Stream Graphs (tcptrace, RTT, Throughput, Window Scaling) and I/O Graph.
- **Tree:** stable high RTT → long path/VPN/cellular; RTT spikes with retransmits/zero window → congestion/buffer bloat; normal RTT with long request→response gaps → application think time; UDP/RTP jitter → P11.
- **Verified caveat:** `tcp.analysis.initial_rtt` existed only on one flow (RST-ACK to SYN) in synthetic tests; don't assume iRTT when handshake is missing or path asymmetric — fall back to `tcp.analysis.ack_rtt`. `frame.time_delta_displayed` misleads with interleaved/filtered streams; use `tcp.time_delta`.
- **Proof:** per-stream RTT/delta table aligned to user stalls; two-point capture separating path from host delay.

### Playbook 10 — DHCP, ARP, ICMP: bootstrap and L2/L3 reachability
- **Run [V]:** `-q -z dhcp,stat`; `-Y "dhcp" -T fields -e frame.number -e dhcp.id -e dhcp.option.dhcp -e dhcp.ip.your -e dhcp.hw.mac_addr -e dhcp.option.dhcp_server_id`; `-Y "dhcp.option.dhcp == 6"`; `-Y "arp.duplicate-address-detected || arp.duplicate-address-frame" -T fields -e frame.number -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4`.
- **Tree (DHCP):** repeated Discover, no Offer → server/relay/VLAN/scope; Offer, no Request → client; Request, no ACK/NAK → exhausted scope or wrong subnet (NAK restarts DORA); 169.254.x.x is a symptom; multiple Offers → multiple servers. **ARP:** who-has with no reply → host down/wrong VLAN/ACL; duplicate-address warning (`arp-dup-storm.pcap` frame 2: "Duplicate IP address configured (192.0.2.1)") → conflict. **ICMP:** type 3 (0 net, 1 host, 3 port, 4 frag needed, 13 admin prohibited), type 11 TTL; closed TCP ports give RST, not ICMP.
- **Traps:** client capture misses relayed unicast; start before lease/renew; ARP cache hides requests; ICMP may be filtered.
- **Proof:** full DORA/NAK by `dhcp.id`; server-side capture showing missing message; ARP expert frames; ICMP quoting original header.

### Playbook 11 — VoIP: SIP signalling and RTP media
- **Run:** `-q -z sip,stat` **[D, tap exists]**; `-q -z rtp,streams` **[V]**; `-d udp.port==40000,rtp -d udp.port==40002,rtp` **[V, required for non-signaled ports]**; fields `sip.Method`, `sip.Status-Code`, `sip.Call-ID` **[D, exist]**.
- **Verified RTP output (5.0.1):** Start/End, Src/Dest, SSRC, Payload (`g711U`), Pkts, Lost (count, %), Min/Mean/Max Delta(ms), Min/Mean/Max Jitter(ms), Problems? (`X`); one dropped packet gave `49 pkts, 1 (2.0%) Lost … X`.
- **Tree:** setup fails → SIP status codes and where the transaction stops (REGISTER, INVITE, 401/407, 200 OK/ACK); one-way/no audio → compare SDP `c=`/`m=` with actual RTP streams; choppy audio → per-direction loss, jitter, delta spikes; RTP both ways but silent → codec/payload mismatch. Jitter follows RFC 3550 (1/16 smoothing); read trends and align with loss bursts.
- **Traps:** dynamic RTP ports undecoded without Decode As; SBC terminates/re-originates media; loss before capture point mimics receiver loss.
- **Proof:** both directions' stats by SSRC and time window; SDP vs actual endpoints; RTCP reports if present (`rtcp.ssrc.fraction`, `rtcp.ssrc.jitter` exist **[D]**); two-point capture.

### Playbook 12 — Wireless 802.11 retries, joins, disconnects (and industrial note)
- **Run [D]:** `-Y "wlan.fc.retry == 1"`; `-Y "wlan.fc.type == 2 && wlan.ta == <client-mac>"`; `-Y "wlan.fc.type_subtype == 0x08"` (beacons); `-Y "wlan.fc.type_subtype == 0x0c"` (deauth); retry rate = retried data frames / total data frames.
- **Tree:** confirm raw 802.11 headers (monitor mode, Radiotap); Ethernet-style frames only → no wireless analysis; high data-frame retries → interference, weak signal, power mismatch, hidden nodes, low rates disabled; deauth/disassoc → roam, AP failure, or deauth attack (not attributable from one capture); L2 retries invisible at L3.
- **Traps:** sniffer's signal view ≠ client's; missed frames on other channels; retry bit is not a universal quality score; heuristic <5% voice, ≤15% data (not a standard).
- **Industrial [D]:** Modbus/TCP, DNP3, EtherNet/IP (`enip`), BACnet (`bacapp`), S7comm (`s7comm`) decode; same funnel; verify field names via `-G fields`.

## 4. Deterministic vs judgment-heavy vs dangerous

| Task | Class | Rule |
|---|---|---|
| `capinfos`, protocol hierarchy, conversations, endpoints, I/O stats, `-z` taps | **Deterministic** | Script and cite verbatim; slice huge files with `-Y`/`-c`. |
| Display filters, `-T fields`, counts, CSV/JSON, `--export-objects`, `-z follow,*` | **Deterministic** | Verify filter compiles and field exists; `-2` for generated fields. |
| Counting retransmissions/dup ACKs/zero windows, rates | **Det. measurement** | Arithmetic scriptable; interpretation is not. |
| TLS decryption with an authorized keylog | **Deterministic execution** | Needs authorization + secret handling; output may hold PII. |
| Ring-buffer capture with fixed interface/filter/size | **Det. execution, judgment design** | Placement, filter scope, duration need judgment. |
| Vantage point; requesting a second capture | **Judgment-heavy** | Depends on topology and complaint. |
| Are Expert Info flags benign, capture artifacts, or faults? | **Judgment-heavy** | "Only a hint"; capture-point dependent. |
| Fault attribution (client vs server vs network vs app) | **Judgment-heavy** | Needs timing decomposition, baseline, two-point evidence. |
| TLS alert → who fixes; NXDOMAIN vs split-horizon; RTP jitter cause; final narrative and confidence | **Judgment-heavy** | Needs external state; LLM synthesizes evidence but must state limits. |
| Live capture on production interfaces, promiscuous/monitor mode, remote capture | **Dangerous alone** | Needs scope, approval, bounds; may capture PII. |
| Decrypting unauthorized traffic; retaining keylogs/exports | **Dangerous alone** | Legal/security risk; keylog is a secret; minimize and delete. |
| Changing offloads/MTU/firewall/DNS; injecting/replaying packets | **Dangerous alone** | Mutates production state; outside read-only analysis. |
| Declaring "packet loss", "server down", "attack", "DNS poisoning" from one capture | **Dangerous overclaim** | Say "capture at X shows ...; cannot distinguish A from B". |

## 5. Top 10 skills the agent must master

1. **Capture planning and placement** — vantage point that answers the question; keep DNS/ARP/ICMP/TLS context; bound duration/size; ring buffer; justified snaplen.
2. **Capture validation** — drops, truncation, directionality, handshake, clock sync, offload artifacts before conclusions.
3. **Statistics-first triage** — hierarchy, conversations, endpoints, I/O stats, expert info as leads; sort by bytes/duration; baseline.
4. **TShark/display-filter fluency** — `-Y` vs `-f`, `-T fields -e`, `-z` taps, `-2` for generated fields, `-G fields`, `-z expert` caveat, decode-as for dynamic ports.
5. **TCP reasoning** — handshake, seq/ack, SACK, MSS/window scale, ack_rtt, bytes in flight, fast retransmit vs RTO vs out-of-order vs spurious, zero window vs congestion, capture-side effects.
6. **Expert-info skepticism** — flags are hypotheses; check capture drops, mid-stream starts, offloads, benign window updates, fast retransmits labelled as retransmissions.
7. **Application-protocol tracing** — DNS (rcode, dns.time, retransmission, DoH caveat), HTTP (`http.time` caveat, status, objects), TLS (alerts, SNI, versions, keylog), DHCP DORA/NAK, ARP conflicts, SIP/RTP, 802.11.
8. **Safe decryption and secret hygiene** — authorized keylog only; protect/delete keylogs and exports; redact PII; verify ClientHello/keylog coverage before blaming decryption.
9. **Evidence-grade reporting** — frames, timestamps, stream IDs, counts/rates, exact commands, explicit "what this capture cannot prove".
10. **Hypothesis-driven escalation** — stop, request the other side of the path/resolver/server, or escalate to a human instead of guessing.

## 6. Sources

**Official Wireshark:** User's Guide 5.x (Expert Info `ChAdvExpert.html`, TCP Analysis `ChAdvTCPAnalysis.html`, Reassembly `ChAdvReassemblySection.html`, TCP Stream Graphs `ChStatTCPStreamGraphs.html`, Capture files `ChCapCaptureFiles.html`, RTP `ChTelRTP.html`) https://www.wireshark.org/docs/wsug_html_chunked/ · `tshark(1)` https://www.wireshark.org/docs/man-pages/tshark.html · `dumpcap(1)` https://www.wireshark.org/docs/man-pages/dumpcap.html · Wiki: TLS https://wiki.wireshark.org/TLS · Performance https://wiki.wireshark.org/Performance · MTU https://wiki.wireshark.org/MTU · SnapLen https://wiki.wireshark.org/SnapLen · RTP statistics https://wiki.wireshark.org/RTP_statistics · IP Reassembly https://wiki.wireshark.org/IP_Reassembly

**SharkFest:** Chappell SF11 https://sharkfest.wireshark.org/retrospective/sfus/presentations11/I-9_Chappell-Troubleshooting_Tips_and_Tricks_for_TCP_IP_Networks.pdf · Chappell/DuBois SF08 https://sharkfest.wireshark.org/retrospective/sfus/presentations08/T2-10_Chappell_DuBois_Trace%20file%20analysis%20-%20Case%20Studies.pdf · Bae SF15 https://sharkfest.wireshark.org/retrospective/sfus/presentations15/01.pptx · Greer SF15 https://sharkfest.wireshark.org/retrospective/sfus/presentations15/07.pptx · Methodologies SF16 https://sharkfest.wireshark.org/retrospective/sfus/presentations16/23.pdf · SACK SF17 https://sharkfest.wireshark.org/retrospective/sfus/presentations17/42.pdf · Capture validation SF17 https://sharkfest.wireshark.org/retrospective/sfus/presentations17/36.pdf · Duplications SF24 https://sharkfest.wireshark.org/retrospective/sfus/presentations24/01.pdf

**Blogs:** Chappell Golden Rule https://www.chappell-university.com/post/troubleshooting-the-golden-rule · Checklist https://s3.amazonaws.com/book.supplements/Troubleshooting/TroubleshootingChecklistChappell-ISBN9781893939974.pdf · PacketBomb tcptrace https://packetbomb.com/understanding-the-tcptrace-time-sequence-graph-in-wireshark · throughput http://packetbomb.com/understanding-throughput-and-tcp-windows · sequence analysis https://packetbomb.com/how-to-do-tcp-sequence-number-analysis · IBM cookbook https://publib.boulder.ibm.com/httpserv/cookbook/Major_Tools-Wireshark.html · SANS ISC DNS timing https://isc.sans.edu/diary/Debugging+DNS+response+times+with+tshark/32592

**Ask Wireshark:** methodology https://osqa-ask.wireshark.org/questions/54985/general-troubleshooting-methodology-networktransfer-slowness/ · dropped packets https://osqa-ask.wireshark.org/questions/17975/what-do-dropped-packets-look-like/ · previous segment https://osqa-ask.wireshark.org/questions/14134/tcp-previous-segment-not-captured · Bad TCP https://osqa-ask.wireshark.org/questions/59420/bad-tcp-question/ · tshark TLS decrypt https://ask.wireshark.org/question/20614/using-tshark-to-decrypt-tlsssl

**Vendor:** Microsoft TCP/IP https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcp-ip-connectivity-issues-troubleshooting · DHCP https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/troubleshoot-dhcp-guidance · Cisco 802.11 https://www.cisco.com/c/en/us/support/docs/wireless-mobility/80211/200527-Fundamentals-of-802-11-Wireless-Sniffing.html · Meraki MTU https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Troubleshooting_and_Support/Troubleshooting/Troubleshooting_MTU_Issues · F5 DNS https://my.f5.com/manage/s/article/K65558413 · 802.11 retries https://www.netally.com/wifi-solutions/802-11-retries · https://semfionetworks.com/blog/calculate-802-11-retry-rate-with-wireshark · SIP/RTP https://telnyx.com/resources/troubleshooting-sip-issues-using-wireshark-tcpdump-tshark

# Wireshark Automation Surface — Research Report #1

**Prepared:** 2026-12-18 · **Baseline:** Wireshark **5.0.1** (current stable; old stable **4.6.11** per [wireshark.org](https://www.wireshark.org/)). Manual pages cited were retrieved 2026-12-18 and state "manual page for … 5.0.1". Items marked "(5.0)" are new in the 5.0 line per the [5.0.0 release notes](https://www.wireshark.org/docs/relnotes/wireshark-5.0.0.html). Verify with `tshark -v`/`tshark -h`; 4.6.x is still common and differs.

## 1. Executive summary

- **Automate the CLI, not the GUI.** The surface is `tshark`, `dumpcap`, `editcap`, `mergecap`, `capinfos`, `reordercap`, `text2pcap`, `randpkt`, `dftest`, `sharkd`. The Wireshark GUI has **no official automation API**—only start-up flags, Lua GUI plugins, and extcap, e.g. sshdump/ciscodump ([wireshark(1)](https://www.wireshark.org/docs/man-pages/wireshark.html)).
- **`tshark` is the workhorse** (dissect, filter, convert, export, stats); `dumpcap` captures; the rest handle file plumbing ([tshark(1)](https://www.wireshark.org/docs/man-pages/tshark.html)).
- **Machine output:** `-T fields -e … -E …` is the most compact, stable format; `-T json --no-duplicate-keys --json-compact` (5.0+) for structured data; `-T ek` NDJSON; `-T pdml`/`psml` XML; bound `-V` trees.
- **Determinism is opt-in:** pass `-n`, explicit `-t`, a pinned profile (`-C` or `WIRESHARK_CONFIG_DIR`), and explicit `-o`; default `-N dmN` still resolves MACs and captured DNS.
- **Two filter languages:** `-f` is libpcap/BPF (`tcp port 443`), applied before capture/dissection; `-Y` is display-filter syntax (`tcp.port == 443`), applied after dissection; `-R` uses display-filter syntax in pass 1 of `-2`.
- **`-z` ignores `-Y`:** put filters inside each `-z` spec (`-z "expert,error,tcp"`).
- **Decryption:** `-o tls.keylog_file:<path>` handles TLS 1.2/1.3 and QUIC/HTTP/3 when the handshake is present, or embed the key log with `editcap --inject-secrets tls,keys.txt in.pcap out-dsb.pcapng` ([TLS wiki](https://wiki.wireshark.org/TLS)); RSA keys only work for TLS ≤1.2 without (EC)DHE or resumption.
- **JSON is not flat:** `_source.layers.<proto>.<dotted.field>`; repeated keys are duplicate JSON keys unless `--no-duplicate-keys`; many numeric values are strings; `-T fields` joins multiple occurrences with `,` (`-E occurrence=f|l|a`, `-E aggregator=…`).
- **`sharkd` is current but risky:** JSON-RPC 2.0 over stdio or a socket ([sharkd(1)](https://www.wireshark.org/docs/man-pages/sharkd.html)); never expose it to untrusted users; TCP is loopback-only; 4.6.8/4.6.9 shipped sharkd crash fixes ([4.6.9 notes](https://www.wireshark.org/docs/relnotes/wireshark-4.6.9.html)).
- **Hard limits:** single-threaded processing and JSON blow-up, capture privileges, encryption/partial captures, port heuristics needing `-d`, reassembly/stream indices tied to the whole capture, and field drift.

## 2. Tool matrix

| Tool | Role and when to use it | Key flags / caveats |
|---|---|---|
| `tshark` | Primary tool: dissect, filter, convert, export, stats | `-r -Y -T -e -E -z -2 -R -G -o -X -d --export-objects`; `-w` writes raw packets, not text |
| `dumpcap` | Capture-only engine; bounded/ring-buffered live capture | `-i -f -w -b -a -c -s -B -D -F` (live output only pcapng/pcap); `-d` prints compiled filter code and exits |
| `editcap` | Split, slice, trim, dedupe, convert, inject/extract secrets | `-A/-B`, `-r`, `-c`/`-i`, `-s`, `-F`, `-d/-D/-w`, `--inject-secrets tls,file`, `--extract-secrets`, `--discard-*`, `--compress`, `--sctp-split` (5.0). **No display-filter option** |
| `mergecap` | Merge chronologically (or concatenate with `-a`) | `-w -a -F -I none\|all\|any -s --compress`; mixed link types need pcapng |
| `capinfos` | Metadata/health report; first call on an unknown capture | `-T -m -Q` CSV, `-c`, `-a/-e/-S`, `-o` order check, `-l` snaplen, `-E`, `-D` DSB count, `-H` hashes |
| `reordercap` | Sort frames by timestamp (`capinfos -o` reports out-of-order) | `reordercap [-n] in out`; `-n` skips writing if already ordered |
| `text2pcap` | Hex dump → pcapng with optional dummy headers; synthetic tests | `-t`, `-T`/`-u`/`-s` dummy TCP/UDP/SCTP, `-e`/`-i`/`-4`/`-6`, `-r` regex, `-P` dissector, `-q` |
| `randpkt` | Random/malformed packets for fuzzing | `-t <type> -c <count> -b <maxbytes> -r -F` |
| `dftest` | Compile display filter, print bytecode; pre-validate agent filters | `dftest "<filter>"` |
| `sharkd` | JSON-RPC 2.0 daemon/console: frame trees, follow, taps, export objects | `sharkd -` or `-a unix:…`/`tcp:127.0.0.1:…`; methods for load/status/frames/frame/follow/tap/analyse/check/download/setconf; **not for untrusted users** |
| `wireshark` (GUI) | Interactive GUI only; no supported automation—OS-level GUI scripting is brittle | Start-up flags (`-r -Y -J -g -k -i -f -w -a -c -z -X -o -C`); `WIRESHARK_QUIT_AFTER_CAPTURE`; no export-to-stdout |
| `stratoshark` | Official sibling (1.0.1, Dec 2026) for syscall/log capture; same engine/filters | Not for network pcap |

## 3. `tshark` agent recipe cookbook

1. **Inspect first.** `capinfos -TmQ -c -a -e -S -o -l -E -H -D -K cap.pcapng` — counts, timestamps, order (`-o`), snaplen, encapsulation, hashes, DSB count.
2. **Validate BPF.** `tshark -D` lists interfaces (incl. extcap); `dumpcap -i <iface> -f "tcp port 443 and host 10.0.0.5" -d` compiles the filter.
3. **Bounded capture.** `dumpcap -i 3 -f "tcp port 443" -a duration:60 -b filesize:102400 -b files:5 -w C:\caps\web.pcapng` — 60 s into five ~100 MB files (filesize kB); pcapng default; `-q`/`-Q` quiet.
4. **tshark capture.** `tshark -i eth0 -f "host 10.0.0.5 and tcp port 443" -c 5000 -w cap.pcapng -q` — `-c` counts captured packets; `-Y` is unsupported with live `-w`.
5. **HTTP CSV.** `tshark -n -r cap.pcapng -Y "http.request" -T fields -E header=y -E separator=, -E quote=d -E occurrence=f -e frame.number -e http.request.method -e http.host -e http.request.uri` — `occurrence=f` first occurrence; `quote=d` CSV-quotes.
6. **Multi-occurrence fields.** `tshark -n -r cap.pcapng -Y "dns" -T fields -E header=y -E occurrence=a -E aggregator=";" -e frame.number -e dns.qry.name -e dns.a` — defaults `occurrence=a`, `aggregator=,`, `separator=/t`, `escape=y`; `-e @tcp.payload` prints hex; `-E split=<proto>` emits one row per message instance.
7. **Strict JSON.** `tshark -n -r cap.pcapng -Y "dns" -T json --no-duplicate-keys --json-compact -j "dns ip udp"` — repeated keys become arrays (`-T json` only); compact is 5.0+; `-j` includes only named protocol nodes, `-J` their children too; `-x` adds raw hex.
8. **NDJSON.** `tshark -n -r cap.pcapng -Y "tls.handshake.type == 1" -T ek -j "tls ip tcp"` — bulk ingestion; `-G elastic-mapping[,proto,…]` emits the mapping.
9. **Stats only.** `tshark -n -q -r cap.pcapng -z io,phs -z "expert,note,tcp" -z conv,tcp` — `-q` suppresses packets; `-z` ignores `-Y`; `-z expert[,severity][,filter]`, `-z io,phs[,filter]`, `-z conv,tcp[,filter]`, `-z endpoints,ip[,filter]`.
10. **More stats.** `tshark -n -q -r cap.pcapng -z "io,stat,1,ip.addr==10.0.0.5" -z http,tree -z http_req,tree -z dns,tree -z credentials` — `io,stat` takes `COUNT|SUM|MIN|MAX|AVG|LOAD(field)filter`; `credentials` extracts passwords (sensitive); 5.0 adds `-z imsi`, `-z distribution,<fields>`.
11. **Follow a stream.** `tshark -n -q -r cap.pcapng -z "follow,tcp,ascii,0"` — spec is a stream index or `ip:port,ip:port`, not a display filter; modes include `ascii hex raw utf-8 yaml`; protocols include `tcp udp tls http http2 quic`; SIP is GUI-only; find indices via `-z conv,tcp`.
12. **Export objects.** `tshark -n -q -r cap.pcapng --export-objects http,C:\tmp\objects` — `help` lists protocols; duplicates get numeric suffixes; 4.6 added `x509af`, 5.0 HTTP/3.
13. **Decrypt TLS.** `tshark -n -r cap.pcapng -o tls.keylog_file:C:\keys\sslkeylog.txt -Y "http.request or http2.headers.method" -T fields -E header=y -e frame.number -e http.host -e http.request.uri -e http2.headers.method` — or `editcap --inject-secrets tls,keys.txt in.pcap out-dsb.pcapng`; HTTP/3 uses `http3.*`; `tls.debug_logfile` diagnoses.
14. **Decode As.** `tshark -n -r cap.pcapng -d tcp.port==8080,http -Y "http.request" -T fields -e frame.number -e http.request.method -e http.host -e http.request.uri` — `-d .` lists selectors; `--disable-heuristic <short_name>` disables heuristics (`-G heuristic-decodes`).
15. **Two-pass, discovery, speed.** `tshark -n -r cap.pcapng -2 -R "tcp.port == 443" -Y "tls.handshake.type == 1" -T fields -e frame.number -e tls.handshake.extensions_server_name` (`-R` prunes pass 1, no forward-looking fields; `-2` needs seekable input); `tshark -G fields,http.request` (4.6+ syntax) and `dftest "http.request.method == \"GET\""`; `--only-protocols eth,ip,tcp,http` or `--disable-all-protocols --enable-protocol …`; `-M 100000` resets state (not with `-2`); `--print-timers` reports pass timings as JSON.

## 4. Filters and pitfalls

**Capture (`-f`) vs display (`-Y`) filters.** BPF ([pcap-filter(7)](https://man7.org/linux/man-pages/man7/pcap-filter.7.html): `tcp port 443`, `host 10.0.0.1`, `net 192.168.0.0/16`) runs before capture/dissection—efficient, but blind to application fields (`http.request`), reassembly, and defragmentation; `port 443` includes handshakes/ACKs; features vary by libpcap/Npcap version. Display filters run after dissection on any field but cannot prevent capture drops ([tshark(1)](https://www.wireshark.org/docs/man-pages/tshark.html)).

- **Direction:** `tcp.port`/`udp.port` match source *or* destination; use `tcp.dstport`, `tcp.srcport`, `ip.src`, `ip.dst`, `eth.src`, `eth.dst`. `ip.addr` matches either side and tunneled/ICMP occurrences.
- **Multi-occurrence and `!=`:** `==`/`eq` = any occurrence equals; `!=`/`ne` = all occurrences differ (`all_ne`); `===` = all equal; `!==` = any differs (since 3.6, [WSUG 6.4](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)). Comparisons imply "field exists", so `ip.addr != 1.2.3.4` drops non-IP packets and any packet with one matching occurrence; `not ip.addr == 1.2.3.4` keeps non-IP packets ([wireshark-filter(4)](https://www.wireshark.org/docs/man-pages/wireshark-filter.html)).
- **`contains` vs `matches`:** `contains` searches protocols, fields, or slices for a string/byte sequence; it fails on atomic fields (numbers, IP addresses). `matches`/`~` is PCRE2, case-insensitive by default (`(?-i)` for case); escapes are parsed twice—prefer raw strings `r"…"`.
- **Slices:** `[i:j]` = start `i`, **length** `j`; `[i-j]` = start `i`, **inclusive end** `j`; negative offsets count from the end (`frame[-4:]`). String slices index UTF-8 codepoints; `@field` gives raw bytes (`eth.src[0:3] == 00:00:83`).
- **Layers, booleans, arithmetic:** `ip.addr#2` = second IP layer; `tcp.flags.syn` is "present" even when 0 (use `== 1`); group arithmetic with `{}`; subtraction needs whitespace (`a -b`); `in {…}` ranges test one field, unlike `field >= lo && field <= hi` across occurrences.
- **`http.request` is plaintext HTTP/1.x only.** HTTPS is `tls` until decrypted; then HTTP/1.1 = `http.*`, HTTP/2 = `http2.*` (`http2.headers.method`, `.path`, `.authority`), HTTP/3 = `http3.*`. Non-standard ports need `-d tcp.port==8080,http` or heuristics, or `http` is empty.
- **`-z` ignores `-Y`** (filter inside each `-z` spec); `-z follow` takes a stream index/address pair, not a filter; `-c` counts packets read, including those rejected by `-Y`.
- **`-R` vs `-Y`:** `-R` requires `-2`, runs in pass 1, and cannot use forward-looking fields; `-Y` with `-w` writes matching packets plus dependencies (e.g. fragments) without printing them.
- **Renames/5.0:** `ssl`→`tls`, `bootp`→`dhcp` (3.0); 5.0 prefers `ike` over `isakmp` (alias kept); deprecated names warn. 5.0: English operators are case-insensitive and curly quotes work; field names stay case-sensitive.

## 5. Key limitations for AI automation

- **Scale/time.** `tshark` is effectively single-threaded; split with `editcap -c` and parallelize. JSON/PDML is far larger/slower than `-T fields`; `-V` trees are enormous. `-2` buffers output until pass 1 ends and needs seekable input (no pipes/live). `-M` bounds memory but drops state at reset boundaries and conflicts with `-2`; `capinfos`/`sharkd load` read whole files.
- **Permissions.** Live capture needs Npcap on Windows (5.0.0 bundles 1.89) or libpcap plus privileges on Unix (`dumpcap` setuid/`wireshark` group/CAP_NET_RAW; containers need capabilities); Npcap's "restrict to administrators" mode has broken Wireshark ([4.6.4 notes](https://www.wireshark.org/docs/relnotes/wireshark-4.6.4.html)). Never expose `sharkd` to untrusted users ([sharkd(1)](https://www.wireshark.org/docs/man-pages/sharkd.html)); Lua/extcap are code execution.
- **Encryption.** TLS 1.3 needs per-session secrets (key log or pcapng DSB); RSA keys work only for TLS ≤1.2, non-(EC)DHE, non-resumed sessions with the server key. Decryption needs the handshake and TCP reassembly; bad keys silently yield no `http.*`/`http2.*` fields. Key logs are sensitive; `-o tls.debug_logfile:<path>` diagnoses.
- **Name resolution.** Default `-N dmN` resolves MACs and captured-DNS names; `-N t` adds port names; external DNS (`-N nN`) is synchronous in single-pass/live mode and can cause loss. Use `-n` for reproducibility; capture-filter resolution uses libpcap/Npcap and may hang in sandboxes.
- **Reassembly/partial captures.** IP defrag and TCP desegmentation are on by default; out-of-order TCP reassembly is off. Reassembled fields appear only after reassembly succeeds; snaplen truncation (`frame.cap_len < frame.len`) breaks it. Missing SYN/handshake changes sequence numbers, stream indices, and decryption. `tcp.stream` indices are assignment-order artifacts—splitting, `-Y -w`, or `-M` renumber them.
- **Heuristics/dissector drift.** Port-based decoding, heuristics, and "Decode As" decide which fields exist (port 8080 traffic can have zero `http.*` fields), and heuristics misfire. Dissector bugs are an attack surface: 4.6.9 lists ~19 dissector/file-parser CVEs, and 4.6.8/4.6.9 include sharkd crashes. Pin a patched version; treat captures as untrusted.
- **Non-determinism.** Profiles, plugins, preferences, resolution, time zone, and columns affect output; isolate config (`WIRESHARK_CONFIG_DIR`, `-C`, `-o`) and avoid text output for parsing. Since 4.6, JSON and `-T fields` absolute times are ISO 8601 (legacy via `protocols.display_abs_time_ascii`).
- **JSON/field shape.** `-T json` wraps packets in `_source.layers.<protocol>.<dotted.field>`; layers can repeat, repeated keys duplicate unless `--no-duplicate-keys`, merged duplicates become arrays, and numeric values are often strings. `-T fields` emits empty columns for absent fields; default comma aggregation is ambiguous if values contain commas; `-E escape=y` (default) escapes tabs/newlines/backslashes. Output may be invalid UTF-8 (Windows console can be UTF-16LE)—capture stdout via pipe/file.

## 6. Recommended deterministic tool wrappers for an AI agent

Thin typed wrapper library (e.g. Python `subprocess`, argv lists, never `shell=True`) around the CLI; no GUI.

1. **`probe_environment()` / `inspect_capture(path)`** — record tool versions (`-v`); pin `WIRESHARK_CONFIG_DIR` to a read-only profile and pass `-C`/`-o` on every call; cache fields per version from `tshark -G fields` (`-G fields,<prefix>` on demand). Then `capinfos -TmQ -c -a -e -S -o -l -E -H -D -K`; expose `out_of_order`, `snaplen`, `dsb_count`, count, encapsulation, hashes.
2. **`capture(iface, bpf, duration_s, out)`** — `dumpcap -i <iface> -f "<bpf>" -a duration:<N> [-b filesize:<kB> -b files:<N>] -w <out> -q`; validate BPF via `-d`; require a stop condition and timeout; `--process-info=basic` only if needed (`full` logs command lines/users).
3. **`validate_filter(expr)`** — `dftest "<expr>"`; check every `-e` field against cached `-G fields`; return suggestions on failure.
4. **`extract_fields(capture, dfilter, fields, occurrence="f")`** — `tshark -n -C <profile> -r <capture> -Y "<dfilter>" -T fields -E header=y -E occurrence=<f|l|a> -E aggregator=";" -E quote=d -E escape=y -e <f1> …`; parse as CSV; cap rows/bytes in the parent (`-c` counts packets read, not matches).
5. **`extract_json(capture, dfilter, protocols=None)`** — `tshark -n -C <profile> -r <capture> -Y "<dfilter>" -T json --no-duplicate-keys --json-compact [-j|-J "<protos>"]`; parse strictly, normalize fields to lists; refuse above a size threshold.
6. **`stats(capture, specs)`** — `tshark -n -q -C <profile> -r <capture> -z <spec> …`; each spec embeds its filter; parse only stable outputs (`io,stat`, `conv,*`, `endpoints,*`).
7. **`follow_stream` / `export_objects`** — `tshark -n -q -r <capture> -z "follow,<proto>,<mode>,<spec>"` (candidates via `-z conv,tcp`; never a display filter); `tshark -n -q -r <capture> --export-objects <proto>,<destdir>` (fresh sandbox dir, never execute results, record hashes).
8. **`with_decryption(capture, keylog)`** — prefer `editcap --inject-secrets tls,<keylog> <capture> <tmp>/dsb.pcapng` (original untouched) or `-o tls.keylog_file:<abs path>`; verify `http`/`http2`/`http3` fields; treat keylog/DSB as secrets.
9. **`transform(capture, op)`** — `editcap -A/-B`, `-r … <ranges>`, `-c`, `-i`, `-s`, `-F`, `-d/-D/-w`, `-S 0`; `mergecap -w`; `reordercap -n`; write a new temp path, verify with `capinfos`; `editcap` cannot filter by display filter.
10. **Guardrails** — allowlist filters/fields, reject shell metacharacters, cap runtime/output, sandbox with pinned patched Wireshark, redact secrets (`-z credentials`, key logs, `--process-info=full`), return structured errors with exit code, stderr, argv, version. For `sharkd`, use console mode only (newline-delimited JSON-RPC 2.0, per-request timeouts, tolerate non-JSON noise, restart on crash); never expose a socket.

## 7. Sources

**Official Wireshark (retrieved 2026-12-18; docs are 5.0.1):**

- Home/download (stable 5.0.1, old stable 4.6.11): https://www.wireshark.org/
- Release notes: [index](https://www.wireshark.org/docs/relnotes/) · [5.0.0](https://www.wireshark.org/docs/relnotes/wireshark-5.0.0.html) · [4.6.0](https://www.wireshark.org/docs/relnotes/wireshark-4.6.0.html) · [4.6.9](https://www.wireshark.org/docs/relnotes/wireshark-4.6.9.html)
- Man pages: [tshark(1)](https://www.wireshark.org/docs/man-pages/tshark.html) · [dumpcap(1)](https://www.wireshark.org/docs/man-pages/dumpcap.html) · [editcap(1)](https://www.wireshark.org/docs/man-pages/editcap.html) · [mergecap(1)](https://www.wireshark.org/docs/man-pages/mergecap.html) · [capinfos(1)](https://www.wireshark.org/docs/man-pages/capinfos.html) · [text2pcap(1)](https://www.wireshark.org/docs/man-pages/text2pcap.html) · [reordercap(1)](https://www.wireshark.org/docs/man-pages/reordercap.html) · [randpkt(1)](https://www.wireshark.org/docs/man-pages/randpkt.html) · [dftest(1)](https://www.wireshark.org/docs/man-pages/dftest.html) · [sharkd(1)](https://www.wireshark.org/docs/man-pages/sharkd.html) · [extcap(4)](https://www.wireshark.org/docs/man-pages/extcap.html) · [wireshark(1)](https://www.wireshark.org/docs/man-pages/wireshark.html) · [wireshark-filter(4)](https://www.wireshark.org/docs/man-pages/wireshark-filter.html) · [4.6.4 notes](https://www.wireshark.org/docs/relnotes/wireshark-4.6.4.html)
- WSUG §6.4 Building Display Filter Expressions: https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html
- WSDG §8.2 Extcap: https://www.wireshark.org/docs/wsdg_html_chunked/ChCaptureExtcap.html
- Lua API §13.2 GUI Support: https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Gui.html
- Display Filter Reference: https://www.wireshark.org/docs/dfref/ (Expert Info https://www.wireshark.org/docs/dfref/_/_ws.expert.html; HTTP/2 https://www.wireshark.org/docs/dfref/h/http2.html)

**Official wiki / sibling project / upstream:**

- TLS (key log, DSB, preferences): https://wiki.wireshark.org/TLS
- sharkd JSON-RPC request syntax (current examples): https://wiki.wireshark.org/sharkd-JSON-RPC-Request-Syntax
- Development/sharkd (older overview; legacy `{"req":…}` syntax and caveats): https://wiki.wireshark.org/Development/sharkd
- Stratoshark 1.0.1: https://stratoshark.org/
- pcap-filter(7) (libpcap, 2026-09-16): https://man7.org/linux/man-pages/man7/pcap-filter.7.html

**Community (not authoritative):** tshark.dev — https://tshark.dev/ (some pages are AI-generated and contain wrong flags, e.g. `editcap -Y`, which does not exist); exact flags above come only from official man pages.

**Uncertainties:** whether `sharkd.exe` ships in the installed package (5.0.1 man page documents it; older wiki says build from source—check `sharkd -v`); 5.0-only options on 4.6.x; whether `--global-profile` works standalone (prefer `WIRESHARK_CONFIG_DIR`).

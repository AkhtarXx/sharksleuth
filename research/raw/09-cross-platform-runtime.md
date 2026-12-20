# Cross-Platform Runtime for an Agentic Wireshark Application

**Research note 09 — 2026-12-18.** Scope: binaries, capture privileges, remote/WSL/container capture, CLI vs GUI, formats and pipes, deployment/privacy, runtime architecture, self-tests.

**Verification:** Checked against official Wireshark 5.0.1 manuals and release notes plus Npcap, Homebrew, Docker, and Microsoft docs on 2026-12-18; commands were not executed locally (no Wireshark/Npcap in this workspace), so exact output varies. Current stable is **5.0.1** (2026-12-16), old stable **4.6.11**; 4.4 ended at 4.4.20.

## Platform matrix

| Surface | Install / discovery | Capture rights | Live capture / caveat |
|---|---|---|---|
| **Windows** | `%ProgramFiles%\Wireshark\{tshark,dumpcap,Wireshark}.exe` | Npcap service `npcap`; standard-user capture if `/admin_only=no`; `NpcapHelper.exe` UAC if `yes` | Native; `/S` skips Npcap; WinPcap unsupported since 4.6 |
| **Linux** | `apt install tshark` (`wireshark-common`); `dnf install wireshark-cli`; `/usr/bin/*` | `wireshark` group + `cap_net_raw,cap_net_admin` on `dumpcap`; Debian debconf defaults to No | Native; distro lag (Ubuntu 24.04 = 4.2.2); Flatpak cannot capture |
| **macOS** | `/Applications/Wireshark.app/Contents/MacOS/*`; Homebrew `/opt/homebrew/bin` or `/usr/local/bin` | `ChmodBPF` + `access_bpf` on `/dev/bpf*` | Native; CLI formula needs `wireshark-chmodbpf`; cask `wireshark-app` installs ChmodBPF too |
| **WSL2** | Linux tools inside distro; `/mnt/c/Program Files/Wireshark/tshark.exe` callable | Linux group/caps inside WSL | WSL interfaces only; capture Windows host traffic on Windows; use `wslpath -w` |
| **Linux container** | Distro packages or pinned image | `--network host --cap-add=NET_RAW --cap-add=NET_ADMIN`; default Docker lacks `NET_ADMIN` | Linux hosts only; avoid `--privileged` |
| **Docker Desktop** | Container image | Host networking is layer-4 only, with no host interfaces | Cannot capture physical host NICs; capture natively and mount the file |
| **Remote sensor** | Remote `dumpcap`; local `ssh` or `sshdump` | Key-only SSH; remote capture rights only | Over SSH; `sshdump` interface is `sshdump`, not `ssh://`; rpcap is legacy |

## 1. Discovery, versions, and 4.x/5.0 compatibility

Discover: explicit config → `PATH`/`shutil.which` → platform defaults. Check `%ProgramFiles%` on Windows even when `tshark` is off `PATH`; on macOS check the app bundle and both Homebrew prefixes; do not copy binaries out of the bundle. Windows also offers an official PortableApps build (path varies; live capture needs Npcap). Invoke absolute paths; `tshark -G folders` reports config/data directories.

Parse `tshark -v` and `dumpcap -v` (e.g., `TShark (Wireshark) 5.0.1`); ensure both come from the same installation. Feature-detect: `tshark -G fields`; `tshark -G fields,http.host` (4.4.2+); `tshark -T json --json-compact` (5.0+); `tshark --compress` with no value (4.4+).

Compatibility changes affecting automation:

- **4.0:** 32-bit Windows dropped; stricter display-filter syntax (whitespace-only set separators error, `~=` deprecated for `!==`, PCRE2); `ip.flags` semantics changed; `editcap`/`mergecap` swapped `-v`/`-V`.
- **4.4:** `--compress` (gzip/LZ4) and extension inference; custom field expressions in `tshark -e`; dumpcap `-F` and `-Q`; 2 TB ring limit; pcap nanosecond timestamps when supported. 4.4.0 ignored extcap CLI options (fixed 4.4.1); bare `-G` deprecated.
- **4.6:** WinPcap removed; universal macOS installers; `--compress` works on live captures; JSON absolute times are ISO 8601 UTC, and `-T fields`/PDML/custom-column absolute times moved to ISO 8601; bare `-G` removed, prefix form `-G fields,<prefix>`. Parse `frame.time_epoch`.
- **5.0:** `--json-compact`; Zstandard output; `--process-info` (GUI captures it by default with PID/name; CLI opt-in); dumpcap `TCP@host:port` removed; sharkd TCP is loopback-only and Unix sockets are supported; minimum Windows is 10 21H2/Server 2022.
- **5.0.1:** fixes numerous 5.0.0 dissector/UI vulnerabilities and a macOS `sshdump` regression (97% CPU, no data). Pin 5.0.1 or 4.6.11.

## 2. Capture privileges and least privilege

**Windows.** Live capture needs Npcap loaded: check `sc query npcap` (“Npcap Packet Driver (NPCAP)”) and, if stopped, run `net start npcap` elevated. Default `/admin_only=no` lets any local user capture. With `/admin_only=yes` (Npcap’s recommendation), only SYSTEM/Administrators get device access and `NpcapHelper.exe` raises UAC per opening process. That breaks unattended capture; use a privileged broker, not an elevated agent. Npcap is a kernel driver: capture access is a security boundary.

**Linux.** TShark/Wireshark spawn `dumpcap`; only `dumpcap` is privileged, keeping dissectors unprivileged. On Debian/Ubuntu run `sudo dpkg-reconfigure wireshark-common`, answer **Yes** to non-superuser capture (default No), then `sudo usermod -aG wireshark "$USER"` and start a fresh login (or `newgrp wireshark` to test). Fedora/RHEL `wireshark-cli` and Arch ship group and capabilities; still add the user. Verify:

```bash
id -nG
ls -l /usr/bin/dumpcap
getcap /usr/bin/dumpcap   # expect cap_net_admin,cap_net_raw=eip or =ep
dumpcap -D
```

Manual repair: `sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap` after setting group ownership/executability. Copies, backups, upgrades, or `setcap -r` can strip xattrs (`rpm -V wireshark-cli`). Never use `sudo tshark` or setuid `tshark`. Stock SELinux/AppArmor usually permits packaged `dumpcap`; on denials check `ausearch -m AVC`/kernel logs and fix policy, not disable MAC.

**macOS.** `/dev/bpf*` access is permission-based. The official DMG includes `Install ChmodBPF.pkg`; Homebrew’s `wireshark-app` cask installs it and the path package. The installer adds the installing user to `access_bpf`; launch daemon `org.wireshark.ChmodBPF` assigns `/dev/bpf*` to that group. Logout may be needed, and Homebrew’s `wireshark-chmodbpf` cask requires a reboot. Formula-only installs need that cask. `sudo tshark` is diagnostic only.

**Containers.** Linux containers need `--network host --cap-add=NET_RAW --cap-add=NET_ADMIN` (default Docker lacks `NET_ADMIN`). Image file caps fail if the runtime drops bounding caps or sets `no_new_privs`; never use `--privileged` merely for capture. Docker Desktop runs containers in a VM; its layer-4 host networking cannot see host interfaces, so capture physical NICs natively.

**Why tshark fails while dumpcap works.** `Couldn't run dumpcap in child process: Permission denied` means the user cannot execute `dumpcap` (group not effective or restrictive mode). `You do not have permission to capture on device` means `dumpcap` ran without capabilities, or the container lacks them. Capabilities on `tshark` do not fix the first case. `dumpcap -D` lists interfaces without proving capture rights—test a real capture. Fallback: `dumpcap -w - | tshark -r -`.

## 3. Remote capture, WSL, and containers

**Direct SSH pipeline (preferred).** Use key-only SSH (`BatchMode=yes`), no TTY, and exclude SSH traffic:

```bash
ssh sensor@host "dumpcap -i eth0 -q -w - -f 'not tcp port 22'" \
  | tshark -r - -n -Y "dns" -T fields -e frame.time_epoch -e dns.qry.name
```

Dumpcap writes pcapng to stdout; SSH transports bytes cleanly. `tcpdump` fallback: `ssh sensor@host "tcpdump -i eth0 -U -s 0 -w - 'not tcp port 22'" | tshark -r -` (`-U` avoids buffering; output is pcap; `-i any` yields Linux cooked capture). Remote sudo must be non-interactive and narrow; prefer remote `dumpcap` group/caps.

**sshdump extcap.** The interface is `sshdump` (seen in `tshark -D`), not `ssh://`. Configure via `extcap.sshdump.*` preferences (remote command: `dumpcap` or `tcpdump`; default tcpdump). Use key files/agent; sshdump warns passwords are stored in plaintext. For headless agents, direct SSH is easier to audit and restrict via forced commands.

**rpcap.** `tshark -i rpcap://host:port/iface` (plus `-A user:pass`) works only if libpcap was built with remote support, which many Unix distro builds disable. `rpcapd` is separate; plain rpcap is unencrypted, while `rpcaps://`/`rpcapd -S` depends on TLS build support. Avoid exposing rpcapd; prefer SSH.

**Ring buffers and data minimization.** For long remote captures, run `dumpcap -i eth0 -b filesize:102400 -b files:10 -w /var/tmp/cap.pcapng` and pull completed files. Streaming loses only in-flight packets on disconnect; ring buffers survive disconnects and bound disk use, but delay access. Prefer running `tshark -r` on the sensor and returning fields instead of raw packets. 5.0 removed dumpcap `TCP@host:port`; use `socat`/`ncat` into a FIFO/named pipe if unavoidable.

**WSL2.** The distro has its own interfaces (NAT default; Windows 11 22H2+ mirrored mode mirrors host interfaces, but do not assume equivalent capture). Capture Windows traffic with Windows tools; capture WSL traffic inside WSL or on the Windows virtual adapter (`vEthernet (WSL...)`). Calling `tshark.exe` from WSL requires Windows paths (`wslpath -w`).

**Containers.** Use an unprivileged, read-only container for offline analysis. Live capture only on Linux hosts with host networking and the two capabilities; Windows/macOS capture natively and deliver files/pipes.

## 4. CLI vs GUI, formats, pipes, and shell hazards

**TShark is the primary automation surface** (deterministic, headless):

```bash
tshark -n -r cap.pcapng -Y 'http.request' -T fields -E header=y -E separator=, \
  -e frame.number -e frame.time_epoch -e http.host -e http.request.uri
tshark -n -r cap.pcapng -q -z follow,tcp,raw,0
tshark -n -r cap.pcapng -q --export-objects http,/sandbox/export
```

`-q` suppresses packet lines; pre-create an isolated export directory; objects are untrusted. `-n` disables resolution (speed and privacy). `-T ek` gives newline-delimited JSON; `-T json --json-compact` (5.0+) reduces size. `-2` needs seekable input; it fails on live captures, pipes, FIFOs, and `-r -`.

**GUI and sharkd.** `wireshark -r file.pcapng -Y "http"` opens a filtered capture for deep dives; `wireshark -k -i -` reads a pipe, while Wireshark `-r` cannot read stdin/named pipes. The GUI needs a desktop; never use it on headless hosts, and prefer explicit handoff over GUI automation. `sharkd` provides JSON-RPC (console or Unix/loopback sockets), but its manual warns unfiltered access can cause information disclosure or arbitrary command execution; keep it optional and isolated. Stratoshark is a separate system-call/log tool, not a packet-capture runtime.

**Formats and large files.** TShark/dumpcap default to **pcapng** (multiple interfaces, per-interface timestamp resolution, comments, secret blocks). Classic `pcap` has one link type and microsecond (or nanosecond) resolution; multi-interface capture forces pcapng; `-F pcap` is legacy-only. Reading auto-detects gzip, Zstandard, and LZ4; writing supports `--compress` gzip/LZ4 (4.4; live in 4.6) and zstd (5.0), or infers from extension. Large captures: `dumpcap -b filesize:<kB> -b files:<count>`, `-a duration:`/`-a packets:`, or `editcap -c`, `-A`/`-B`, `-s`; inspect with `capinfos -TmQ`. TShark display filters are ignored when capturing and saving (`-w`); use `-f` at capture time or filter offline (`-Y ... -w out.pcapng` drops nonmatching packets, not payload).

**Pipes and Windows.** `dumpcap -w -`/`tshark -w -` emit binary capture bytes; `tshark -r -`/`-i -` read pcap/pcapng from stdin for formats not needing backward seeks. `-i` also accepts a FIFO or Windows `\\.\pipe\<name>` (pcap/pcapng only; pcapng must match host endianness). Named pipes need a writer, block without a reader, and restart headers per consumer. Files are simpler, auditable, crash-tolerant, and ring-buffered; prefer files for long captures, pipes for low latency. Never use Windows PowerShell 5.1 native `|` for binary pcap (it decodes stdout as text); use `subprocess` byte pipes (`shell=False`) or dumpcap files. Windows console dissection output can be UTF-16LE while piped/other output is UTF-8; read bytes and decode explicitly.

**Arguments and paths.** Use argv arrays, never interpolated shell strings; a filter is one argv element. Prefer forward slashes in preferences (`-o tls.keylog_file:C:/keys/tls.log`). Set an isolated `WIRESHARK_CONFIG_DIR` per job so user preferences, plugins, or profiles cannot alter results (`-C` and `--global-profile` on 4.4+ are alternatives).

## 5. Deployment, privacy, and recommended architecture

**Recommended: privileged capture broker + unprivileged analysis workers.** Options: **local desktop app** (GUI + CLI, simplest for one user), **local broker service** (least privilege), **container** (portable offline analysis; Linux-only live capture), or **remote sensor**. In the recommended split, the agent/planner runs as a normal user with no capture rights. A local or remote **capture broker** owns the only privilege: it lists allowlisted interfaces and starts/stops `dumpcap` with validated arguments (interface, filter, snaplen, duration, ring limits, spool) into a protected spool. Linux uses a dedicated account with dumpcap’s file capabilities/group; macOS uses `access_bpf`; Windows uses the interactive user when Npcap permits, or a narrowly scoped service when admin-only. Remote brokers expose one forced SSH command, not a shell. The broker never dissects.

Unprivileged **analysis workers** run `tshark` on immutable copies in isolated config dirs with time/memory/output limits and no network, returning fields/JSON; raw pcaps and objects stay local. GUI handoff opens `wireshark -r` only on an interactive desktop. Pin 5.0.1 or 4.6.11, track advisories, and feature-detect distro builds.

**Privacy and confidentiality.** Captures may hold credentials, PII, and payloads; decrypted captures, exported objects, keylogs, and pcapng secret blocks are worse. Default to local processing, explicit consent, short retention, restrictive ACLs, and encryption at rest. Minimize data: capture filters, small snaplen for metadata, and field extraction instead of raw pcaps to an LLM. Wireshark/tshark have no built-in payload redaction; `-Y ... -w` drops packets, not bytes inside kept packets. 5.0 GUI captures record PID/name by default; `--process-info=full` adds executable paths, command lines, parent, and user. Before sharing, strip with `editcap --discard-process-info` (5.0+), `--discard-all-secrets`, and `--discard-name-resolution` when available. `editcap --inject-secrets tls,keys.txt` embeds secrets in pcapng—never on shared files.

Client apps write TLS keylogs via `SSLKEYLOGFILE`; tshark does not consume that variable—pass `-o tls.keylog_file:<path>` explicitly. Treat keylogs as owner-only secrets (`0600` or an NTFS ACL for the agent account), read them only on explicit request, and never scan home directories.

## 6. Self-test checklist

1. **Discovery/version:** resolve absolute paths for `tshark`, `dumpcap`, `capinfos`, `editcap`; compare `-v` outputs; reject mismatched bundles or unpatched 5.0.0/unsupported 4.4.
2. **Isolated configuration:** run with a fresh `WIRESHARK_CONFIG_DIR`; confirm `tshark -G folders` points there and `tshark -G fields` succeeds.
3. **Offline smoke:** `capinfos -TmQ sample.pcapng`, then `tshark -n -r sample.pcapng -c 5 -T fields -e frame.number -e frame.time_epoch -e frame.len`; assert exit 0 and numeric rows.
4. **Interfaces:** `dumpcap -D`; confirm expected physical interfaces and extcaps (such as `sshdump`); record names, not volatile indices.
5. **Capture self-test:** generate traffic on `<iface>` while running `dumpcap -i <iface> -a duration:3 -w <spool>/smoke.pcapng`; assert exit 0 and `capinfos -c` reports packets. On failure inspect `id -nG`, `getcap`, Npcap service/admin-only state, `/dev/bpf*` ownership, or container capabilities—never auto-elevate.
6. **Stream smoke (POSIX):** `dumpcap -i <iface> -a duration:2 -w - | tshark -r - -c 1 -T fields -e frame.number`; on Windows exercise the same path through a byte-oriented subprocess pipe.
7. **Feature probes:** test `tshark --compress`, `tshark -T json --json-compact`, and `editcap --discard-process-info`; record availability and select fallbacks.
8. **Privacy preflight:** verify spool permissions/encryption/retention, keylogs are opt-in, and share/export strips secrets, name resolution, and process info.

## Sources

- Wireshark 5.0.1 manuals: [tshark](https://www.wireshark.org/docs/man-pages/tshark.html), [dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html), [wireshark](https://www.wireshark.org/docs/man-pages/wireshark.html), [sshdump](https://www.wireshark.org/docs/man-pages/sshdump.html), [sharkd](https://www.wireshark.org/docs/man-pages/sharkd.html), [editcap](https://www.wireshark.org/docs/man-pages/editcap.html), [capinfos](https://www.wireshark.org/docs/man-pages/capinfos.html)
- Wireshark User’s Guide: [Windows install](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html), [macOS install](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html), [capture options](https://www.wireshark.org/docs/wsug_html_chunked/ChCapCaptureOptions.html), [capture files](https://www.wireshark.org/docs/wsug_html_chunked/ChCapCaptureFiles.html), [timestamps](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTimestamps.html)
- Wireshark Wiki: [CapturePrivileges](https://wiki.wireshark.org/CaptureSetup/CapturePrivileges), [Pipes](https://wiki.wireshark.org/CaptureSetup/Pipes), [Security](https://wiki.wireshark.org/Security), [TLS](https://wiki.wireshark.org/TLS); [Debian README.Debian](https://gitlab.com/wireshark/wireshark/-/raw/master/packaging/debian/README.Debian)
- Release notes: [4.0.0](https://www.wireshark.org/docs/relnotes/wireshark-4.0.0.html), [4.4.0](https://www.wireshark.org/docs/relnotes/wireshark-4.4.0.html), [4.6.0](https://www.wireshark.org/docs/relnotes/wireshark-4.6.0.html), [5.0.0](https://www.wireshark.org/docs/relnotes/wireshark-5.0.0.html), [5.0.1](https://www.wireshark.org/docs/relnotes/wireshark-5.0.1.html); [Security advisories](https://www.wireshark.org/security/)
- Platform docs: [Npcap Users’ Guide](https://npcap.com/guide/npcap-users-guide.html), [Homebrew wireshark](https://formulae.brew.sh/formula/wireshark), [wireshark-app](https://formulae.brew.sh/cask/wireshark-app), [wireshark-chmodbpf](https://formulae.brew.sh/cask/wireshark-chmodbpf), [Ubuntu noble tshark](https://packages.ubuntu.com/noble/tshark), [WSDG binary packaging](https://www.wireshark.org/docs/wsdg_html_chunked/ChSrcBinary), [rpcapd](https://www.tcpdump.org/manpages/rpcapd.8.html), [Docker host networking](https://docs.docker.com/engine/network/drivers/host/), [WSL networking](https://learn.microsoft.com/en-us/windows/wsl/networking)

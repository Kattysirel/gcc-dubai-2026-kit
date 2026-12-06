# Traffic monitoring & live flag-exfiltration detection for Attack-Defense CTFs

Scope: tooling comparison (Tulip, Caronte, Shovel, Packmate, flower, ctf_proxy, firegex, pkappa2, pajero, Suricata/Zeek), recommendations for a small team with one monitoring laptop, pcap transport from vulnbox → laptop, live flag-exfil detection, inline protections, and TLS. Target event: GCC Cybersecurity Dubai 2026 (~20 teams, Docker vulnboxes, ~5 services).

Note on maintenance dates: direct GitHub API access was blocked from the sandbox, so "last commit date" could not be confirmed numerically. Maintenance status below is inferred from commit counts, release notes, README freshness, and 2025/2026 talk references. Flagged explicitly where a tool looks stale.

---

## Q1. Per-tool comparison (what/architecture/ingest/flags/filtering/reconstruction/exploit-gen/docker/status/limits)

### Takeaway
For a small team the practical field in 2026 splits into (a) **passive flow analyzers** — Tulip and Shovel are the current, actively maintained, Suricata-integrated choices; pkappa2 and Packmate are strong actively-maintained alternatives; Caronte and flower are feature-rich but effectively stale/legacy — and (b) **inline protections** — firegex (full-featured, active) and ctf_proxy (simpler). Only flower and Caronte advertise true "generate exploit code from a flow"; Tulip generates Python snippets; pkappa2/Shovel focus on search/tagging.

### Cited Findings — passive analyzers

**Tulip** (`OpenAttackDefenseTools/tulip`, GPL-3.0, ~527 commits; built by Team Europe for the first ICSC):
- Flow analyzer for A/D CTFs; "lets players find traffic related to their service and automatically generates Python snippets to replicate attacks" — [GitHub](https://github.com/OpenAttackDefenseTools/tulip); [ctftime search](https://ctftime.org).
- Runs on a **separate box**: traffic captured on the vulnbox with a rotating sniffer, copied (rsync / pcap-over-ip with BPF) into a shared bind mount (`TRAFFIC_DIR_HOST`); ingestor is **gopacket-based** and uses **inotify** to detect new pcaps + Suricata logs (no cron) — [GitHub](https://github.com/OpenAttackDefenseTools/tulip).
- **Suricata integration** via separate `docker-compose-suricata.yml`; Tulip reads `eve.json` directly, highlights matched sessions, and surfaces each rule's `metadata` tag in its filters (e.g. a path-traversal rule auto-adds a `path_traversal` tag) — [GitHub](https://github.com/OpenAttackDefenseTools/tulip).
- Services (IP/port/name) defined in `services/api/configurations.py`; "vastly improved filter and tagging system"; HTTP decode pass for compressed data; experimental cookie-based HTTP-session linking (off by default) — [GitHub](https://github.com/OpenAttackDefenseTools/tulip).
- Stack: docker-compose (`up -d --build`), TypeScript/React/Tailwind frontend. Used by SRLabs at DEF CON CTF finals 2025 ("tulip, a popular open-source tool built specifically for A/D competitions") — [srlabs.de](https://srlabs.de/blog/competing-at-the-def-con-ctf-finals-2025).
- Limitations: README warns the instance holds stolen flags → keep on VPN/internal net or behind auth; editing Suricata rules requires clearing old logs + restarting containers, tags may persist if only the DB restarts — [GitHub](https://github.com/OpenAttackDefenseTools/tulip).

**Shovel** (current home `FCSC-FR/shovel`, GPL-2.0, ~342 commits; older `ANSSI-FR/shovel`; forks `UlisseLab`, `XeR`, `aiooss-anssi`):
- Web interface over **Suricata EVE** output; Suricata (with Eve-SQL + Payloads-SQL plugins) writes to a SQL DB, webapp reads it; config in `.env`, rules in `suricata/rules/suricata.rules` — [GitHub](https://github.com/FCSC-FR/shovel).
- Developed "for the last 4 years to help TeamFrance"; presented at **SSTIC 2026** (Ambre Iooss, Synacktiv) — argues flow-tracking is hard to implement correctly, so **leaning on Suricata is more robust** than hand-rolled reassembly — [SSTIC 2026 slides](https://www.synacktiv.com/sites/default/files/2026-07/sstic2026-slides-shovel_utiliser_suricata_pour_mieux_se_dfendre_en_ctf-iooss.pdf).
- Three ingest modes: **A pcap replay** (slow, rootless; restart reloads all pcaps), **B capture interface** (fast, needs root; mirror via OpenSSH tunnel), **C PCAP-over-IP** (fast, needs root; multiple clients via pcap-broker) — toggled by (un)commenting lines in `docker-compose.yml` — [GitHub](https://github.com/FCSC-FR/shovel).
- Flow reconstruction + protocol dissection from Suricata (HTTP2, Modbus, WebSocket, SMB, DNS). **Payload fuzzy-hashes computed at ingest** for flow-similarity comparison (JS frontend). Tags defined with Suricata rules supporting **regex, libmagic, HTTP-header matching, and custom Lua**; flag format set in rules file; reload rules with `pkill -USR2 suricata` — [GitHub](https://github.com/FCSC-FR/shovel); [ctftime search](https://ctftime.org).
- Ships 2 Grafana dashboards (CTF play + Suricata stats); supports read-only "immutable mode" for post-event analysis — [GitHub](https://github.com/FCSC-FR/shovel).
- Explicitly aimed at "FAUSTCTF, ENOWARS or ECSC" — [ctftime search](https://ctftime.org).
- Limitations: stopping Suricata halts capture; restarting reloads all pcaps (adds delay); back up `output_suricata/pcaps/`. TLS not discussed in README.

**pkappa2** (`spq/pkappa2`, Apache-2.0, ~1,200 commits — most active of the pure analyzers; needs Go 1.26+):
- Ingests pcaps, reconstructs TCP/UDP streams, searches with a query language — [GitHub](https://github.com/spq/pkappa2).
- Ingest: HTTP POST to `/upload/<filename>`, watched folder, or **PCAP-over-IP from pcap-broker** — [GitHub](https://github.com/spq/pkappa2).
- **Query language**: filters joined with AND/OR/**THEN** (THEN = ordered-within-one-stream); `cdata`/`sdata` regex on client/server data; **`flag_in` / `flag_out` tags** store these patterns; saved queries become named services (`service:Name`) — [GitHub](https://github.com/spq/pkappa2).
- **Converters** (executable scripts exchanging JSON over stdin/stdout) decode HTTP, HTTP/2, WebSocket, DNS, gRPC, **TLS**; custom converters can be written per-challenge and attached to a tag to make output searchable — [GitHub](https://github.com/spq/pkappa2).
- Go backend + yarn frontend; docker-compose supported. No explicit limitations section.

**Packmate** (active fork `sigmaparticipant1/packmate`, MIT, ~1,029 commits, pushed Nov 2026; README in Russian; original is a GitLab project):
- Captures **live traffic** and processes pcap files; handles text + binary services, multiple services on different ports — [GitHub](https://github.com/sigmaparticipant1/packmate).
- Pattern matching with color highlight for substrings, regex, and **binary substrings**; auto-hide streams with unwanted content; favourites; concatenates adjacent packets; hotkey navigation; copy in chosen format — [GitHub](https://github.com/sigmaparticipant1/packmate).
- **Decoding**: auto URL-decode, on-the-fly GZIP (HTTP) and WebSocket decompression, and **TLS decryption via an RSA private key** — [GitHub](https://github.com/sigmaparticipant1/packmate).
- Gradle build, Docker files, frontend as git submodule; `docker compose up --build -d`, UI on :65000, DB on :65001 (localhost-only). Does not document flag-specific in/out tags beyond generic regex.

**Caronte** (`eciavatta/caronte`, GPL-3.0, ~187 commits, 655 stars):
- Reassembles TCP connections from pcaps, scans each for user-defined patterns — [GitHub](https://github.com/eciavatta/caronte); [kalilinuxtutorials](https://kalilinuxtutorials.com/caronte).
- Go backend (REST), React frontend, **MongoDB (no auth by default → don't expose)**, **Hyperscan** for matching — [GitHub](https://github.com/eciavatta/caronte).
- Pcaps loaded via `curl` (local/remote) or GUI; `flag_regex` config (from rules page); rules highlight regex matches (UTF-8/Unicode) — [GitHub](https://github.com/eciavatta/caronte).
- Service labeled by port with per-service color; filter by address/port/size/time/duration/matched-rules; IPv4+IPv6, CIDR ranges — [GitHub](https://github.com/eciavatta/caronte).
- HTTP auto-reconstruct + gzip/deflate decompress; **export HTTP request as curl / fetch / Python `requests`**; hex/base64/JSON-tree/HTML views — [GitHub](https://github.com/eciavatta/caronte).
- Flag-in/flag-out: not a first-class feature; timeline `matched_rules` metric "can show the relationship between flag-in and flag-out events" — [GitHub](https://github.com/eciavatta/caronte).
- **Maintenance concern**: Docker Hub image "Updated almost 5 years ago"; low commit count; an IEEE CSR 2023 paper studied attacks against Caronte itself — [Docker Hub](https://hub.docker.com/r/eciavatta/caronte); [kalilinuxtutorials](https://kalilinuxtutorials.com/caronte). Treat as **legacy/largely unmaintained in 2026**.

**flower** (`secgroup/flower`, GPL-3.0, ~78 commits; built by Ca' Foscari for CyberChallenge 2018 "in under ten days"):
- TCP flow list you navigate/filter/inspect; React frontend + Python services + MongoDB; `importer.py` loads pcaps — [GitHub](https://github.com/secgroup/flower).
- Flag pattern via `REACT_APP_FLAG_REGEX`; flows with flags highlighted red; filter by service/time/regex; colored hexdump; vim-style j/k nav — [GitHub](https://github.com/secgroup/flower).
- **Exploit gen**: export flows as Python GET/POST request code and as **pwntools** code — [GitHub](https://github.com/secgroup/flower).
- Limitations: "no security measures beyond the firewall" (anyone reaching the DB steals flags); **pynids install is difficult / pip version outdated** — [GitHub](https://github.com/secgroup/flower). Treat as **legacy**.

**pajero** (`posgnu/pajero`, Rust, GPL-3.0, last push Oct 2021): offline packet analyzer for DEF CON dumps; collects attack payloads to `./static/packets/flag/`; needs team/service config + libpcap — [GitHub](https://github.com/posgnu/pajero); [awesome.ecosyste.ms](https://awesome.ecosyste.ms/projects/github.com%2Fposgnu%2Fpajero). **Stale**, DEF CON-dump oriented, not for live play.

### Cited Findings — inline protections

**firegex** (`Pwnzer0tt1/firegex`, AGPL-3.0, ~611 commits — active):
- Firewall/IPS that sits in front of vulnerable services; FastAPI backend, C++/Rust datapaths, React UI, Python filter lib on PyPI (`firegex`) — [GitHub](https://github.com/Pwnzer0tt1/firegex).
- **NFQUEUE mode** (per-packet) and **proxy mode** (per-connection, faster) that can **terminate TLS and QUIC** and preserve client IP; covers TCP/UDP/TLS/QUIC and HTTP/1.1/2/3 — filters see all HTTP versions as HTTP/1.1 — [GitHub](https://github.com/Pwnzer0tt1/firegex).
- Regex via **Hyperscan/Vectorscan** with a real-engine tester; Python filters get parsed HTTP/streams/gRPC; separate nftables allow/drop/reject rules — [GitHub](https://github.com/Pwnzer0tt1/firegex).
- **Availability-first**: "built to never be the reason a service is down"; **filters fail open**, edits apply without dropping connections, instant revert; Docker image provided; chroot standalone mode — [GitHub](https://github.com/Pwnzer0tt1/firegex).

**ctf_proxy** (`ByteLeMani/ctf_proxy`, AGPL-3.0, ~56 commits; CyberChallenge-oriented):
- Per-service proxy + Python filters blocking/modifying TCP/HTTP; **NGINX failover bypass** keeps service reachable if the proxy dies — [GitHub](https://github.com/ByteLeMani/ctf_proxy).
- Filters receive Stream objects (TCPStream/HTTPStream) exposing previous messages → **stateful** filtering; optional MongoDB via DBManager; filters **hot-reload**, import failure keeps previous version, runtime error → packet passes (fail-open); blocked attacks tagged with a keyword for easy pcap grep — [GitHub](https://github.com/ByteLeMani/ctf_proxy).
- TLS: per-service cert/key + optional client-cert auth. Limitations: DoS mode "may not work properly" with SSL; NGINX needs all services up at boot (restart loops); start proxy before services — [GitHub](https://github.com/ByteLeMani/ctf_proxy).

### Inferences
- **Actively maintained in 2026**: Tulip, Shovel (FCSC-FR), pkappa2, Packmate (sigmaparticipant1 fork), firegex, ctf_proxy. **Legacy/stale**: Caronte, flower, pajero — avoid as primary tooling.
- Only flower (pwntools), Caronte (requests/curl/fetch) and Tulip (python snippets) truly turn a flow into runnable exploit code. pkappa2/Shovel/Packmate are search/tag-first — you copy the raw request and build the exploit yourself.
- A Claude Code plugin `umbra2728/ad-ctf-toolkit` (pushed May 2026) bundles Packmate + firegex MCP servers for A/D — evidence both are current go-to choices — [GitHub API search result](https://github.com/umbra2728/ad-ctf-toolkit).

### Gaps
- Exact last-commit dates / release tags unverifiable (GitHub API blocked in sandbox). Commit counts and talk references are the proxy signal used.
- Resource/RAM/CPU footprints are not documented in any README; must be measured on the actual laptop.

---

## Q2. Recommendation for a small team; Tulip vs Caronte vs Shovel

### Takeaway
For one monitoring laptop in 2026, run **Tulip or Shovel** as the primary passive analyzer (both Suricata-backed, docker-compose, actively maintained). Shovel is the more robust/defense-oriented choice (Suricata does the reassembly; fuzzy-hash flow similarity; Grafana); Tulip is the better attacker-workflow choice (auto Python snippets, large community, DEF CON-proven). **Avoid Caronte** (stale, unauth MongoDB). pkappa2 is a strong actively-maintained alternative if you prefer its query language and TLS converters.

### Cited Findings
- Tulip is "a popular open-source tool built specifically for A/D competitions," used by SRLabs at DEF CON finals 2025 — [srlabs.de](https://srlabs.de/blog/competing-at-the-def-con-ctf-finals-2025).
- Synacktiv/SSTIC 2026 position: hand-rolled flow tracking is hard; **Suricata-based (Shovel) is more robust** than Tulip/Flower/Caronte's own reassembly — [SSTIC 2026 slides](https://www.synacktiv.com/sites/default/files/2026-07/sstic2026-slides-shovel_utiliser_suricata_pour_mieux_se_dfendre_en_ctf-iooss.pdf).
- Shovel explicitly targets FAUSTCTF/ENOWARS/ECSC and TeamFrance has used it for 4 years — [GitHub](https://github.com/FCSC-FR/shovel); [ctftime search](https://ctftime.org).
- Caronte's default MongoDB has no auth and its image is ~5 years old — [GitHub](https://github.com/eciavatta/caronte); [Docker Hub](https://hub.docker.com/r/eciavatta/caronte).

### Inferences — tradeoffs
- **Tulip**: best when you want to weaponize rivals' attacks fast (auto Python snippet per flow); React UI is friendly for a 5-person team; Suricata is optional/add-on. Downside: rule edits need log clear + container restart.
- **Shovel**: best for defense + robustness; Suricata handles reassembly + protocol dissection + tagging (regex/libmagic/Lua); fuzzy-hash similarity clusters repeated attacks; Grafana gives at-a-glance SLA/attack view. Downside: no built-in "flow → exploit code" generator; Suricata restart reloads all pcaps.
- **Caronte**: richest single-flow UI (curl/fetch/requests export, HTML render) but unmaintained + insecure default DB → **not recommended** for a live 2026 event except as an offline curiosity.
- For a 1-laptop team, pick **one** passive tool (Tulip *or* Shovel) + **one** inline tool (firegex) and rehearse both before the event rather than running three analyzers.

### Gaps
- No single authoritative "top team recommends X" writeup found that directly ranks Tulip vs Shovel vs Caronte; recommendation synthesized from the maintenance signals + SSTIC position + DEF CON usage.

---

## Q3. Getting traffic from vulnbox → analysis laptop safely

### Takeaway
Two proven patterns: (1) **rotating tcpdump on the vulnbox + rsync the pcaps** to the laptop (simple, disk-buffered, what Tulip's docs assume); (2) **PCAP-over-IP via pcap-broker over SSH** (low-latency, near-real-time, what Shovel mode C / pkappa2 / Tulip pcap-over-ip all accept). Always exclude SSH traffic (`not port 22`) to avoid loops, cap pcap disk use, and capture on the right interface (game interface or the docker bridge).

### Cited Findings
- **pcap-broker** (fox-it) pulls capture from a remote host over SSH and re-serves it as PCAP-over-IP; its example runs tcpdump on the remote interface with a **`not port 22` BPF to avoid traffic loops** since the data is tunneled back over SSH; explicitly noted as "useful ... for example during Attack and Defend CTFs" where low latency matters — [awesome.ecosyste.ms / pcap-broker](https://awesome.ecosyste.ms/projects/github.com%2Ffox-it%2Fpcap-broker).
- PCAP-over-IP = reading a PCAP stream over a TCP socket instead of from a file, preserving timestamps/metadata — [Netresec](https://netresec.com/?b=228fddf); [Wikipedia](https://en.wikipedia.org/wiki/PCAP-over-IP).
- Classic remote capture: pipe `tcpdump -U -w - ...` over SSH to a local file; tcpdump `-G <sec>` + `-z <cmd>` rotates into compressed, time-stamped files — [activecountermeasures.com](https://www.activecountermeasures.com/?p=14437); [comparitech](https://comparitech.com/net-admin/tcpdump-capture-wireshark).
- `sshdump` (Wireshark) is a built-in extcap that runs tcpdump remotely over SSH — [man7 sshdump](https://www.man7.org/linux/man-pages/man1/sshdump.1.html).
- Tulip's own transport: rotating sniffer on vulnbox → rsync into the `TRAFFIC_DIR_HOST` bind mount; ingestor watches via inotify; pcap-over-ip with BPF also supported — [GitHub](https://github.com/OpenAttackDefenseTools/tulip).
- Shovel mode B mirrors the vulnbox interface through an OpenSSH tunnel; mode C serves PCAP-over-IP to multiple clients via pcap-broker — [GitHub](https://github.com/FCSC-FR/shovel).

### Inferences / practical guidance
- **Interface choice**: capture on the game-facing interface (often the VPN interface, `tun0`/`wg0`). For Dockerized services, the per-container veth lands on the **docker bridge** (`docker0` or a project bridge `br-xxxx`); capturing there sees intra-stack traffic. Simplest is to capture the host's game interface, which already carries all inbound attacks and flag exfil. Capture the docker bridge only if services talk to each other and you need that.
- **Avoid filling vulnbox disk**: use `tcpdump -G 300 -w /cap/%Y%m%d-%H%M%S.pcap -z gzip` (5-min rotation, compress on rotate), plus a cron/`find -mmin +N -delete` janitor, or a ring buffer `-C <MB> -W <count>`. Prefer streaming (PCAP-over-IP) so pcaps never persist on the vulnbox at all.
- **CPU overhead**: BPF-filter early (`not port 22`, restrict to service ports) to cut capture volume; gzip-on-rotate is cheap vs disk I/O. On a busy vulnbox prefer rsync-of-rotated-files (disk-buffered, survives network blips) over live stream if the laptop link is flaky.
- **Safety**: push pcaps over SSH (key-based, dedicated low-priv read account); never expose the analyzer UI or its MongoDB/SQL to the game network (Tulip/Caronte both warn the DB holds stolen flags). Keep the analyzer laptop on the team LAN/VPN only.

### Gaps
- No CTF-specific benchmark of CPU/bandwidth overhead for ~5 services at 20-team scale; must be measured. The found sources are general remote-capture docs, not A/D-specific tuning guides.

---

## Q4. Live flag-exfiltration detection (known flags vs regex; checker vs attacker; game network design)

### Takeaway
Two complementary detections: (a) **regex on the flag format** (catches any flag-shaped string leaving, cheap, Suricata/analyzer-native) and (b) **exact match of *currently-planted* flags** read from each service's own storage (far fewer false positives, proves which round's flag leaked). The hard part is that game networks **anonymize source IPs centrally**, and the checker legitimately reads flags too — so you generally **cannot** separate checker from attacker by IP; you separate by *behavior/content* and by cross-referencing your own flag IDs.

### Cited Findings
- FAUST-style game networks strip identifying info centrally: FAUST CTF uses **HAProxy + iptables TPROXY** to transparently intercept/forward all TCP/HTTP connections, and for HTTP **only a limited set of headers is allowed through** — "Ideally, all identifying information is thus removed centrally in the organizers' infrastructure" — [HAProxy user spotlight](https://cdn.haproxy.com/user-spotlight-series/preventing-traffic-fingerprinting-in-capture-the-flag-competitions).
- Because of that anonymization, teams that *could* filter by origin would "allow only checker traffic and block every other team" — which is exactly what organizers design against; subtle TCP-stack / HTTP-client differences (**fingerprinting**, e.g. **p0f**) are the only residual signal, and HTTP is easiest to fingerprint via header order/values — [HAProxy user spotlight](https://cdn.haproxy.com/user-spotlight-series/preventing-traffic-fingerprinting-in-capture-the-flag-competitions).
- Flag-format matching is the standard analyzer mechanism: Caronte/flower `flag_regex`; Shovel sets flag format in Suricata rules; pkappa2 stores `flag_in`/`flag_out` regex tags on `cdata`/`sdata` — [Caronte](https://github.com/eciavatta/caronte); [flower](https://github.com/secgroup/flower); [Shovel](https://github.com/FCSC-FR/shovel); [pkappa2](https://github.com/spq/pkappa2).
- Historical precedent for token-in-traffic search: a DTIC/DEF CON 22 study searched for tokens in captured network traffic + game-state data — [DTIC AD1027727](https://apps.dtic.mil/sti/tr/pdf/AD1027727.pdf).

### Inferences / practical design
- **flag_in vs flag_out** (pkappa2's model, generalizable): tag a flow `flag_in` when a flag appears in **client→server** data (someone planting/submitting, or the checker storing this round's flag) and `flag_out` when a flag appears in **server→client** data (a flag leaving your box — the exfil signal). `flag_out` flows are your alert queue.
- **Known-flag matching beats pure regex** for exfil: periodically dump the flags your services currently store (DB rows, files, redis keys — the same the checker planted) and match those exact strings in outgoing traffic. A regex hit on a *current* flag = almost certainly a successful steal; a regex hit on an *old/unknown* flag can be checker noise or a decoy.
- **Checker vs attacker**: do **not** rely on source IP (anonymized gateway; checker IP often shares the attacker-facing address). Instead distinguish by:
  - *Access pattern* — the checker exercises the full legitimate flow (store-then-retrieve with valid flag IDs it owns); an exploit usually retrieves flags it never stored, hits unusual endpoints, or dumps many flags at once.
  - *flag_out without matching prior legitimate flag_in from the same actor* → exploit.
  - *Volume/burst* — one flow pulling many distinct current flags → exploit, not checker (checker reads one team's own flags per tick).
  - *Fingerprint* (p0f / HTTP header-order) only as a weak tiebreaker, and only if the gateway doesn't fully normalize.
- Operational loop: analyzer tags `flag_out` → cross-check against your current-flag list → if it's a current flag and the flow isn't the checker's normal store/retrieve pattern → that flow IS the rival's exploit → feed the reconstructed request into Tulip's snippet / copy as `requests` and replay it against the other 19 teams (turn their attack into yours). This is the core A/D "flag-in → flag-out" counter-attack workflow.

### Gaps
- No public, event-specific doc found on GCC Dubai 2026's exact network design (NAT/gateway, whether checker IP == attacker IP). Assume FAUST/ENOWARS-style central anonymization until the rules/network diagram are published.
- No found source gives a turnkey "known-flag live matcher" script; the approach above is synthesized from the flag_in/flag_out tag model + the fingerprinting constraints.

---

## Q5. Inline protections (ctf_proxy, firegex, nfqueue/WAF regex): risks & best practices

### Takeaway
Inline filtering (firegex / ctf_proxy) can block rivals' exploits in real time, but the overriding rule is **never break the SLA/checker** — every mature tool here **fails open** for exactly this reason. Best practice: deploy in proxy mode, fail-open, start narrow (block the specific exploit payload you observed passively), test the regex against real checker traffic, and keep instant revert ready.

### Cited Findings
- firegex: "built to never be the reason a service is down"; **filters fail open**, changes revert immediately, edits apply without dropping connections; NFQUEUE packets "fail open if filtering stops"; proxy mode preserves client IP and can terminate TLS/QUIC; Hyperscan regex with a real-engine tester — [GitHub](https://github.com/Pwnzer0tt1/firegex).
- ctf_proxy: **NGINX bypass** keeps the service reachable when the proxy is down; a filter that fails to import keeps the previous version, a filter that errors at runtime lets the packet pass (**fail-open**); blocked attacks are tagged with a keyword to find them in pcaps; stateful filters via Stream history — [GitHub](https://github.com/ByteLeMani/ctf_proxy).
- ctf_proxy caveats: DoS mode "may not work properly" with SSL; NGINX requires all services up at boot (restart loops); must start proxy before services — [GitHub](https://github.com/ByteLeMani/ctf_proxy).

### Inferences / best practices
- **Fail-open always**; verify it before the game (kill the filter process, confirm the service still answers the checker).
- **Regex-block the exact malicious token, not the whole endpoint** — a WAF rule too broad will reject the checker's legitimate requests and you lose SLA points (which usually hurt more than a few stolen flags).
- Test every new rule against a sample of **real checker traffic** (captured passively) before enabling — the checker uses valid flag IDs and full flows, so an over-broad rule hits it first.
- Prefer **proxy mode over NFQUEUE** (per-connection, faster, keeps client IP, can see TLS) per firegex's own guidance.
- Use the tool's **tagging of blocked requests** (both tools do this) so you can confirm in pcap what you dropped and whether you broke anything.
- Keep inline filtering as a *second line* — passive detection + patching the bug is safer for SLA than aggressive WAF rules.

### Gaps
- Neither README quantifies latency added or gives a checker-safe rule template; no found writeup documents a team losing SLA to an inline rule (plausible but unsourced).

---

## Q6. Suricata / Zeek in A/D — worth it? Custom flag-out rules

### Takeaway
**Suricata is worth it and is the backbone of the two leading analyzers (Shovel, Tulip's add-on).** A 2026 Synacktiv/SSTIC talk argues Suricata-based reassembly is *more robust* than hand-rolled flow tracking. **Zeek** did not surface as a common A/D choice — likely too heavy/scripting-oriented for the fast, laptop-scale A/D loop. Custom flag-out detection is a Suricata `content`/`pcre` rule on server→client payload.

### Cited Findings
- Synacktiv/SSTIC 2026 (Shovel author): flow tracking is hard to implement; using Suricata is more robust; Suricata dissects HTTP2/Modbus/WebSocket/SMB/DNS and Shovel's tags are pure Suricata rules supporting regex/libmagic/HTTP-header/Lua — [SSTIC 2026 slides](https://www.synacktiv.com/sites/default/files/2026-07/sstic2026-slides-shovel_utiliser_suricata_pour_mieux_se_dfendre_en_ctf-iooss.pdf); [GitHub](https://github.com/FCSC-FR/shovel).
- Tulip reads Suricata `eve.json` and uses each rule's `metadata` as a filter tag — [GitHub](https://github.com/OpenAttackDefenseTools/tulip).
- Reload Suricata rules live with `pkill -USR2 suricata` — [ctftime search](https://ctftime.org).

### Inferences
- **Worth it** at 20-team / 5-service laptop scale: Suricata single-box handles the volume and gives you reassembly + tagging for free; both recommended analyzers consume its `eve.json`.
- **Zeek**: no evidence of common A/D use in 2026 sources; its strength (long-horizon logging/scripting) is a mismatch for the minute-by-minute A/D loop. Not recommended as primary; skip unless the team already knows it.
- **Custom flag-out rule** (conceptual, Suricata): alert on your flag regex in the `to_client` direction on your service ports, e.g. `alert tcp $HOME_NET <svcports> -> any any (pcre:"/[A-Z0-9]{31}=/"; flow:to_client; msg:"FLAG_OUT"; metadata: tag flag_out; sid:...)`. Shovel/Tulip then surface it as a `flag_out` tag. Add a second rule matching the *exact current flags* (regenerate the rules file each tick) for high-confidence exfil alerts; reload with `-USR2`.

### Gaps
- No found source gives a complete, battle-tested Suricata flag-out ruleset; the rule above is synthesized from the tag mechanism Shovel/Tulip document.
- Could not confirm a specific team explicitly rejecting Zeek; its absence from sources is the only signal.

---

## Q7. Encrypted (TLS) services — what to do

### Takeaway
If your own service runs TLS you **hold the private key**, so decrypt at the analyzer: Packmate decrypts with the RSA key, pkappa2 has a TLS converter, and firegex (proxy mode) and ctf_proxy terminate TLS inline. The classic fallback is to terminate TLS in front of the service (proxy/stunnel) and capture the plaintext behind it.

### Cited Findings
- Packmate "decrypts TLS using an RSA private key" — [GitHub](https://github.com/sigmaparticipant1/packmate).
- pkappa2 ships a **TLS converter** (alongside HTTP/HTTP2/WebSocket/DNS/gRPC) — [GitHub](https://github.com/spq/pkappa2).
- firegex proxy mode "can terminate TLS and QUIC" and keeps client IP; HTTP/1/2/3 normalized so one filter covers all — [GitHub](https://github.com/Pwnzer0tt1/firegex).
- ctf_proxy: per-service server cert/key + optional client-cert/CA for mutual TLS — [GitHub](https://github.com/ByteLeMani/ctf_proxy).
- Shovel/Tulip/Caronte/flower READMEs do **not** document TLS decryption — [GitHub Shovel](https://github.com/FCSC-FR/shovel); [Caronte](https://github.com/eciavatta/caronte).

### Inferences / practical guidance
- **RSA-key decryption only works for non-forward-secret ciphers** (static RSA key exchange). Modern TLS 1.3 / ECDHE is forward-secret, so a captured private key *won't* decrypt the pcap — you must either (a) force/terminate TLS at a proxy you control and capture plaintext behind it, or (b) export `SSLKEYLOGFILE` session keys from the service process if you can. Packmate's "RSA private key" path implies the non-PFS case.
- Most robust A/D approach: put **firegex (proxy, TLS-terminating)** or **ctf_proxy** in front, let it decrypt, and capture/analyze the plaintext on the loopback/behind-proxy interface — this also doubles as your inline WAF.
- For rivals' TLS services you're attacking, you can't decrypt their traffic; rely on your own box's plaintext (post-termination) to see the exploit.

### Gaps
- No source confirms whether these tools handle TLS 1.3/ECDHE via SSLKEYLOGFILE specifically; only the static-RSA path is documented (Packmate). This should be validated against the actual service ciphers at the event.

---

## Quick deployment checklist (synthesis for the monitoring laptop)

- Pre-pull Docker images **before** the event (internet may be unavailable on game LAN): Tulip (+its Suricata compose) or Shovel, firegex, pkappa2/Packmate as backup. Internet-dependence is real — cache everything offline. — [Tulip](https://github.com/OpenAttackDefenseTools/tulip); [Shovel](https://github.com/FCSC-FR/shovel); [firegex](https://github.com/Pwnzer0tt1/firegex).
- Vulnbox: rotating `tcpdump -G 300 -z gzip` with `-C/-W` ring buffer + `not port 22` + service-port BPF; or run pcap-broker over SSH for live PCAP-over-IP. — [pcap-broker](https://awesome.ecosyste.ms/projects/github.com%2Ffox-it%2Fpcap-broker); [activecountermeasures](https://www.activecountermeasures.com/?p=14437).
- Laptop: one passive analyzer (Tulip/Shovel) + firegex inline; keep DB/UI off the game network (they hold stolen flags). — [Tulip](https://github.com/OpenAttackDefenseTools/tulip).
- Configure flag regex from the rules page; add a second matcher for current planted flags per tick; tag flag_in/flag_out. — [pkappa2](https://github.com/spq/pkappa2).
- TLS services: terminate at firegex/ctf_proxy or decrypt with your RSA key (Packmate), capture plaintext behind the proxy. — [Packmate](https://github.com/sigmaparticipant1/packmate); [firegex](https://github.com/Pwnzer0tt1/firegex).

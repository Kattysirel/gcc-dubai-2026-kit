# Self-scan / self-audit of our own vulnbox in the first minutes of an A/D CTF

Scope: what to check on our own vulnbox (GCC Dubai 2026, ~20 teams, ~5 Dockerized services, 5 laptops, SSH access) to find the most visible weaknesses before rivals do, without breaking SLA. Scan only our own box; never scan game infrastructure, the checker, or other teams outside the rules.

Note on sourcing: every item under "Cited Findings" has a source. Command recipes I could not tie to a fetched source (standard usage of nmap, ss, docker inspect, checksec, gitleaks, etc.) are in "Inferences" and should be checked against `--help` on the laptops before the event.

## Q1. What do rivals exploit first in an A/D CTF? (evidence from write-ups and guides)

### Takeaway
The vulnerabilities exploited first are the cheap ones: hardcoded or predictable secrets (app secrets, JWT/HMAC keys, crypto keys), default or shared credentials (SSH, DB, admin panels), and planted backdoors or webshells. The organizers' own docs say easy-to-find vulnerabilities get exploited quickly. The pre-network hour (typically about 60 minutes) is the window to find and fix them.

### Cited Findings
- ENOWARS: teams "normally have one hour from getting access to your Vulnbox until the network between teams is opened". Use that time to get the VM running and start analyzing services. The same page warns that services whose vulnerabilities are easy to find "have been exploited" quickly. — [ENOWARS docs](https://enowars.github.io/docs/play/general)
- ENOWARS: "You mustn't remove or break any legitimate functionality." The gameserver's success at retrieving stored flags determines your SLA. — [ENOWARS docs](https://enowars.github.io/docs/play/general)
- Attacking-Lab strategy wiki: inventory every service at the start and scan for easy vulnerabilities before the network opens. Early exploits earn points for the whole game, and anything found can be patched before other teams exploit it. — [Attacking-Lab wiki](https://wiki.attacking-lab.com/attack-defense/playing/strategy/)
- saarCTF 2023 "Pasteable" (PHP web service): `/func/config.php` hardcoded `$CIPHER_SECRET` and `$APP_SECRET` = `"0123456789ABCDEF"`. Knowing `$APP_SECRET` let attackers forge the HMAC on `/func/ntp.php` and inject shell commands (RCE). "Teams started to patch the hardcoded secrets after a few hours". There was a second bypass with no secret needed: passing the nonce as an array made the hash NULL. — [pwnthenope write-up](https://pwnthenope.github.io/writeups/2023/11/20/saar_pasteable.html); also [cybersp3ck write-up](https://cybersp3ck.github.io/writeups/2023/saarctf/pasteable)
- FAUST CTF 2024 "Floppcraft": a broken KeyServer SQL table made token generation return -1, which was then used as the RNG seed, so the JWT signing secrets became predictable. Attackers forged a level-2 auth cookie to read the flags. A team took first blood on this bug. — [Czech Cyber Team write-up](https://czechcyberteam.github.io/posts/faust2024-floppcraft-writeup)
- ENOWARS "only-leveling": the JWT signing secret is derived from predictable inputs, so an exploit can recompute it. (Search-result summary only; I did not fetch the page.) — [CTFtime/saarsec index via search](https://ctftime.org/writeup/40465)
- FAUST CTF 2022 "Digital Seconds Ago": a native binary with a `check_backdoor` function that can be patched out. This is evidence of deliberately planted backdoors in A/D binaries. (Search snippet.) — [c0r3dump write-up](https://c0r3dump.github.io/CTF/2022/FaustCTF/Digital-Seconds-Ago)
- AWD (Chinese A/D) practice treats preset backdoors and webshells as standard. Grep the web root for `eval(`, `assert(`, `system(`, back up the site and the DB, change SSH, DB and site-admin passwords, and remove weak credentials and backdoors. — [tyeyeah A&D tips](https://tyeyeah.github.io/2020/11/20/2020-11-20-Attack-Defense-Tips); [xz.aliyun AWD survival guide](https://xz.aliyun.com/t/11409)
- CTF-Wiki A/D experience: change all passwords at the start, back up every provided file and share them with the team, and back up the vulnerable program before patching. — [CTF Wiki](https://ctf-wiki.mahaloz.re/introduction/experience/)
- Defcamp finals 2022 (Wavestone): the team "spent the first hour trying to identify the quick win vulnerabilities" and then tightened host security with least privilege. — [RiskInsight](https://www.riskinsight-wavestone.com/en/2022/11/defcamp-finals-2022-feedback-on-our-first-attack-defense-ctf/)
- A/D cheatsheet (HackMD): change the password (`passwd`) and set up SSH keys (`ssh-keygen -t ed25519`) as first steps. — [HackMD A/D cheatsheet](https://hackmd.io/@Masamune/SyiHF1qcA)
- ENOWARS gives the team the vulnbox root password and a public IP. Since that credential is distributed, rotating it is a basic step. — [ENOWARS docs](https://enowars.github.io/docs/play/general)

### Inferences
- Likely order of rival exploitation for ~5 Docker services:
  1. Hardcoded or default app secrets: Flask `SECRET_KEY`, JWT secret, Django `SECRET_KEY`, PHP `APP_SECRET`, HMAC keys, AES keys in config/.env. These are identical on all 20 vulnboxes, so any team that reads one config owns everyone who has not rotated.
  2. Default or seeded admin accounts (`admin:admin` in seed SQL or init scripts) and DB credentials.
  3. Planted backdoors and debug endpoints: `/debug`, `/admin`, `/api/internal`, Werkzeug debugger (`debug=True`), Express/Go hidden routes, `check_backdoor`-style magic strings in binaries.
  4. Exposed internal ports: DB/redis/mongo published on 0.0.0.0 by docker-compose, so the flag store is reachable directly.
  5. Path traversal or IDOR in file serving and listing endpoints (`send_file`, `../`, unauthenticated "list users/notes").
  6. Real logic or memory bugs (take longer; these come later).
- Because every vulnbox is identical, rotating secrets is "defense for free". The patch is normally: generate a random secret per our box, keeping the format (length, charset), and restart the container. Caution: if the checker stores tokens or signed data across rounds, rotating mid-game can invalidate old tokens and fail SLA for flags already planted. Rotate before the network opens, or check whether the checker re-logs in. (Not verified for GCC; verify with organizers' FAQ.)

### Gaps
- I found no quantitative data (minutes to first exploitation per bug class) across A/D events. Write-ups give qualitative timing only ("after a few hours" for Pasteable patching).
- No public information found on the GCC Cybersecurity Dubai 2026 A/D format, rules or vulnbox defaults.

## Q2. External view: port and service discovery and web quick scans against our own box

### Takeaway
From the outside, the high-value check is "what is listening and reachable that should not be". Docker-published ports bypass host firewalls like ufw, so a DB published by docker-compose is reachable even if you think you blocked it. Light web enumeration of our own services is useful. Heavy fuzzers and scanners (nikto, aggressive nuclei, large ffuf wordlists) are mostly noise for custom CTF code and risk overloading our own services.

### Cited Findings
- Docker docs: Docker routes published-port traffic in the `nat` table, so "packets are routed before the firewall rules can be applied, effectively ignoring your firewall configuration". ufw INPUT rules do not protect published container ports. — [Docker docs: packet filtering and firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
- Inventory commands suggested for A/D defense: `ss -tlnp` for listening ports, `docker ps` for running services, `docker logs -f <svc>` and `tcpdump -i any port <p> -A` to watch traffic. Attacks show up as odd, repeated requests to one endpoint. — [Whatdahack A/D guide](https://www.whatdahack.com/resources/attack-defense)
- AWD practice: confirm only the service ports are open (`netstat`/`ss`) and close the rest. — [tyeyeah A&D tips](https://tyeyeah.github.io/2020/11/20/2020-11-20-Attack-Defense-Tips)

### Inferences (recipes; standard tool usage, not from fetched sources)
- Inside the box, the ground truth is `ss -tulpn` plus `docker ps --format '{{.Names}}\t{{.Ports}}'`. Any `0.0.0.0:3306/5432/6379/27017/9200/11211` or `:::` entries are red flags. Fix: in docker-compose, remove `ports:` for the DB (keep it on the internal compose network) or bind to `127.0.0.1:PORT:PORT`. Alternatively, add DROP rules in the `DOCKER-USER` iptables chain (Docker's documented hook for user rules; verify the chain name on the box). Test that the checker still works afterwards. Only the service ports should be exposed.
- From a team laptop over VPN: `nmap -Pn -sS -p- --min-rate 1000 <our_ip>`, then `nmap -Pn -sV -sC -p <found> <our_ip>`. This is cheap and quick on a single host. Avoid `-A`/`--script vuln` against fragile binary services. Compare with the inside view: anything visible from outside that is not a game service is a finding.
- Web quick wins, done gently against our own box:
  - Read the code first. Route lists from source (`grep -rn "@app.route\|router\.\(get\|post\)\|HandleFunc\|@GetMapping"`) beat any wordlist.
  - If you fuzz, use a small list with a rate limit, e.g. `ffuf -u http://IP:PORT/FUZZ -w raft-small-words.txt -rate 50 -mc all -fc 404`.
  - nuclei with targeted tags only: `nuclei -u http://IP:PORT -tags exposure,config,debug,default-login -rl 20`. It finds `.git/`, `.env`, debug consoles and default logins on off-the-shelf components, but rarely catches custom CTF bugs. It needs templates pre-downloaded: `nuclei -update-templates` before the event, stored in `~/nuclei-templates`.
  - nikto is old, very noisy and slow, and low value on custom apps. Skip it or run it last.
- Quick manual checks per web service: `/.git/HEAD`, `/.env`, `/console` (Werkzeug), `/debug`, `/admin`, `/api/docs`, `/swagger`, `/actuator`, `/phpinfo.php`, `/static/../`, `/uploads/`, `/backup`, directory listing on, `Server`/`X-Powered-By` headers, CORS `*`.

### Gaps
- I did not fetch nmap, nuclei or ffuf official docs this session, so flags above should be double-checked locally.
- No A/D-specific evidence found on whether nuclei/nikto ever found real A/D bugs. The "noise" judgement is an inference.

## Q3. Internal / host view (SSH, sudo/SUID, cron, Docker misconfig, CVEs)

### Takeaway
On the host: rotate the vulnbox password and SSH setup first, then look for planted accounts, keys and cron jobs, then Docker misconfigurations that turn a service RCE into host or root compromise (docker.sock mounted, privileged containers, host network, root user). Images and dependencies can be scanned for CVEs, but trivy and similar tools need their DBs pre-downloaded. In A/D, CVE scanners are low priority compared to reading the service code.

### Cited Findings
- AWD checklists: change SSH passwords right away since default or shared credentials can be taken over, look for backdoor accounts, and disable unneeded remote-login services. — [xz.aliyun AWD guide](https://xz.aliyun.com/t/11409) (via search summary)
- AWD: check and lock key files with `lsattr`/`chattr`. Use `kill -9 -1` (as the service user) to clear memory-resident webshells, and create an empty file or directory with the same name to block their re-creation. — [tyeyeah A&D tips](https://tyeyeah.github.io/2020/11/20/2020-11-20-Attack-Defense-Tips)
- iCTF 2021: services are under `/opt/ictf/services`, run in Docker (`docker-compose up -d` as user `ctf`), and are patched by editing files on disk. The flag directory was append-only so a service couldn't be broken by deleting flags. — [iCTF 2021 how-to](https://ictf.cs.ucsb.edu/archive/ictf_2021/competition_website/howto.html)
- docker-bench-security: run with `git clone https://github.com/docker/docker-bench-security.git && cd docker-bench-security && sudo sh docker-bench-security.sh`. It is based on CIS Docker Benchmark v1.6.0. Options: `-c` (only some checks), `-e` (exclude), `-l` (log file). The published Docker Hub image is out of date, so build locally. — [docker-bench-security repo](https://github.com/docker/docker-bench-security)
- Trivy needs internet by default. To prepare offline: `trivy image --download-db-only` (and `--download-java-db-only`) to fill the cache before the event. During the event: `trivy image --skip-db-update --skip-java-db-update --skip-check-update <img>`. The misconfiguration Checks Bundle is embedded in the binary as a fallback, so `trivy config` works offline. `--offline-scan` stops Maven Central lookups. — [Trivy DB docs](https://trivy.dev/latest/docs/configuration/db/); [Trivy air-gap docs](https://trivy.dev/latest/docs/advanced/air-gap/)

### Inferences (recipes; standard usage)
- SSH and accounts (minute 0–5, one person):
  - `passwd` for the vulnbox user (and root if we know it). Add all 5 team pubkeys to `~/.ssh/authorized_keys`. Then review `cat /etc/passwd | awk -F: '$3==0 || $7 !~ /nologin|false/'`, `getent group sudo docker`, and every `~/.ssh/authorized_keys` (check for unknown keys), and run `sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|pubkeyauthentication'`.
  - Only disable password auth after confirming key login from two laptops, and check the rules don't require organizer access by password. A lockout is unrecoverable if the organizers can't reset the box (RabaCTF warns that organizers won't reset vulnboxes: [RabaCTF setup](https://rabactf.pages.dev/setup)).
- Persistence and backdoors on the host: `crontab -l; ls -la /etc/cron* /var/spool/cron*; systemctl list-units --type=service --state=running; systemctl list-timers`, plus `ls -la /etc/sudoers.d; sudo -l`, `find / -perm -4000 -type f 2>/dev/null` (compare with a stock distro), `getcap -r / 2>/dev/null`, `find / -writable -type f -not -path '/proc/*' 2>/dev/null | grep -v '^/sys'`. Also check for odd listening processes not in docker.
- Docker misconfigurations, per container:
  - `docker inspect --format '{{.Name}} priv={{.HostConfig.Privileged}} net={{.HostConfig.NetworkMode}} pid={{.HostConfig.PidMode}} user={{.Config.User}} caps={{.HostConfig.CapAdd}} binds={{.HostConfig.Binds}}' $(docker ps -q)`
  - Red flags: `/var/run/docker.sock` mount (container RCE means host root), `Privileged=true`, `NetworkMode=host`, `pid=host`, empty `User` (runs as root), `CAP_SYS_ADMIN`, bind mounts of `/` or `/etc`, writable app source mounted into the container (an attacker with RCE can backdoor the code persistently).
  - Also review `docker-compose.yml` for `environment:` secrets and `.env` files.
  - Fix only what does not change checker-visible behaviour, e.g. remove an unneeded socket mount. Test with a manual run of the service's main functionality.
- Flag storage: find where flags live (DB volume, files) and check permissions (`ls -la` on volumes, `find / -name '*flag*' 2>/dev/null`). World-readable flag files plus any path traversal means instant loss.
- lynis (`lynis audit system --quick`) and linpeas (`linpeas.sh -a` is slower) are general-purpose. They help spot SUID, cron, writable-path and kernel issues, but produce a lot of output. Run them once in the background, saving output to a file, and skim the red/yellow items. linux-exploit-suggester is mostly irrelevant: rivals attack services over the network, and kernel LPE matters only after RCE inside a container. Low priority.
- Run trivy/grype on images only if time allows: `trivy image --skip-db-update <image>` and `trivy fs --skip-db-update /path/to/service` (lockfiles). Known-CVE dependencies (e.g. outdated Flask/Werkzeug, Log4j) are occasionally the intended bug, but most A/D bugs are custom.

### Gaps
- I did not fetch lynis, linpeas, grype or linux-exploit-suggester docs. Current maintenance status not verified this session.
- docker-bench-security maintenance status is unclear: the repo isn't archived and is based on CIS v1.6.0, but the Hub image is outdated.

## Q4. Source / binary view (semgrep, secret scanning, checksec, dangerous functions, diffing)

### Takeaway
Reading the service source is where A/D bugs are actually found. Use automated helpers to point humans at hotspots: grep and semgrep for dangerous sinks, gitleaks/trufflehog-style secret scanning for hardcoded keys, checksec on binaries. All of these can work offline if the rule sets are cloned beforehand. Back up everything before touching anything.

### Cited Findings
- Semgrep can run local rule directories offline: `semgrep --config /path/to/semgrep-rules/ .`. Registry rulesets (`p/trailofbits`, etc.) need network access. Local and registry configs can be combined, and `--metrics=off` disables metrics. Trail of Bits advises against `--config auto` (sends metrics, less control). — [trailofbits/semgrep-rules](https://www.github.com/trailofbits/semgrep-rules); [Semgrep docs: running rules](https://docs.semgrep.dev/running-rules); [Trail of Bits semgrep skill](https://trailofbits.com/skills/semgrep/)
- AWD webshell hunting: `find . -name '*.php' | xargs grep -n 'eval('` (repeat for `assert(`, `system(`). — [tyeyeah A&D tips](https://tyeyeah.github.io/2020/11/20/2020-11-20-Attack-Defense-Tips)
- Back up services before patching, and share copies with the team for analysis: `tar -zcvf web.tar.gz /var/www/html/` plus `scp` off the box, and `mysqldump --all-databases > bak.sql`. — [tyeyeah A&D tips](https://tyeyeah.github.io/2020/11/20/2020-11-20-Attack-Defense-Tips); [CTF Wiki](https://ctf-wiki.mahaloz.re/introduction/experience/)
- Keep patch details private, since attackers can sniff traffic and copy the fix. — [Whatdahack](https://www.whatdahack.com/resources/attack-defense)
- checksec is listed as the standard tool for checking binary hardening settings. — [hackmd/awesome lists via search](https://hackmd.io/@Masamune/SyiHF1qcA)

### Inferences (recipes)
- Minute 0: pull everything to laptops: `ssh vulnbox 'sudo tar czf - /opt /srv /home /root /etc 2>/dev/null' > vulnbox_backup.tgz` (adjust paths to wherever compose files live: `docker compose ls`, `find / -name 'docker-compose*.y*ml' 2>/dev/null`). Also `docker save` images if the code lives only inside images, or `docker cp <ctr>:/app ./app`. Put it in git locally so every patch is a diff and rollback is `git checkout`.
- Secret hunt (fastest wins), offline:
  - `gitleaks detect --no-git -s ./services -v` (gitleaks 8.x; newer versions also offer `gitleaks dir`).
  - `trufflehog filesystem ./services --no-verification` (verification needs internet; disable it).
  - Plus grep: `grep -rniE "secret|passw|api_?key|token|jwt|SECRET_KEY|private_key|BEGIN (RSA|EC|OPENSSH)" --include=*.{py,js,ts,go,php,java,rb,env,yml,yaml,json,conf,ini} .`
  - Look for constant seeds: `random.seed(`, `srand(`, `Math.random` used for tokens, `uuid1`, `time()` seeds.
- Dangerous sink grep by language:
  - Python: `eval|exec|pickle.loads|yaml.load\(|subprocess.*shell=True|os.system|render_template_string|send_file|open\(.*request|f".*SELECT|%s.*execute`.
  - JS: `eval|Function\(|child_process|exec\(|res.sendFile|path.join\(.*req|\$\{.*\}.*query|merge\(|__proto__`.
  - PHP: `eval|assert|system|exec|shell_exec|passthru|popen|preg_replace.*/e|unserialize|include\s*\(\$|file_get_contents\(\$`.
  - Go: `exec.Command|fmt.Sprintf.*SELECT|filepath.Join\(.*r\.|template.HTML`.
  - C: `gets|strcpy|strcat|sprintf|scanf\("%s|system|popen|printf\([a-z_]+\)` (format string).
- Semgrep offline: clone `semgrep/semgrep-rules` and `trailofbits/semgrep-rules` before the event, then `semgrep --metrics=off --config ~/rules/semgrep-rules/python --config ~/rules/trailofbits ./svc`. Language linters: `bandit -r ./svc -ll`, `gosec ./...`. Treat output as hints. Expect many false positives, so triage by "reachable from an HTTP handler or socket input".
- Binaries: `checksec --file=./bin` (or `pwn checksec ./bin` with pwntools). No PIE, no canary, partial RELRO or execstack signal intended memory bugs. Then `strings -n 6 ./bin | grep -iE 'flag|backdoor|debug|admin|secret|/bin/sh'`, `objdump -d ./bin | grep -E 'call.*<(gets|strcpy|system|printf)@plt>'`, and Ghidra/IDA for the handler. Magic-string comparisons (`strcmp(input, "...")` before privileged paths) are typical planted backdoors.
- Backdoor diffing: since all teams have the same image, diff against the "official" copy. Compare files in the image vs the running container: `docker diff <ctr>` shows changed files in the container FS. Hash the service dirs at minute 0 (`find /opt/svc -type f -exec sha256sum {} +`) and re-hash later to detect attacker-planted changes. Compare against upstream versions of any vendored library (e.g., `pip download pkg==ver` before the event is not possible since the version is unknown, so do it at game time only if internet is allowed).
- Safety: do not run heavy fuzzers (AFL, boofuzz, sqlmap with high levels) against the live services. Run them against a local copy (`docker compose up` on a laptop from the backup) instead. This also gives a safe environment to test patches against your own checker-like script before deploying.

### Gaps
- I did not fetch gitleaks/trufflehog/checksec/bandit/gosec docs this session. Flags are from general knowledge; verify with `--help`.
- No published A/D-specific semgrep ruleset found.

## Q5. Doing it safely (SLA) and existing checklists/scripts

### Takeaway
SLA comes first. Every patch must keep legitimate functionality. Back up before changes, rate-limit any self-scan, and test after the next tick. I found no single authoritative "first 30 minutes self-audit" script from a top team. What exists is scattered: guides (ENOWARS docs, Attacking-Lab wiki, Whatdahack, HackMD cheatsheets, AWD write-ups) and tooling repos (Tulip, DestructiveFarm/S4DFarm, ctf_proxy, Firegex-style filters).

### Cited Findings
- After patching, confirm SLA passes on the next tick. A patch that breaks functionality scores zero for every tick it is down. Back up the original for quick rollback. With temporary filters, "Never block the checker." — [Whatdahack](https://www.whatdahack.com/resources/attack-defense)
- Disabling services results in penalties. — [Defcamp/whatdahack-style guides via search](https://fareedfauzi.gitbook.io/ctf-training)
- iptables safety: save state before changes (`iptables-save > /tmp/dump.txt`), restore with `iptables-restore < /tmp/dump.txt`. An overly broad string-match rule can drop SSH, so delete it immediately and restore. — [HackMD A/D cheatsheet](https://hackmd.io/@Masamune/SyiHF1qcA)
- Record game traffic right after the network opens. Early traffic is mostly the checker, which helps separate checker from exploit traffic later. — [Attacking-Lab wiki](https://wiki.attacking-lab.com/attack-defense/playing/strategy/)
- Tooling repos for A/D: albovo/attackdefense (Tulip, DestructiveFarm setups), thelicato/forcad-vulnboxes (practice vulnboxes compatible with the ForcAD game engine). — [awesome.ecosyste.ms: albovo/attackdefense](https://awesome.ecosyste.ms/projects/github.com%2Falbovo%2Fattackdefense); [forcad-vulnboxes](https://awesome.ecosyste.ms/projects/github.com%2Fthelicato%2Fforcad-vulnboxes)
- AWD defense frameworks list file-change monitoring, traffic capture and traffic analysis as standard defensive steps. — [WEB-AWD-Framework (gitee)](https://gitee.com/vipmice/WEB-AWD-Framework)

### Inferences
- Safe self-scan rules:
  1. Read-only first: inventory, configs, source, permissions.
  2. External scans are low-rate and single-host (nmap fine; ffuf ≤50 req/s; nuclei `-rl 20`).
  3. Never run heavy fuzzing or sqlmap on live prod. Use a local replica on a laptop.
  4. Never `docker compose down` during the game without a fast `up` ready. Prefer `docker compose up -d --build <svc>` for a single service.
  5. Don't leave lynis/linpeas/trivy running on a small vulnbox during checks (CPU/IO). Run nice'd: `nice -n 19 ionice -c3 ...`.
  6. Every config or firewall change gets a backup and a rollback command written first.
- A suggested 0–30 minute split for 5 people:
  - P1 does host: passwd/keys, accounts, cron, sudo, ss/docker ps, docker inspect red flags, backups off-box.
  - P2–P5 each take one service (the fifth service goes to whoever finishes first). For each: secrets grep, routes list, dangerous-sink grep/semgrep, default creds in seed data, checksec for binaries.
  - Within 30 minutes: rotate every hardcoded secret and default credential, unbind DB ports from 0.0.0.0, and remove obvious backdoors, all before the network opens.
  - Keep a shared findings table (CTFNote or similar).
- Offline prep checklist (before the event, internet available):
  - `trivy image --download-db-only` and `--download-java-db-only` (copy `~/.cache/trivy` to every laptop).
  - `nuclei -update-templates`.
  - Clone semgrep-rules, trailofbits/semgrep-rules, docker-bench-security and PEASS-ng (linpeas).
  - SecLists (small wordlists).
  - Static binaries of gitleaks, trufflehog, ffuf, nuclei and checksec.
  - pip-installed pwntools, bandit and semgrep wheels.
  - Ghidra.
  - Test everything on a practice ForcAD vulnbox.

### Gaps
- No verified all-in-one public "first 30 minutes self-scan" script from saarsec, ENOFLAG, Bushwhackers, mhackeroni or Shellphish was found in this session. Searches returned general guides only.
- Specific GCC Dubai 2026 rules (what scanning is allowed, whether organizers keep SSH access to the vulnbox, SLA formula) were not found. Confirm with the event's rules page.

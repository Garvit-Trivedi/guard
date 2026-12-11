# guard

`guard` is a free, lightweight, offline-first personal security and system health CLI for Linux, macOS, and Windows (Python 3.10+). It runs with low RAM, no background threads, no cloud AI dependencies, and read-only default checks.

## What `guard` Is (and Is Not)

- **What it is:** A transparent, read-only personal checklist tool for inspecting your own running processes, network sockets, startup entries, system posture, source repositories, web deployments you own, and local browser history.
- **What it is not:** An antivirus, kernel rootkit scanner, EDR, or automated penetration testing tool. It does not block malware in real time or replace OS security updates and firewalls.
- **Authorization rule:** Only scan machines, repositories, and websites that you own or have explicit permission to inspect.

## Installation

Install Python dependencies and register the `guard` console command:

```bash
pip install -r requirements.txt
pip install -e .
```

Verify installation and environment health:

```bash
guard --version
guard doctor
```

You can always invoke `python guard.py ...` directly if you prefer not to install the entry point.

---

## Commands

### `guard procs`
Inspect running processes for suspicious execution paths or heavy resource usage.

```bash
guard procs --top 15 --sort cpu
guard procs --json
```

**Output:** A table sorted by RAM or CPU (`--sort ram|cpu`, `--top N`) flagging processes running from temp folders (`DANGER`), `Downloads` (`WARNING`), unreadable own-user executable paths (`WARNING`), or high RAM/CPU (`> 1500 MB` RAM or `> 80%` CPU, `WARNING`), followed by totals.

### `guard net`
Inspect active `ESTABLISHED` connections or listening ports against threat blocklists and connection rules.

```bash
guard net
guard net --all
guard net --listening
guard net --update-blocklist
```

**Output:** Hides loopback and LAN traffic by default unless `--all` is passed. Flags blocklisted remote IPs (`DANGER`), suspicious ports (`WARNING`), temp-folder programs talking to the internet (`WARNING`), `> 50` connections to one IP (`WARNING`), and network-exposed listeners on `0.0.0.0`/`::` (`--listening`, `WARNING`).

### `guard startup`
Inspect persistence locations without modifying them (desktop autostart files, systemd units, crontabs, shell init risky lines, macOS LaunchAgents, Windows Run keys/Startup/Scheduled Tasks).

```bash
guard startup
guard startup --all --json
```

**Output:** Items sorted with `DANGER` (temp-folder startup or risky reverse-shell / download-and-execute patterns) and `WARNING` (Downloads/hidden folders or missing binaries) before `INFO` (plain items hidden unless `--all` is passed).

### `guard scan`
Run `process`, `network`, `startup`, and `system` checks together and compute a health score.

```bash
guard scan
guard scan --save
guard scan --area system --json
```

**Output:** Findings grouped by area with stable IDs, suggested fixes, and a 0–100 health score. Exit code is `0` when no `DANGER` finding is reported, and `1` when at least one `DANGER` exists.

### `guard web URL`
Perform a passive, rate-limited (max ~30 GET/OPTIONS requests) security review of a website you own.

```bash
guard web http://127.0.0.1:8000 --stack flask
guard web https://mysite.example.com --yes-i-own-this --save
```

**Output:** Checks HTTPS/TLS, security headers, server version headers, cookie flags, permissive CORS, verified exposed files (`.env`, `.git/HEAD`, SQL dumps with soft-404 filtering), directory listings, mixed content, and `OPTIONS` methods. Refuses non-local targets with exit code `2` unless `--yes-i-own-this` is supplied.

### `guard code FOLDER`
Read-only source code security scan (never executes target code or installs packages).

```bash
guard code ./myproject
guard code ./myproject --no-external --save
```

**Output:** Built-in line scanner flags masked secrets, SQL injection, command/code execution, XSS sinks, disabled TLS checks, debug mode, weak hashes, insecure deserialization, and committed `.env` files, optionally combined with `bandit`, `pip-audit`, and `npm audit` when installed.

### `guard watch`
Simple foreground monitoring loop using `time.sleep` (no daemon threads).

```bash
guard watch --interval 30 --notify
guard watch --once --quiet
```

**Output:** Cycle 1 records a quiet baseline. Later cycles emit colored alerts and append to `~/.guard/watch.log` (rotated at 1 MB) for new `WARNING`/`DANGER` connections, exposed `0.0.0.0`/`::` listeners, or risky startup entries, deduplicated per key for 1 hour. Desktop notifications require `notify-send` (Linux) or `osascript` (macOS).

### `guard explain ID`
Show a plain-English breakdown (`What it is`, `Risk`, numbered fix steps, and false-alarm notes) for any finding ID (from the newest saved report or a live scan).

```bash
guard explain FW-449
guard explain COD-123 --ai --model qwen2.5:1.5b
```

**Output:** Renders from the built-in offline knowledge base (`modules/knowledge.py`), masking any secret tokens. `--ai` optionally queries local Ollama (`127.0.0.1:11434` only, unloaded immediately after response) and strips any code blocks or shell lines.

### `guard fix ID`
Preview or execute safe, hardcoded OS fixes for supported system findings.

```bash
guard fix FW-449          # dry-run preview
guard fix FW-449 --run    # prompts before running
```

**Output:** Dry-run by default. Only exact hardcoded commands (`sudo ufw enable` and `sudo apt update` / `sudo apt upgrade` on Linux) can execute; every other finding is strictly advice-only. Executed runs are logged to `~/.guard/fix.log`.

### `guard browse`
Offline URL checks, API key setup, and privacy-preserving local browser history analysis.

```bash
guard browse set-key
guard browse check https://paypal-login.example.com
guard browse history --days 7
```

**Output:** Checks URLs locally without ever making an HTTP request to the checked site: URLhaus malware domain matching, raw public IPs, `@` or punycode (`xn--`) tricks, long subdomain chains, brand lookalikes (ignoring brand-owned TLDs such as `.amazon`/`.google` and entries in `~/.guard/trusted-domains.txt`), unencrypted HTTP, and abused TLDs. `history` copies Chrome/Chromium/Brave/Edge/Firefox SQLite databases to a temporary file opened read-only and displays only flagged domains, never full URLs or query strings.

### `guard doctor`
Run 11 read-only self-checks covering Python version, dependencies, `~/.guard` permissions, abuse.ch key status, Feodo/URLhaus cache age and counts, optional scanners, latest scan report age, `watch` status, disk usage, and `PATH`.

```bash
guard doctor
guard doctor --json
```

**Output:** Table of `OK` / `WARN` / `FAIL` checks with remediation hints and a summary line. Exits `0` if no `FAIL` occurred, `1` otherwise.

### `guard autostart`
Manage a Linux `systemd --user` service (`guard-watch.service`) for `guard watch`.

```bash
guard autostart enable
guard autostart status
guard autostart disable
```

**Output:** Prints the unit file (`~/.config/systemd/user/guard-watch.service`) and prompts before enabling (`--yes` skips confirmation). On Windows, macOS, or Linux systems without `systemctl`, prints platform advice and exits `0` without changing files.

### `guard --version`
Print the installed package version from metadata (or `dev` when run uninstalled) and exit `0`.

---

## Health Score & Finding IDs

- **Score formula (`modules/findings.py`):** Starts at `100`. Findings are deduplicated by `(area, key or id)` so repeated instances (e.g., multiple workers of the same daemon) count once:
  - Each unique `DANGER`: `-15` points
  - Each unique `WARNING`: `-5` points, with total `WARNING` deductions capped at `50`
  - `INFO`: `0` points
  - Minimum score: `0`
  - Labels: `90+` = **Good**, `70–89` = **Fair**, `< 70` = **At risk**
- **Deterministic Finding IDs:** IDs take the form `<PREFIX>-NNN` (`PRC` process, `NET` network, `STR` startup, `SYS`/`FW` system, `WEB` web, `COD` code, `BRW` browser). The 3-digit number is derived from a SHA-256 hash of `area + "|" + key`, avoiding volatile PIDs or percentages so the same issue keeps the same ID across runs.

---

## Privacy & Data Storage (`~/.guard`)

`guard` never sends telemetry or system reports anywhere.

- **Stored locally in `~/.guard/`** (resolving the real user's home via `SUDO_USER` when run under `sudo`):
  - `config.ini` (`chmod 600`) for your optional abuse.ch Auth-Key
  - `trusted-domains.txt` (user-created allowlist, one domain per line, `#` comments supported)
  - `blocklists/feodo.txt`, `blocklists/custom.txt`, `blocklists/urlhaus.txt`
  - `reports/*.json` (created only with `--save`)
  - `watch.pid`, `watch.log`, `watch.log.1`, `fix.log`
- **Outbound network traffic occurs only for:**
  1. Downloading threat feeds (`feodotracker.abuse.ch` in `net`, `urlhaus-api.abuse.ch` in `browse` when a key is configured).
  2. Scanning the explicit target URL you pass to `guard web`.
  3. Optional `guard explain --ai` calls restricted strictly to local Ollama on `http://127.0.0.1:11434/api/generate` with sanitized titles/knowledge text only (secrets masked, raw files/headers/URLs omitted).

---

## Getting a Free abuse.ch Auth-Key

URLhaus v2 exports require a free personal Auth-Key:

1. Register/sign in at `https://auth.abuse.ch/` and copy your Auth-Key.
2. Save it securely (prompt uses hidden input and writes `~/.guard/config.ini` with mode `600`):
   ```bash
   guard browse set-key
   ```
   Alternatively, export `GUARD_ABUSECH_KEY` in your shell environment.
3. Your key is never printed in CLI output, JSON reports, error messages, or logs (both raw and URL-encoded forms are masked as `****`).

---

## Safety Rules for `fix` and `autostart`

- **`guard fix`:** Never builds shell commands from finding details or untrusted text, never uses `shell=True`, refuses execution on Windows and macOS, defaults to dry-run, requires `y` confirmation with `--run`, and executes only the explicit allowlisted commands (`sudo ufw enable` and `sudo apt update && sudo apt upgrade`).
- **`guard autostart`:** Never uses `sudo` or `shell=True`, only manages `systemctl --user`, refuses to run `enable` until `guard` is installed on `PATH`, warns if a manual `guard watch` PID is already active, asks confirmation before writing or deleting files (unless `--yes` is passed), and never writes or deletes outside `~/.config/systemd/user/guard-watch.service`.

---

## Troubleshooting

- **`sudo` drops Anaconda/virtualenv `PATH`:** Running `sudo guard scan` may fail with `command not found` if `guard` lives in an Anaconda or virtualenv directory. Use the full resolved path shown by `guard`:
  ```bash
  sudo $(which guard) scan
  ```
  `guard` detects `SUDO_USER` so reports, configs, and blocklists still read from and write to your normal home directory rather than `/root`.
- **Chrome/Chromium locked `History` database:** `guard browse history` never opens the live browser SQLite file directly. It copies the database to a temporary directory, opens the copy with SQLite URI `mode=ro`, extracts only domains and timestamps, and deletes the temporary folder in a `finally` block.
- **HTTP `410 Gone` or `401`/`403` from threat feeds:** Older anonymous URLhaus URLs return `410`; configure a free key with `guard browse set-key`. If Feodo Tracker returns `401`, `403`, or `410`, `guard` prints one warning and keeps your cached `feodo.txt` without crashing.

---

## Known Limits

- Non-root scans cannot read `exe` paths of all system/other-user processes or `ufw`/`nftables` firewall state (`guard` groups unreadable process checks into one `INFO` hint).
- `guard code` built-in rules use line-by-line regex matching rather than full AST/taint dataflow analysis; pair it with `bandit` or `semgrep` for deeper static analysis.
- `guard browse` rules are heuristic and static threat-list based—zero findings does not guarantee a site is safe.
- `guard autostart` supports Linux `systemd --user` only; Windows and macOS require Task Scheduler / `launchd`.
- `guard fix` automated execution covers only Linux `ufw` and `apt`; all other findings provide manual remediation steps.

---

## Running Tests

```bash
python -m pytest -v
```

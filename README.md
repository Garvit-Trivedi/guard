# guard

A free, offline-first command-line tool that checks your laptop, local code, and own websites for security and resource-health problems.

## Contents

- [Why I built this](#why-i-built-this)
- [What it is and what it is not](#what-it-is-and-what-it-is-not)
- [How guard works](#how-guard-works)
- [Quick start for new users](#quick-start-for-new-users)
- [Daily routine (2 minutes)](#daily-routine-2-minutes)
- [When my laptop hangs or gets hot](#when-my-laptop-hangs-or-gets-hot)
- [Command reference](#command-reference)
- [How scoring works](#how-scoring-works)
- [How finding IDs work](#how-finding-ids-work)
- [Running it all the time](#running-it-all-the-time)
- [Safety and privacy](#safety-and-privacy)
- [Legal and responsible use](#legal-and-responsible-use)
- [Troubleshooting](#troubleshooting)
- [Known limits](#known-limits)
- [Run the tests](#run-the-tests)
- [Project layout](#project-layout)
- [Credits](#credits)
- [License](#license)

---

## Why I built this

I wanted one free tool that keeps an eye on my own laptop the way I would: check it every day, watch it while it runs, tell me when something looks wrong (suspicious connections, strange programs, open ports, high CPU or RAM, a laptop that heats up or hangs), explain the problem in plain words, and show how to fix it. It also checks my own websites and code for common security gaps while I build them.

Goals for this project:
- Costs 0 rupees and needs no paid APIs.
- Runs on a normal laptop with little RAM (`guard watch` uses about 45 MB).
- Works offline except for two small threat-list downloads.
- Never changes my system without asking first.

It started as a learning project and was built step by step with an AI code editor.

---

## What it is and what it is not

`guard` is a personal, read-only checker and watcher that alerts and explains. It is **not** an antivirus and does not block connections, quarantine programs, or delete files.

| Severity | Color  | Meaning |
| -------- | ------ | ------- |
| `INFO`   | Green  | Informational note, low risk, or permission hint |
| `WARNING`| Yellow | Suspicious setting, risky path, or resource warning |
| `DANGER` | Red    | High-risk issue such as temp-folder execution, known malware server, or exposed secrets |

**What `guard` can catch:**
- Connections to known malware server IPs (Feodo Tracker and your custom list)
- Programs running from temp or Downloads folders
- Newly opened `0.0.0.0` / `::` listening ports and risky startup entries
- Sustained high CPU, high RAM/swap usage, high temperatures, and potential temp-folder miners
- Common website header/TLS/CORS/exposed-file gaps and hardcoded secrets or unsafe sinks in code
- Known malware domains and brand-lookalike URLs in offline checks and local browser history

**What `guard` cannot catch:**
- Brand-new (zero-day) malware that is not on public lists and uses normal paths
- Malware hidden inside documents, archives, or trusted system binaries
- Brand-new phishing pages on unfamiliar domains not matching brand rules
- User mistakes such as typing a password on a phishing site or running untrusted binaries with `sudo`

Keep your OS updated, keep your firewall enabled, and continue using uBlock Origin and your browser's Safe Browsing protection alongside `guard`.

---

## How guard works

Every `guard` command fits into a simple read -> diagnose -> act loop. Nothing changes your machine automatically, and every module feeds into the same finding format and local `~/.guard/` folder.

```mermaid
flowchart LR
    U["You run guard"] --> C1["Check now: scan, web, code, browse"]
    U --> C2["Watch in background: watch / autostart"]

    C1 --> R["Findings (ID + Level + Fix)"]
    R --> S["Saved report (~/.guard/reports/)"]
    R --> E["guard explain ID (built-in KB / optional local AI)"]
    R --> F["guard fix ID (dry-run; asks y/N with --run)"]

    C2 --> H["~/.guard/health.jsonl + watch.log"]
    H --> W["guard why (peaks, offenders, advice)"]
```

- **Check now:** Commands like `guard scan`, `guard web`, `guard code`, and `guard browse` inspect one target and exit right away.
- **Watch continuously:** `guard watch` wakes every 30 seconds in the foreground, logs anomalies to `watch.log`, and records lightweight CPU/RAM/swap/temp snapshots to `health.jsonl`.
- **Understand and fix:** `guard explain` translates any finding ID into plain steps, and `guard why` reads past samples when your laptop slowed down or froze.

---

## Quick start for new users

**Requirements:**
- Python 3.10 or newer (`psutil`, `rich`, `requests`)
- Linux is fully tested. macOS and Windows are partly supported.
- **Linux-only features:** `guard autostart` (`systemd --user`), host firewall checks (`ufw` / `firewalld` / `nft`), package update checks (`apt` / `dnf`), `journalctl` crash hints in `guard why`, and `guard fix --run`.

**Install steps:**

```bash
git clone <your-repo-url> guard
cd guard
python -m venv .venv
source .venv/bin/activate
pip install -e .
guard --version
```

```text
guard 0.1.0
```

**Optional free extras** (all skipped safely if missing):
- `bandit`, `pip-audit`, `semgrep` for extra static checks in `guard code`
- Local Ollama (`http://127.0.0.1:11434`) for `guard explain --ai` (for example `ollama pull qwen2.5:1.5b`)
- `notify-send` (Linux) or `osascript` (macOS) for `guard watch --notify`

**Free abuse.ch Auth-Key (needed for URLhaus in `guard browse`):**
1. Create a free account at `https://auth.abuse.ch/` and copy your Auth-Key.
2. Save it locally (hidden input, saved with `chmod 600` to `~/.guard/config.ini`):

```bash
guard browse set-key
```

**First two commands to run:**

```bash
guard doctor
guard scan --save
```

---

## Daily routine (2 minutes)

1. Run `guard scan --save` to get an overall score and save a snapshot for `guard explain` / `guard fix`.
2. If you want details on an item, run `guard explain <ID>`.
3. Run `guard doctor` once in a while to verify your blocklists are less than 3 days old.

---

## When my laptop hangs or gets hot

After a freeze or reboot, restart normally and inspect the recorded samples ending at the last sample before the hang:

```bash
guard why --last 60
```

On Linux, `guard why` also reads previous-boot kernel messages automatically (best effort, 10s timeout):

```bash
journalctl -k -b -1 --no-pager -n 300
```

To watch live CPU/RAM usage right now (works even when `guard watch` is not running):

```bash
guard why --live
```

How `guard why` pieces together what happened before a hang or reboot:

```mermaid
flowchart TD
    W["guard watch cycle (every 30s)"] --> LOG["Append snapshot to health.jsonl (auto-trim 3500 -> 3000 lines)"]
    W --> AL["Detect 3-cycle spikes, >=85C heat, 20-cycle CPU miners"]
    AL --> WL["Write alert to watch.log (3600s dedup)"]

    F["Freeze / Overheat / Reboot"] --> Y["Run: guard why --last 60"]
    LOG -->|"Window ends at newest sample"| Y
    WL -->|"Alerts inside window"| Y
    K["journalctl -k -b -1 (OOM / throttling lines)"] --> Y
    Y --> OUT["Peaks + Top 5 Offenders + 5 Worst Moments + Plain Advice"]
```

Why the window ends at the newest sample: if your laptop froze at 14:20 and you only reboot at 18:00, measuring backward from "now" would find nothing. Anchoring at the newest saved line lets `guard why` reconstruct the freeze even hours or days later.

---

## Command reference

| Command | What it does | When to use it |
| ------- | ------------ | -------------- |
| `guard procs` | Lists running processes by RAM or CPU with folder/usage flags | Laptop feels slow or you spot unfamiliar activity |
| `guard net` | Inspects `ESTABLISHED` connections and `LISTEN` ports | Checking what processes talk to the internet or listen on ports |
| `guard startup` | Checks desktop autostart, systemd units, cron, shell hooks | Verifying nothing untrusted runs automatically at boot or login |
| `guard scan` | Runs process, network, startup, and system checks and computes score | Daily 2-minute checkup |
| `guard web URL` | Passive check of your site's headers, TLS, cookies, CORS, and exposed files | Before deploying a web app you own |
| `guard code FOLDER` | Read-only scan of code for secrets, unsafe sinks, and `.env` exposure | While building or reviewing a project |
| `guard watch` | Foreground monitor recording `health.jsonl` and logging alerts | Watching network, startup, and resource spikes over time |
| `guard explain ID` | Plain-English explanation, risk, and steps for any finding ID | Understanding a finding reported by `scan`, `web`, or `code` |
| `guard fix ID` | Dry-run preview (or `--run` execution for safe `ufw`/`apt` commands) | Enabling firewall or updating packages safely |
| `guard browse` | Offline URL checks, URLhaus key setup, read-only history audit | Checking suspicious links or reviewing recent visited domains |
| `guard why` | Summarizes peaks, worst moments, top offenders, journal errors, and advice | Diagnosing a recent hang, spike, or overheating event |
| `guard doctor` | Runs 11 self-checks on environment, keys, caches, and permissions | Setting up `guard` or debugging missing feeds |
| `guard autostart` | Manages `systemd --user` unit for `guard watch` (Linux only) | Running `guard watch` automatically after login |
| `guard --version` | Prints installed `guard` version (`dev` if metadata absent) | Verifying which version is installed |

---

### `guard --help`

Lists every available command and top-level option.

Usage: `guard [--version] [--help] COMMAND`

```text
usage: guard [-h] [--version] COMMAND ...

Personal security and system health CLI.

positional arguments:
  COMMAND
    procs      Analyze running processes
    net        Inspect active network connections
    startup    Inspect startup programs and services
    scan       Run a full read-only security and system health scan
    web        Analyze web and browser security (passive)
    code       Inspect local code for security issues (read-only)
    watch      Monitor network and startup activity in the foreground
    explain    Explain a security finding in plain English
    fix        Preview or run a safe fix for a finding
    browse     Check URLs offline and inspect browser history safely
    doctor     Run read-only self-checks on guard configuration and health
    autostart  Manage systemd user autostart for guard watch (Linux only)
    why        Analyze recorded resource spikes, crashes, and top offender
               processes

options:
  -h, --help   show this help message and exit
  --version    show program's version number and exit
```

How to read it: Any subcommand also supports `<command> --help` to show its own options.

---

### `guard procs`

Shows running processes sorted by RAM or CPU and flags suspicious paths or high resource use.

Usage: `guard procs [--top N] [--sort {ram,cpu}] [--json]`

```text
                     Top 5 Processes (sorted by RAM)
┏━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━┓
┃  PID ┃ Name   ┃ Exe Path                  ┃ RAM (MB) ┃ CPU (%) ┃ Flag ┃
┡━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━┩
│ 5997 │ chrome │ /opt/google/chrome/chrome │    894.0 │     0.0 │ INFO │
│ 8687 │ chrome │ /opt/google/chrome/chrome │    576.6 │     0.0 │ INFO │
│ 8251 │ chrome │ /opt/google/chrome/chrome │    428.8 │     0.0 │ INFO │
│ 4859 │ chrome │ /opt/google/chrome/chrome │    356.3 │     0.0 │ INFO │
│ 6096 │ chrome │ /opt/google/chrome/chrome │    329.3 │     0.0 │ INFO │
└──────┴────────┴───────────────────────────┴──────────┴─────────┴──────┘
Summary: Total processes: 332 | Warnings: 15 | Dangers: 0
```

How to read it: Processes from `/tmp` or `Temp` get `DANGER`, `Downloads` gets `WARNING`, unreadable paths get `WARNING`, and `> 1500 MB` RAM or `> 80%` CPU gets `WARNING`. Add trusted prefixes to `TRUSTED_PATH_PREFIXES` in `modules/procs.py`.

---

### `guard net`

Inspects active `ESTABLISHED` connections and local `LISTEN` ports against the Feodo Tracker blocklist and port/path rules.

Usage: `guard net [--json] [--all] [--listening] [--update-blocklist]`

Active connections (`guard net`, table shortened to 6 rows):

```text
                           Active Network Connections
┏━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━┓
┃ Program         ┃  PID ┃ Remote IP        ┃ Remote Port ┃ Status      ┃ Flag ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━┩
│ app-worker      │ 9255 │ 192.0.2.4        │         443 │ ESTABLISHED │ INFO │
│ app-worker      │ 9255 │ 2001:db8:1::4    │         443 │ ESTABLISHED │ INFO │
│ editor          │ 8857 │ 2001:db8:2::154  │         443 │ ESTABLISHED │ INFO │
│ chrome          │ 4916 │ 2001:db8:3::bc   │        5228 │ ESTABLISHED │ INFO │
│ chrome          │ 4916 │ 2001:db8:4::97dc │         443 │ ESTABLISHED │ INFO │
│ ... (shortened) │      │                  │             │             │      │
└─────────────────┴──────┴──────────────────┴─────────────┴─────────────┴──────┘
Summary: Total connections: 9 | Warnings: 0 | Dangers: 0 | Blocklist IPs: 5
```

Listening ports (`guard net --listening`, table shortened to 8 rows):

```text
                                Listening Ports
┏━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ Program         ┃  PID ┃ Local IP   ┃ Local Port ┃ Status ┃ Flag             ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ ?               │    - │ 127.0.0.54 │         53 │ LISTEN │ INFO: Localhost  │
│                 │      │            │            │        │ only             │
│ ?               │    - │ 127.0.0.53 │         53 │ LISTEN │ INFO: Localhost  │
│                 │      │            │            │        │ only             │
│ ?               │    - │ 127.0.0.1  │        631 │ LISTEN │ INFO: Localhost  │
│                 │      │            │            │        │ only             │
│ ?               │    - │ ::1        │        631 │ LISTEN │ INFO: Localhost  │
│                 │      │            │            │        │ only             │
│ ?               │    - │ 127.0.0.1  │       5432 │ LISTEN │ INFO: Localhost  │
│                 │      │            │            │        │ only             │
│ ?               │    - │ 127.0.0.1  │      11434 │ LISTEN │ INFO: Localhost  │
│                 │      │            │            │        │ only             │
│ editor          │ 8805 │ 127.0.0.1  │      36339 │ LISTEN │ INFO: Localhost  │
│                 │      │            │            │        │ only             │
│ ... (shortened) │      │            │            │        │                  │
└─────────────────┴──────┴─────────────────────────┴────────┴──────────────────┘
Summary: Total connections: 11 | Warnings: 0 | Dangers: 0 | Blocklist IPs: 5
```

How to read it: `127.0.0.1` / `::1` listeners are local-only (`INFO`); `0.0.0.0` / `::` listeners are reachable from the network (`WARNING`). Use `--all` to show private LAN and loopback `ESTABLISHED` connections too.

---

### `guard startup`

Scans autostart desktop entries, systemd service units, crontabs, risky shell init lines, macOS LaunchAgents, and Windows Run/Startup/Scheduled Tasks.

Usage: `guard startup [--json] [--all]`

```text
                          Startup & Persistence Items
┏━━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┓
┃ Source  ┃ Name           ┃ Command       ┃ Modified         ┃ Flag           ┃
┡━━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━┩
│ systemd │ guard-watch.se │ /home/user/an │ 2026-12-11 14:35 │ INFO: Recently │
│         │ rvice          │ aconda3/bin/g │                  │ added or       │
│         │                │ uard watch    │                  │ changed        │
│         │                │ --interval 30 │                  │                │
│         │                │ --qu...       │                  │                │
│ systemd │ ollama.service │ /usr/local/bi │ 2026-12-10 22:10 │ INFO: Recently │
│         │                │ n/ollama      │                  │ added or       │
│         │                │ serve         │                  │ changed        │
└─────────┴────────────────┴───────────────┴──────────────────┴────────────────┘
Summary: Total items: 60 | Warnings: 0 | Dangers: 0
```

How to read it: By default, plain unchanged `INFO` entries are hidden to keep the table short; pass `--all` to list all 60+ items. Temp-folder startups and pipe-to-shell / reverse-shell lines trigger `DANGER`.

---

### `guard scan`

Runs `process`, `network`, `startup`, and `system` checks together, groups repeated findings, and computes your 0–100 health score.

Usage: `guard scan [--json] [--save] [--area {process,network,startup,system}]`

```text
Checking processes...
Checking network...
Checking startup items...
Checking system health...
Guard Scan Report | OS: Linux 6.17.0-20-generic | Host: my-laptop | Time:
2026-12-11 16:10:08
                                    Findings
┏━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ ID      ┃ Level ┃ Title                       ┃ Fix                          ┃
┡━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│         │       │ PROCESS                     │                              │
│ PRC-827 │ INFO  │ 15 processes owned by other │ sudo $(which guard) scan     │
│         │       │ users could not be          │ --area process               │
│         │       │ inspected (run with sudo    │                              │
│         │       │ for a full check)           │                              │
├─────────┼───────┼─────────────────────────────┼──────────────────────────────┤
│         │       │ SYSTEM                      │                              │
│ FW-449  │ INFO  │ Could not check firewall    │ sudo $(which guard) scan     │
│         │       │ (run with sudo)             │ --area system                │
│ SYS-538 │ INFO  │ 14 pending package updates  │ sudo apt update && sudo apt  │
│         │       │                             │ upgrade                      │
│ SYS-604 │ INFO  │ Reboot required             │ Reboot the system when       │
│         │       │                             │ convenient                   │
└─────────┴───────┴─────────────────────────────┴──────────────────────────────┘
Summary: Total findings: 4 | Dangers: 0 | Warnings: 0 | Info: 4
Health Score: 100/100 (Good)
Report saved to: /home/user/.guard/reports/scan-20261211-161008.json
```

How to read it: `INFO` lines such as `FW-449` and `PRC-827` do not lower your score. Exit code is `0` when no `DANGER` finding exists, or `1` if at least one `DANGER` finding was reported.

---

### `guard web`

Passively checks headers, TLS certificates, cookies, CORS, directory listings, mixed content, and common exposed files on a website you own.

Usage: `guard web URL [--json] [--save] [--timeout 8] [--stack {nginx,apache,express,flask}] [--yes-i-own-this]`

Demo target on `127.0.0.1` with exposed `.env` (`DB_PASSWORD=fake123`) and `.git/HEAD` (table shortened to 6 rows):

```text
Guard Web Scan | URL: http://127.0.0.1:18765 | Status: 200 | Time: 5 ms
                             Web Security Findings
┏━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┓
┃ ID      ┃ Level   ┃ Check             ┃ OWASP            ┃ Fix               ┃
┡━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━┩
│ WEB-225 │ DANGER  │ Exposed .env file │ A05:2021         │ nginx: location ~ │
│         │         │                   │ Security         │ /\.(env|git|DS_St │
│         │         │                   │ Misconfiguration │ ore) { deny all;  │
│         │         │                   │ / A01:2021       │ return 404; } ... │
│ WEB-527 │ DANGER  │ Exposed .git/HEAD │ A05:2021         │ nginx: location ~ │
│         │         │ file              │ Security         │ /\.(env|git|DS_St │
│         │         │                   │ Misconfiguration │ ore) { deny all;  │
│         │         │                   │ / A01:2021       │ return 404; } ... │
│ WEB-214 │ WARNING │ Missing           │ A05:2021         │ nginx: add_header │
│         │         │ X-Content-Type-Op │ Security         │ X-Content-Type-Op │
│         │         │ tions: nosniff    │ Misconfiguration │ tions "nosniff"   │
│         │         │                   │                  │ always; ...       │
│ WEB-460 │ WARNING │ Missing           │ A05:2021         │ nginx: add_header │
│         │         │ Content-Security- │ Security         │ Content-Security- │
│         │         │ Policy header     │ Misconfiguration │ Policy ...        │
│ WEB-974 │ WARNING │ Missing           │ A05:2021         │ nginx: add_header │
│         │         │ clickjacking      │ Security         │ X-Frame-Options   │
│         │         │ protection        │ Misconfiguration │ "SAMEORIGIN" ...  │
│ WEB-987 │ WARNING │ Header 'server'   │ A06:2021         │ nginx:            │
│         │         │ leaks version     │ Vulnerable and   │ server_tokens     │
│         │         │ ...               │ Outdated         │ off; ...          │
│         │         │ ... (shortened)   │                  │                   │
└─────────┴─────────┴───────────────────┴──────────────────┴───────────────────┘
Summary: Total findings: 9 | Dangers: 2 | Warnings: 4 | Info: 3
Health Score: 50/100 (At risk)
```

How to read it: `guard web` verifies soft-404 pages and file content before reporting exposed files. Exit codes: `0` no `DANGER`, `1` at least one `DANGER`, `2` refused (missing `--yes-i-own-this` on remote hosts) or unreachable.

---

### `guard code`

Runs a read-only static scan of a project folder for leaked secrets, SQL/command/code injection, XSS sinks, weak crypto, and exposed `.env` files.

Usage: `guard code FOLDER [--json] [--save] [--no-external] [--only {builtin,bandit,audit,semgrep}]`

```text
Guard Code Scan | Folder: /tmp/demo-project | Files scanned: 3
                             Code Security Findings
┏━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ ID      ┃ Level  ┃ Title      ┃ File   ┃ Lines      ┃ OWASP     ┃ Fix        ┃
┡━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ COD-121 │ DANGER │ Dynamic    │ app.py │ 6          │ A03:2021  │ Avoid      │
│         │        │ code       │        │            │ Injection │ eval()/exe │
│         │        │ execution  │        │            │           │ c() on     │
│         │        │ (eval/exec │        │            │           │ untrusted  │
│         │        │ ) in       │        │            │           │ data ...   │
│ COD-157 │ DANGER │ Hardcoded  │ app.py │ 3          │ A07:2021  │ Move       │
│         │        │ secret in  │        │ (SECRET_KE │ Identific │ secrets to │
│         │        │ app.py     │        │ Y =        │ ation and │ environmen │
│         │        │            │        │ "demo****" │ Authentic │ t          │
│         │        │            │        │ )          │ ation     │ variables  │
│ COD-507 │ DANGER │ Possible   │ app.py │ 7          │ A03:2021  │ Pass       │
│         │        │ command    │        │            │ Injection │ arguments  │
│         │        │ injection  │        │            │           │ as a list  │
│         │        │ in app.py  │        │            │           │ with       │
│         │        │            │        │            │           │ shell=Fals │
│         │        │            │        │            │           │ e ...      │
│ COD-840 │ DANGER │ Secrets    │ .env   │ -          │ A05:2021  │ Add '.env' │
│         │        │ file .env  │        │            │ Security  │ to         │
│         │        │ is not     │        │            │ Misconfig │ .gitignore │
│         │        │ ignored by │        │            │ uration   │ and rotate │
│         │        │ git        │        │            │           │ exposed    │
└─────────┴────────┴────────────┴────────┴────────────┴───────────┴────────────┘
Summary: Total findings: 4 | Dangers: 4 | Warnings: 0 | Info: 0
Health Score: 40/100 (At risk)
```

How to read it: Secrets are always masked (`demo****`). Inline `# guard:ignore` or `// guard:ignore` comments suppress a line. Exit codes: `0` no `DANGER`, `1` at least one `DANGER`, `2` missing folder.

---

### `guard watch`

Runs a lightweight foreground loop that watches for new suspicious connections, new open ports, new startup entries, high CPU/RAM/swap streaks, high temperatures, and potential temp-folder miners, while saving one JSON line per cycle to `~/.guard/health.jsonl`.

Usage: `guard watch [--interval N] [--notify] [--once] [--cycles N] [--quiet]`

Sample `watch.log` alert lines:

```text
[16:12:04] WARNING resource: High CPU: chrome 92.4%
[16:15:30] DANGER network: unknown-bin -> 192.0.2.45:4444 (Known malware server (blocklist))
```

How to read it: Cycle 1 builds a silent baseline and logs zero alerts. Any new `WARNING`/`DANGER` event on later cycles is printed once, appended to `~/.guard/watch.log` (rotated at 1 MB), and deduplicated for 3600 seconds.

---

### `guard explain`

Displays a plain-English explanation, attacker risk, false-alarm notes, and fix steps for any finding ID.

Usage: `guard explain ID [--ai] [--model qwen2.5:1.5b] [--json]`

```text
╭──────────────────────────── Explanation: SYS-538 ────────────────────────────╮
│ ID: SYS-538   Level: INFO                                                    │
│ Title: 14 pending package updates                                            │
│ Detail: 14 apt package(s) can be upgraded                                    │
│                                                                              │
│ What it is:                                                                  │
│   Installed system packages have newer security or bug-fix versions          │
│ available.                                                                   │
│                                                                              │
│ Risk:                                                                        │
│   Attackers frequently exploit publicly known flaws in unpatched packages.   │
│                                                                              │
│ Fix steps:                                                                   │
│   1. Refresh package lists with sudo apt update.                             │
│   2. Install pending updates with sudo apt upgrade.                          │
│   3. Re-run guard scan to confirm no updates remain.                         │
│                                                                              │
│ Could be a false alarm if...                                                 │
│   Low-risk if updates are purely minor non-security feature bumps scheduled  │
│ for your next maintenance window.                                            │
╰──────────────────────────────────────────────────────────────────────────────╯
```

How to read it: Searches the newest saved report in `~/.guard/reports/` first (case-insensitively), then falls back to a live scan. Passing `--ai` sends only sanitized finding metadata to local Ollama (`127.0.0.1:11434`).

---

### `guard fix`

Previews remediation steps in dry-run mode or executes safe hardcoded OS fixes when `--run` is confirmed.

Usage: `guard fix ID [--run]`

```text
Dry run (pass --run to execute):
Why: Installed system packages have newer security or bug-fix versions
available.
  Step 1: sudo apt update
  Step 2: sudo apt upgrade
```

How to read it: Without `--run`, nothing executes. Only inactive firewall (`sudo ufw enable`) and pending apt updates (`sudo apt update`, `sudo apt upgrade`) on Linux can execute; all other findings remain advice-only.

---

### `guard browse`

Checks links locally without contacting them, saves your abuse.ch key, and checks local browser history domains read-only.

Usage:
- `guard browse set-key`
- `guard browse check URL [--json]`
- `guard browse history [--days N] [--json]`

Clean link (`guard browse check https://www.wikipedia.org`):

```text
Verdict: SAFE-LOOKING (www.wikipedia.org)
No findings does not guarantee a site is safe.
```

Lookalike link (`guard browse check https://paypal-login.example.com`):

```text
Verdict: SUSPICIOUS (paypal-login.example.com)
                               URL Check Findings
┏━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ ID      ┃ Level   ┃ Finding                   ┃ Explanation / Action         ┃
┡━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ BRW-710 │ WARNING │ Lookalike of brand paypal │ Host                         │
│         │         │                           │ 'paypal-login.example.com'   │
│         │         │                           │ mentions 'paypal' but its    │
│         │         │                           │ registrable domain is        │
│         │         │                           │ 'example.com'. Only enter    │
│         │         │                           │ paypal credentials on its    │
│         │         │                           │ official domain.             │
└─────────┴─────────┴───────────────────────────┴──────────────────────────────┘
No findings does not guarantee a site is safe.
```

Raw IP link (`guard browse check http://45.33.1.2/login`):

```text
Verdict: SUSPICIOUS (45.33.1.2)
                               URL Check Findings
┏━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ ID      ┃ Level   ┃ Finding                   ┃ Explanation / Action         ┃
┡━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ BRW-234 │ WARNING │ URL uses a raw IP address │ Legitimate public websites   │
│         │         │                           │ rarely ask users to visit a  │
│         │         │                           │ bare IP (45.33.1.2). Verify  │
│         │         │                           │ the link before trusting it  │
│         │         │                           │ or entering credentials.     │
│ BRW-673 │ INFO    │ Not encrypted (HTTP)      │ Plain HTTP traffic can be    │
│         │         │                           │ read or modified by anyone   │
│         │         │                           │ on the network. Use https:// │
│         │         │                           │ and avoid sending sensitive  │
│         │         │                           │ data over HTTP.              │
└─────────┴─────────┴───────────────────────────┴──────────────────────────────┘
No findings does not guarantee a site is safe.
```

History check (`guard browse history --days 7`):

```text
Checked 14 browser history file(s) (last 7 days): no risky domains found.
```

When risky domains are present in history, `guard browse history` displays only the domain name (such as `paypal-login.example.com`), visit count, last visit date, severity, and reason, never full URLs or query tokens. Exit codes for `check`: `0` safe/suspicious, `1` `DANGER`, `2` invalid URL.

---

### `guard why`

Explains recent resource spikes, hangs, or overheating using `~/.guard/health.jsonl`, `watch.log`, and previous-boot kernel messages, or captures a fresh 1-second snapshot with `--live`.

Usage: `guard why [--last N] [--live] [--json]`

Historical summary (`guard why`):

```text
╭──────────────────── Resource History Summary ────────────────────╮
│ Samples: 91 | Window: 2026-12-11 15:27:33 -> 2026-12-11 16:12:37 │
│ Peak CPU:  100.0% at 2026-12-11 15:37:57                         │
│ Peak RAM:  80.7% at 2026-12-11 16:11:37                          │
│ Peak Swap: 48.7% at 2026-12-11 16:11:37                          │
│ Peak Temp: 79.0C at 2026-12-11 15:55:33                          │
╰──────────────────────────────────────────────────────────────────╯
         Top Offender Processes
┏━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━┓
┃ Process         ┃ Top-3 Count ┃ Max % ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━┩
│ chrome          │         394 │ 58.8% │
│ antigravity-ide │          52 │ 15.8% │
│ gnome-shell     │          47 │ 14.7% │
│ python          │          12 │ 99.6% │
│ fdm             │           8 │  0.5% │
└─────────────────┴─────────────┴───────┘
                               5 Worst Moments
┏━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━┳━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┓
┃ Time                ┃ CPU % ┃ RAM % ┃ Swap % ┃ Temp C ┃ Top Process        ┃
┡━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━╇━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━┩
│ 2026-12-11 15:39:29 │ 100.0 │  72.3 │   26.8 │   67.0 │ python (99.2% CPU) │
│ 2026-12-11 15:38:28 │ 100.0 │  72.1 │   26.8 │   65.0 │ python (99.4% CPU) │
│ 2026-12-11 15:37:57 │ 100.0 │  71.9 │   26.8 │   65.0 │ python (98.3% CPU) │
│ 2026-12-11 15:38:58 │ 100.0 │  71.7 │   26.8 │   65.0 │ python (99.6% CPU) │
│ 2026-12-11 16:11:37 │   9.5 │  80.7 │   48.7 │   50.0 │ chrome (52.4% CPU) │
└─────────────────────┴───────┴───────┴────────┴────────┴────────────────────┘
No sign of overheating (peak 79 C)
Advice:
  - inspect it with guard procs and guard explain
```

Live snapshot (`guard why --live`):

```text
╭────── Live System Health Snapshot ───────╮
│ Time: 2026-12-11 16:12:38                │
│ CPU: 9.4% | RAM: 78.6% | Swap: 48.6%     │
│ Temp: 50.0C | Load avg: 1.27, 0.85, 0.76 │
╰──────────────────────────────────────────╯
   Current Top Processes
┏━━━━━━━━┳━━━━━━━━━┳━━━━━━━┓
┃ Metric ┃ Process ┃ Usage ┃
┡━━━━━━━━╇━━━━━━━━━╇━━━━━━━┩
│ CPU    │ chrome  │ 18.6% │
│ CPU    │ chrome  │ 12.1% │
│ CPU    │ chrome  │  9.3% │
│ RAM    │ chrome  │ 14.0% │
│ RAM    │ chrome  │ 10.3% │
│ RAM    │ chrome  │  6.8% │
└────────┴─────────┴───────┘
```

How to read it: The window always ends at the newest saved sample (not current clock time), so crash analysis still works after a reboot. If `health.jsonl` has fewer than 20 samples, `guard why` reports the sample count and omits advice.

---

### `guard doctor`

Runs 11 read-only checks on Python, libraries, `~/.guard`, keys, blocklist age/counts, optional tools, saved reports, `watch.pid`, disk usage, and `PATH`.

Usage: `guard doctor [--json]`

```text
                            Guard Doctor Diagnostics
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Check               ┃ Message               ┃ Fix                   ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ OK     │ Python version      │ Python 3.14.6         │                       │
│ OK     │ Required libraries  │ psutil, rich,         │                       │
│        │                     │ requests importable   │                       │
│ OK     │ ~/.guard directory  │ ~/.guard exists,      │                       │
│        │                     │ writable, permissions │                       │
│        │                     │ OK                    │                       │
│ OK     │ abuse.ch key        │ abuse.ch key is       │                       │
│        │                     │ configured (hidden)   │                       │
│ OK     │ Feodo blocklist     │ feodo.txt present (5  │                       │
│        │                     │ IPs)                  │                       │
│ OK     │ URLhaus blocklist   │ urlhaus.txt present   │                       │
│        │                     │ (518 domains)         │                       │
│ OK     │ Optional tools      │ found: bandit,        │ Optional extras only; │
│        │                     │ pip-audit, ollama,    │ install as needed.    │
│        │                     │ notify-send, ufw; not │                       │
│        │                     │ installed (optional): │                       │
│        │                     │ semgrep               │                       │
│ OK     │ Last scan report    │ Latest report:        │                       │
│        │                     │ scan-20261211-161008. │                       │
│        │                     │ json                  │                       │
│ ... (shortened)              │                       │                       │
└────────┴─────────────────────┴───────────────────────┴───────────────────────┘
11 OK, 0 WARN, 0 FAIL
```

How to read it: Exit code is `0` when zero `FAIL` statuses occur (`WARN` still exits `0`), or `1` when Python `< 3.10` or a required library fails.

---

### `guard autostart`

Installs, disables, or checks a user-level `systemd` service (`guard-watch.service`) on Linux.

Usage: `guard autostart {enable,disable,status} [--yes]`

```text
Service: guard-watch.service
  is-active:  active
  is-enabled: enabled
Note: guard watch process is running (PID 22545).
Recent watch.log: (empty)
```

How to read it: On Windows, macOS, or Linux without `systemctl`, `autostart` prints platform advice and exits `0` without changing anything.

---

## How scoring works

`guard scan`, `guard web`, and `guard code` share one scoring rule:

- Start at **100**.
- Deduplicate findings by `(area, key)` so repeated identical items (for example 8 `postgres` worker processes) count once.
- Subtract **15** per unique `DANGER`.
- Subtract **5** per unique `WARNING`, with total `WARNING` deductions capped at **50**.
- `INFO` items subtract **0**.
- Minimum score is **0**.

| Score range | Label   |
| ----------- | ------- |
| `90–100`    | Good    |
| `70–89`     | Fair    |
| `0–69`      | At risk |

How raw findings become a deduplicated score:

```mermaid
flowchart TD
    A["Raw Findings from modules"] --> B["Group by (area, key)"]
    B --> C["Hash (area|key) -> Stable ID (e.g. PRC-827)"]
    B --> D["Count unique items once"]
    D --> E["DANGER: -15 each"]
    D --> F["WARNING: -5 each (max -50 total)"]
    D --> G["INFO: 0 deduction"]
    E --> H["100 - deductions (floor at 0)"]
    F --> H
    G --> H
    H --> I["90+: Good | 70-89: Fair | Below 70: At risk"]
```

Why deduplication and caps matter: if 15 worker processes share the same condition or `code` finds many minor headers, the warning cap keeps small warnings from drowning out critical `DANGER` items.

---

## How finding IDs work

Every finding gets a deterministic ID formatted as `<PREFIX>-NNN`, computed from a SHA-256 hash of `area + "|" + key`. Volatile values such as PIDs or current percentages are excluded from keys, so the same issue keeps the same ID on every run.

| Prefix | Area    |
| ------ | ------- |
| `PRC`  | Process |
| `NET`  | Network |
| `STR`  | Startup |
| `SYS`  | System  |
| `FW`   | Firewall (`system` area) |
| `WEB`  | Web     |
| `COD`  | Code    |
| `BRW`  | Browser (`guard browse`) |

---

## Running it all the time

On Linux with `systemd`, `guard autostart enable` creates a user service (no `sudo`) at `~/.config/systemd/user/guard-watch.service` running:

```ini
[Unit]
Description=Guard personal security watcher

[Service]
ExecStart=/home/user/.venv/bin/guard watch --interval 30 --quiet --notify
Restart=on-failure
RestartSec=30
Nice=10
NoNewPrivileges=yes

[Install]
WantedBy=default.target
```

- **Check service status and logs:**
  ```bash
  guard autostart status
  journalctl --user -u guard-watch
  ```
- **Stop and remove the unit file:**
  ```bash
  guard autostart disable
  ```
- User units start after you log in. Whenever you pull updates or edit `guard`, restart the background watcher:
  ```bash
  systemctl --user restart guard-watch
  ```

---

## Safety and privacy

- **Read-only by default:** Everything is read-only except `guard fix --run` (restricted to a hardcoded allowlist: `sudo ufw enable` and `sudo apt update` / `sudo apt upgrade`, always asking `[y/N]`) and `guard autostart` (asks confirmation and only writes/deletes `~/.config/systemd/user/guard-watch.service`).
- **Local AI boundary:** `guard explain --ai` talks only to `http://127.0.0.1:11434/api/generate`, sends truncated/masked finding titles and built-in knowledge text only, never sends raw source files/headers/URLs, and strips any code blocks or shell commands from model responses.
- **Secret protection:** Hardcoded secrets detected by `guard code` and keys handled by `guard browse` / `guard explain` are masked with `****` (both raw and URL-encoded forms).
- **Browser history privacy:** `guard browse history` copies Chrome/Firefox databases to a temp file, opens the copy read-only (`?mode=ro`), deletes the copy in `finally`, and displays domains only—never full URLs or query parameters.
- **Network calls:** `guard` makes zero telemetry calls. Outbound requests occur only for updating Feodo/URLhaus lists, scanning the URL you pass to `guard web`, and optional local Ollama on `127.0.0.1`.

Where data stays vs the only external requests `guard` ever makes:

```mermaid
flowchart LR
    subgraph Local ["Your Laptop (stays private)"]
        P["psutil / files / systemd / code"]
        BH["Browser SQLite -> temp read-only copy -> deleted"]
        GD["~/.guard/ (config.ini chmod 600, health.jsonl, reports)"]
        OL["Optional Ollama (127.0.0.1:11434 only, masked text)"]
    end

    subgraph Network ["Outbound Network (only these 3)"]
        FE["feodotracker.abuse.ch (IP list, every 24h)"]
        UH["urlhaus-api.abuse.ch (domain list with key, every 24h)"]
        WEB["Explicit URL passed to guard web"]
    end

    Local -->|"No telemetry / no URL history sent"| Network
```

Files stored in `~/.guard/` (using `SUDO_USER` so `sudo` writes to your user folder rather than `/root`):

| File / Folder | Purpose |
| ------------- | ------- |
| `~/.guard/config.ini` | Your abuse.ch Auth-Key (`chmod 600`; never commit to git) |
| `~/.guard/trusted-domains.txt` | Optional domain allowlist (one per line, `#` comments allowed) |
| `~/.guard/blocklists/feodo.txt` | Cached Feodo Tracker malware IP list |
| `~/.guard/blocklists/custom.txt` | Optional custom IP blocklist for `guard net` |
| `~/.guard/blocklists/urlhaus.txt` | Cached URLhaus malware hostfile (kept separate from IP list) |
| `~/.guard/reports/scan-*.json` | Saved scan reports created with `--save` |
| `~/.guard/health.jsonl` | Rolling resource samples (auto-trimmed to 3000 lines past 3500) |
| `~/.guard/watch.pid`, `watch.log` | Active watcher PID guard and alert log (rotated at 1 MB) |
| `~/.guard/fix.log` | Timestamp and exit code log of `guard fix --run` actions |

---

## Legal and responsible use

Scan only computers, local projects, and websites that you own or have explicit permission to audit. Running security scans against third-party websites or networks without authorization may violate local laws and hosting terms of service. To prevent accidents, `guard web` refuses non-local targets with exit code `2` unless you pass `--yes-i-own-this`.

---

## Troubleshooting

- **`sudo guard scan` says `command not found` (Anaconda or virtualenv):** `sudo` resets `PATH`. Run the full resolved path instead:
  ```bash
  sudo $(which guard) scan
  ```
- **HTTP `410` from URLhaus:** Anonymous URLhaus exports were retired. Register a free key at `https://auth.abuse.ch/` and save it with `guard browse set-key`.
- **Empty threat list or offline startup:** A bad or short URLhaus download never overwrites a working `urlhaus.txt`. Check `guard doctor` or run `guard net --update-blocklist`.
- **Chrome history locked:** Make sure you use `guard browse history` rather than opening SQLite files directly; `guard` always reads from a temporary copy.
- **`Another guard watch instance is running`:** Only one watcher can hold `~/.guard/watch.pid`. Stop the existing process (or `guard autostart disable` if managed by systemd) before starting a new one.
- **Ollama `Local AI not available`:** Start Ollama (`ollama serve`) and pull the model (`ollama pull qwen2.5:1.5b`), or omit `--ai` to use the built-in offline explanations.
- **Systemd service shows active but keeps restarting:** Stop any manual `guard watch` process holding `~/.guard/watch.pid`, then run `systemctl --user restart guard-watch`.

---

## Known limits

- Non-root scans cannot inspect `exe` paths of processes owned by other users or check `ufw`/`nftables` firewall state cleanly without `sudo`.
- `guard code` built-in rules use line-by-line regular expressions rather than full AST/taint analysis; install `bandit` and `semgrep` for deeper scanning.
- `guard browse` uses heuristic URL patterns and static threat lists—no findings does not guarantee a site is safe.
- `guard fix --run` automates only Linux `ufw` and `apt` remediation; other findings require manual config changes.
- `guard autostart` supports Linux `systemd --user` only.

---

## Run the tests

```bash
python -m pytest -v
```

All 130 offline unit tests pass using mocked processes, sockets, HTTP responses, and temporary folders (never modifying the live system or real home directory).

---

## Project layout

```text
guard/
  guard.py                  CLI entry point and subcommand parser
  pyproject.toml            Package config and 'guard' console script
  requirements.txt          Runtime and test dependencies
  pytest.ini                Pytest configuration
  LICENSE                   MIT License
  .gitignore                Git ignore rules
  modules/
    autostart.py            Linux systemd --user service manager
    blocklist.py            Feodo Tracker IP blocklist cache
    browse.py               Offline URL rules, key setup, and history audit
    code.py                 Read-only code scanner and external tool wrappers
    doctor.py               11 read-only setup and cache self-checks
    explain.py              Plain-English finding explanations
    findings.py             Finding dataclass, deterministic IDs, grouping, scoring
    fix.py                  Dry-run preview and allowlisted Linux fixes
    health.py               Resource sampling, health.jsonl, alerts, and 'why'
    knowledge.py            Offline security finding knowledge base
    llm.py                  Optional local-only Ollama client (127.0.0.1:11434)
    net.py                  Network connection and listening port analysis
    procs.py                Process inspection and temp/downloads rules
    scan.py                 Unified multi-area system health scan
    startup.py              Cross-platform persistence inspection
    syscheck.py             Firewall, updates, disk, memory, SSH, UID checks
    utils.py                Shared Rich console, severity colors, masking, SUDO_USER
    watch.py                Foreground monitoring loop and alert dedup
    web.py                  Passive web security scanner
  tests/                    Pytest suites (130 tests)
```

---

## Credits

Built using free, open tools and public community data:
- [abuse.ch](https://abuse.ch/) (Feodo Tracker and URLhaus threat lists)
- [OWASP Top 10](https://owasp.org/Top10/)
- [psutil](https://github.com/giampaolo/psutil), [rich](https://github.com/Textualize/rich), and [requests](https://requests.readthedocs.io/)
- Optional scanners and local LLM integrations: Bandit, pip-audit, Semgrep, and Ollama

---

## License

MIT License — see [LICENSE](LICENSE).

"""Built-in plain-English knowledge base for guard security findings."""

from __future__ import annotations

from dataclasses import dataclass

from modules.findings import Finding
from modules.utils import mask_secrets_in_text


@dataclass(frozen=True, slots=True)
class KnowledgeEntry:
    """Structured explanation and remediation steps for a finding category."""

    what: str
    risk: str
    steps: tuple[str, ...]
    severity_note: str


# Keyed by finding key prefix (matched longest-prefix first).
KNOWLEDGE_BASE: dict[str, KnowledgeEntry] = {
    # System checks
    "firewall": KnowledgeEntry(
        what="Your host firewall is disabled or could not be checked without root permissions.",
        risk="Without an active firewall, any service listening on your machine can be reached directly over the network.",
        steps=(
            "Check current firewall rules with sudo ufw status.",
            "Enable the firewall using guard fix or sudo ufw enable.",
            "Verify only needed ports are allowed.",
        ),
        severity_note="It is a false alarm if an external hardware or cloud firewall protects this machine, or if you ran without sudo.",
    ),
    "pending-updates": KnowledgeEntry(
        what="Installed system packages have newer security or bug-fix versions available.",
        risk="Attackers frequently exploit publicly known flaws in unpatched packages.",
        steps=(
            "Refresh package lists with sudo apt update.",
            "Install pending updates with sudo apt upgrade.",
            "Re-run guard scan to confirm no updates remain.",
        ),
        severity_note="Low-risk if updates are purely minor non-security feature bumps scheduled for your next maintenance window.",
    ),
    "swap-high": KnowledgeEntry(
        what="The operating system is actively using a large portion of disk swap space.",
        risk="Heavy swapping slows down the machine and can cause security tools or services to stall.",
        steps=(
            "Run guard procs --sort ram to find memory-heavy programs.",
            "Close unused browsers, containers, or background apps.",
        ),
        severity_note="Normal during large builds, virtual machine runs, or data processing tasks.",
    ),
    "ram-high": KnowledgeEntry(
        what="System RAM usage is above 90 percent.",
        risk="Running out of memory can crash critical services or trigger the out-of-memory killer.",
        steps=(
            "Run guard procs --sort ram to identify top memory consumers.",
            "Close or restart programs that are leaking or hoarding RAM.",
        ),
        severity_note="Expected temporarily during heavy compilation or video/ML workloads.",
    ),
    "disk-": KnowledgeEntry(
        what="A mounted disk partition is almost out of free space.",
        risk="Full disks can stop security logs from writing and cause system or database failures.",
        steps=(
            "Check which folders use the most space on the mountpoint.",
            "Remove old logs, caches, or unused files.",
            "Re-check disk usage with df -h.",
        ),
        severity_note="Read-only media or intentionally full archive partitions can be ignored.",
    ),
    "reboot-required": KnowledgeEntry(
        what="A recent system or kernel update requires a reboot to take effect.",
        risk="Until you reboot, the system continues running the older unpatched kernel or libraries.",
        steps=(
            "Save open work in running applications.",
            "Reboot the machine when convenient.",
        ),
        severity_note="Safe to defer briefly until your current work session finishes.",
    ),
    "ssh-permit-root-login": KnowledgeEntry(
        what="The SSH server allows logging in directly as the root administrator account.",
        risk="Automated bots constantly brute-force the root account over SSH.",
        steps=(
            "Open /etc/ssh/sshd_config and set PermitRootLogin no.",
            "Reload the SSH service and test login with a normal user plus sudo.",
        ),
        severity_note="Only acceptable on isolated lab machines with strict key-only access.",
    ),
    "ssh-password-auth": KnowledgeEntry(
        what="The SSH server accepts password logins instead of requiring SSH keys.",
        risk="Attackers can run password-guessing attacks against exposed SSH ports.",
        steps=(
            "Set up SSH key authentication for your user account first.",
            "Set PasswordAuthentication no in /etc/ssh/sshd_config and reload sshd.",
        ),
        severity_note="Low risk if SSH is strictly unreachable from outside your local machine.",
    ),
    "uid0-": KnowledgeEntry(
        what="An account other than root has user ID 0 in /etc/passwd.",
        risk="Any UID 0 account has full unrestricted root privileges and is a common backdoor technique.",
        steps=(
            "Inspect /etc/passwd and check who created the UID 0 account.",
            "Remove the account or change its UID if it is unauthorized.",
        ),
        severity_note="Occasionally created intentionally for legacy rescue accounts like 'toor'.",
    ),
    "windows-defender-off": KnowledgeEntry(
        what="Windows Defender real-time antivirus protection is turned off.",
        risk="Malicious files downloaded or executed on the system will not be blocked automatically.",
        steps=(
            "Open Windows Security -> Virus & threat protection.",
            "Turn Real-time protection back on.",
        ),
        severity_note="Normal if another trusted third-party antivirus replaced Defender.",
    ),
    "windows-firewall-off": KnowledgeEntry(
        what="Windows Firewall is disabled on one or more network profiles.",
        risk="Local services become exposed to other devices on public or private networks.",
        steps=(
            "Open Windows Security -> Firewall & network protection.",
            "Enable the firewall for Domain, Private, and Public profiles.",
        ),
        severity_note="Rarely needed off if managed by a third-party endpoint firewall.",
    ),
    # Process keys
    "other-users-access-denied": KnowledgeEntry(
        what="Some processes belong to other OS users, so guard could not read their binary paths without root.",
        risk="Usually normal OS separation, though hidden binaries running as other users cannot be verified.",
        steps=(
            "Re-run guard scan with sudo if you want to inspect all system users.",
            "Check unexpected service users with ps aux.",
        ),
        severity_note="This is normal whenever guard runs as a regular user on Linux or macOS.",
    ),
    # Network keys
    "tcp:": KnowledgeEntry(
        what="A service is listening on a network interface reachable from outside localhost.",
        risk="Other devices on your LAN or the internet may be able to connect to this port.",
        steps=(
            "Check which program owns the listening port using guard net --listening.",
            "Bind the service to 127.0.0.1 if only local access is needed, or block the port in your firewall.",
        ),
        severity_note="Normal for web servers, file shares, or services you intentionally expose.",
    ),
    "udp:": KnowledgeEntry(
        what="A program is listening on a UDP port on a network interface.",
        risk="Exposed UDP services can sometimes be reached or abused by other machines on the network.",
        steps=(
            "Identify the program using guard net --listening.",
            "Restrict access with your firewall if external access is not intended.",
        ),
        severity_note="Normal for mDNS, DHCP, or local discovery services.",
    ),
    "listen-": KnowledgeEntry(
        what="A program is listening for incoming network connections on all interfaces.",
        risk="If unauthenticated or unpatched, attackers on the network can target the service.",
        steps=(
            "Confirm the service is intentional.",
            "Bind to 127.0.0.1 or block the port with your firewall.",
        ),
        severity_note="Intentional when hosting a server for other devices.",
    ),
    # Web checks
    "exposed-env": KnowledgeEntry(
        what="Your web server is serving a .env file publicly over HTTP/HTTPS.",
        risk="Attackers can download database passwords, API keys, and signing secrets in one request.",
        steps=(
            "Block access to dotfiles (such as /.env) in your web server configuration.",
            "Rotate all secrets that were inside the exposed .env file.",
        ),
        severity_note="Only a false alarm if the file contains dummy test values on a private mock server.",
    ),
    "exposed-git": KnowledgeEntry(
        what="Your web server exposes the .git directory to visitors.",
        risk="Attackers can reconstruct your entire source code repository and inspect commit history for secrets.",
        steps=(
            "Deny public HTTP access to /.git in nginx, Apache, or static middleware.",
            "Deploy only build artifacts without copying the .git folder.",
        ),
        severity_note="Never safe to expose in production.",
    ),
    "cors-unsafe": KnowledgeEntry(
        what="The server reflects untrusted Origin headers or combines wildcard * with credentials.",
        risk="Malicious websites can make authenticated requests from a victim's browser and steal private data.",
        steps=(
            "Allow only an explicit list of trusted origin domains in Access-Control-Allow-Origin.",
            "Never pair Access-Control-Allow-Credentials: true with wildcard or unvalidated origins.",
        ),
        severity_note="Only safe if the endpoint serves strictly public, unauthenticated data without credentials.",
    ),
    "cors-reflect": KnowledgeEntry(
        what="The server reflects arbitrary Origin headers in CORS responses.",
        risk="Any malicious site can read responses from your API using a logged-in visitor's browser.",
        steps=(
            "Check Origin against a strict allowlist of trusted domains.",
            "Disable Access-Control-Allow-Credentials unless explicitly needed.",
        ),
        severity_note="Safe only for completely public read-only APIs.",
    ),
    "header-missing-csp": KnowledgeEntry(
        what="The page does not send a Content-Security-Policy (CSP) header.",
        risk="If an attacker injects script tags (XSS), the browser has no policy stopping them from running.",
        steps=(
            "Add a Content-Security-Policy header starting with default-src 'self'.",
            "Test your pages to verify legitimate scripts and styles still load.",
        ),
        severity_note="Pure JSON APIs that never render HTML in browsers do not need CSP.",
    ),
    "header-missing-hsts": KnowledgeEntry(
        what="The HTTPS response does not include a Strict-Transport-Security header.",
        risk="Attackers on Wi-Fi networks can intercept a user's first unencrypted HTTP visit before redirection.",
        steps=(
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.",
            "Ensure all subdomains support HTTPS before adding includeSubDomains.",
        ),
        severity_note="Not needed on local development servers.",
    ),
    "header-missing-clickjacking": KnowledgeEntry(
        what="Neither X-Frame-Options nor CSP frame-ancestors is set.",
        risk="Attackers can load your site inside an invisible iframe to trick users into clicking hidden buttons.",
        steps=(
            "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.",
            "Verify embedded widgets still work if your site is meant to be framed.",
        ),
        severity_note="Only intentional if your site is designed to be embedded on third-party sites.",
    ),
    "header-missing-nosniff": KnowledgeEntry(
        what="The X-Content-Type-Options: nosniff header is missing.",
        risk="Browsers may guess the MIME type of uploaded files and execute them as scripts.",
        steps=(
            "Add X-Content-Type-Options: nosniff to all HTTP responses.",
            "Serve user uploads with accurate Content-Type headers.",
        ),
        severity_note="Low risk on static sites with no user uploads.",
    ),
    "cookie-": KnowledgeEntry(
        what="A cookie is missing HttpOnly, Secure, or SameSite security flags.",
        risk="Missing flags expose session cookies to JavaScript theft (XSS), plaintext sniffing, or CSRF attacks.",
        steps=(
            "Mark session cookies with HttpOnly, Secure (on HTTPS), and SameSite=Lax or Strict.",
            "Re-test login flows after adding the flags.",
        ),
        severity_note="Non-sensitive UI preference cookies may intentionally omit HttpOnly.",
    ),
    # Code checks
    "hardcoded-secret": KnowledgeEntry(
        what="A password, API key, or private token appears directly inside source code.",
        risk="Anyone with access to the code, repo history, or build artifacts can steal the credential.",
        steps=(
            "Remove the hardcoded secret from source code.",
            "Load it from environment variables or a secret manager instead.",
            "Rotate the exposed key immediately if it was ever committed to git.",
        ),
        severity_note="It is a false alarm if the value is purely a dummy test string in unit tests.",
    ),
    "secret:": KnowledgeEntry(
        what="A password, API key, or private token appears directly inside source code.",
        risk="Anyone with access to the code, repo history, or build artifacts can steal the credential.",
        steps=(
            "Remove the hardcoded secret from source code.",
            "Load it from environment variables or a secret manager instead.",
            "Rotate the exposed key immediately if it was ever committed to git.",
        ),
        severity_note="It is a false alarm if the value is purely a dummy test string in unit tests.",
    ),
    "sql-injection": KnowledgeEntry(
        what="A SQL query appears to be built by concatenating or formatting variables directly into the query string.",
        risk="Attackers can manipulate input to read, alter, or delete database tables.",
        steps=(
            "Replace string concatenation or f-strings with parameterized placeholders (%s or ?).",
            "Pass user values as a tuple/list argument to execute() or query().",
        ),
        severity_note="Safe only if the interpolated string comes from fixed, hardcoded constants rather than user input.",
    ),
    "sqli:": KnowledgeEntry(
        what="A SQL query appears to be built by concatenating or formatting variables directly into the query string.",
        risk="Attackers can manipulate input to read, alter, or delete database tables.",
        steps=(
            "Replace string concatenation or f-strings with parameterized placeholders (%s or ?).",
            "Pass user values as a tuple/list argument to execute() or query().",
        ),
        severity_note="Safe only if the interpolated string comes from fixed, hardcoded constants rather than user input.",
    ),
    "shell-true": KnowledgeEntry(
        what="A command is executed through a shell (shell=True, os.system, or child_process.exec).",
        risk="If any part of the command contains user input, an attacker can run arbitrary OS commands.",
        steps=(
            "Use subprocess.run([...], shell=False) with an argument list instead of a single command string.",
            "Validate and restrict any user-supplied arguments against an allowlist.",
        ),
        severity_note="Safe only when the command and all arguments are completely static constants.",
    ),
    "cmdi:": KnowledgeEntry(
        what="A command is executed through a shell (shell=True, os.system, or child_process.exec).",
        risk="If any part of the command contains user input, an attacker can run arbitrary OS commands.",
        steps=(
            "Use subprocess.run([...], shell=False) with an argument list instead of a single command string.",
            "Validate and restrict any user-supplied arguments against an allowlist.",
        ),
        severity_note="Safe only when the command and all arguments are completely static constants.",
    ),
    "eval": KnowledgeEntry(
        what="The code calls eval() or exec(), which compiles and runs strings as program code.",
        risk="Passing untrusted input into eval() or exec() gives attackers full code execution.",
        steps=(
            "Replace eval()/exec() with safe parsers such as json.loads() or ast.literal_eval().",
            "Refactor dynamic dispatch to use a dictionary mapping allowed names to functions.",
        ),
        severity_note="Safe only if the argument is a hardcoded literal with zero external input.",
    ),
    "code-exec:": KnowledgeEntry(
        what="The code calls eval() or exec(), which compiles and runs strings as program code.",
        risk="Passing untrusted input into eval() or exec() gives attackers full code execution.",
        steps=(
            "Replace eval()/exec() with safe parsers such as json.loads() or ast.literal_eval().",
            "Refactor dynamic dispatch to use a dictionary mapping allowed names to functions.",
        ),
        severity_note="Safe only if the argument is a hardcoded literal with zero external input.",
    ),
    "innerhtml": KnowledgeEntry(
        what="The code writes HTML directly to a sink such as innerHTML, document.write, or |safe.",
        risk="Unsanitized user text inserted into raw HTML sinks causes Cross-Site Scripting (XSS).",
        steps=(
            "Use textContent or auto-escaping template variables instead of raw HTML insertion.",
            "Sanitize with a trusted sanitizer library if rich HTML is strictly required.",
        ),
        severity_note="Safe if the rendered string is strictly hardcoded or already sanitized.",
    ),
    "xss-sink:": KnowledgeEntry(
        what="The code writes HTML directly to a sink such as innerHTML, document.write, or |safe.",
        risk="Unsanitized user text inserted into raw HTML sinks causes Cross-Site Scripting (XSS).",
        steps=(
            "Use textContent or auto-escaping template variables instead of raw HTML insertion.",
            "Sanitize with a trusted sanitizer library if rich HTML is strictly required.",
        ),
        severity_note="Safe if the rendered string is strictly hardcoded or already sanitized.",
    ),
    "verify-false": KnowledgeEntry(
        what="TLS certificate verification is disabled (verify=False or rejectUnauthorized: false).",
        risk="Attackers on the network can intercept and modify HTTPS requests undetected.",
        steps=(
            "Remove verify=False / rejectUnauthorized: false.",
            "Install the proper CA bundle instead of disabling certificate checks.",
        ),
        severity_note="Acceptable only in isolated offline test scripts against throwaway servers.",
    ),
    "tls-off:": KnowledgeEntry(
        what="TLS certificate verification is disabled (verify=False or rejectUnauthorized: false).",
        risk="Attackers on the network can intercept and modify HTTPS requests undetected.",
        steps=(
            "Remove verify=False / rejectUnauthorized: false.",
            "Install the proper CA bundle instead of disabling certificate checks.",
        ),
        severity_note="Acceptable only in isolated offline test scripts against throwaway servers.",
    ),
    "debug-mode": KnowledgeEntry(
        what="Application debug mode is enabled (debug=True or DEBUG = True).",
        risk="Debug pages often expose stack traces, environment variables, and interactive consoles.",
        steps=(
            "Set debug=False / DEBUG = False in production settings.",
            "Load debug flags from an environment variable that defaults to False.",
        ),
        severity_note="Fine during local development as long as production disables it.",
    ),
    "weak-hash": KnowledgeEntry(
        what="The code uses MD5 or SHA-1, which are cryptographically broken hashing algorithms.",
        risk="Attackers can crack MD5/SHA-1 password hashes quickly or forge collisions.",
        steps=(
            "Use bcrypt or argon2 when hashing passwords.",
            "Use SHA-256 or SHA-512 for integrity checks or non-password digests.",
        ),
        severity_note="Acceptable only for non-security checksums such as cache keys.",
    ),
    "env-committed:": KnowledgeEntry(
        what="A .env file containing KEY=VALUE settings is not ignored by .gitignore.",
        risk="Running git add could commit your secrets into repository history where others can read them.",
        steps=(
            "Add .env to your .gitignore file.",
            "If already committed, remove it from git history and rotate all secrets inside.",
        ),
        severity_note="Safe only if the .env file contains no real credentials and is a public template.",
    ),
}

# Fallback substring matches for composite keys (such as "<proc_name>:<reason>" or "<source>:<name>:<reason>").
_REASON_TO_KNOWLEDGE: tuple[tuple[str, KnowledgeEntry], ...] = (
    (
        "temp folder",
        KnowledgeEntry(
            what="A program or startup entry runs directly from a temporary folder (/tmp or Temp).",
            risk="Attackers frequently drop and launch malware from writable temporary directories.",
            steps=(
                "Verify whether you intentionally started this program.",
                "Stop the process or remove the startup entry and delete unknown temporary binaries.",
            ),
            severity_note="False alarm only if you intentionally run a temporary build or installer script.",
        ),
    ),
    (
        "downloads folder",
        KnowledgeEntry(
            what="A program is running straight out of a Downloads folder.",
            risk="Downloaded installers or scripts may be unverified or run without proper OS isolation.",
            steps=(
                "Confirm the program is legitimate software you intended to run.",
                "Move trusted portable apps to a standard folder or add them to guard's allowlist.",
            ),
            severity_note="Common false alarm for portable apps launched from Downloads.",
        ),
    ),
    (
        "cannot read program path",
        KnowledgeEntry(
            what="Guard could not read the executable path for a process belonging to your user.",
            risk="A process hiding or losing its executable link can indicate a deleted binary or unusual privilege setup.",
            steps=(
                "Inspect the PID and command line using ps -fp <PID>.",
                "Stop the process if you do not recognize it.",
            ),
            severity_note="Can happen for setuid helpers or short-lived exiting processes.",
        ),
    ),
    (
        "high resource usage",
        KnowledgeEntry(
            what="A process is using unusually high RAM (>1500 MB) or CPU (>80%).",
            risk="Runaway processes or unauthorized cryptominers can exhaust system resources.",
            steps=(
                "Check the process name and path with guard procs.",
                "Close or restart the program if the load is unexpected.",
            ),
            severity_note="Normal for browsers, IDEs, compilers, or games.",
        ),
    ),
    (
        "risky command pattern",
        KnowledgeEntry(
            what="A startup entry or shell config contains a suspicious command such as curl piped to bash or a reverse shell.",
            risk="Persistence entries with download-and-execute or shell commands give attackers automatic re-entry on boot or login.",
            steps=(
                "Inspect the referenced crontab, service, or shell rc file.",
                "Remove the suspicious command line immediately if you did not add it.",
            ),
            severity_note="Only safe if you deliberately wrote that command yourself.",
        ),
    ),
    (
        "target file is missing",
        KnowledgeEntry(
            what="A startup entry points to a file or program that no longer exists on disk.",
            risk="Leftover startup entries add clutter and could be abused if an attacker places a file at that missing path.",
            steps=(
                "Open the listed startup source (desktop file, systemd unit, or registry key).",
                "Remove the broken startup entry if the app was uninstalled.",
            ),
            severity_note="Harmless leftover after an incomplete uninstall, though still worth cleaning up.",
        ),
    ),
    (
        "blocklist",
        KnowledgeEntry(
            what="Your machine has an active connection to an IP address on the Feodo Tracker malware blocklist.",
            risk="The remote server is associated with botnets, command-and-control traffic, or malware distribution.",
            steps=(
                "Identify the local program and PID shown in guard net.",
                "Terminate the unknown program, block the IP in your firewall, and run a full guard scan.",
            ),
            severity_note="Rare false positive if a cloud IP was recently reassigned from an old botnet host.",
        ),
    ),
    (
        "suspicious port",
        KnowledgeEntry(
            what="A connection targets a remote port commonly used by backdoors or reverse shells (such as 4444 or 1337).",
            risk="Unauthorized outbound connections on these ports often indicate remote access tools or C2 shells.",
            steps=(
                "Check which program opened the connection with guard net.",
                "Terminate the process if you did not start it.",
            ),
            severity_note="Can be normal for IRC (6667), Tor, or custom developer test servers.",
        ),
    ),
)


def get_knowledge(finding: Finding) -> KnowledgeEntry:
    """Return the best matching KnowledgeEntry for finding, or fall back to its own fields."""
    key = finding.key.strip()
    if key in KNOWLEDGE_BASE:
        return KNOWLEDGE_BASE[key]

    # Longest prefix match so specific keys (e.g. 'exposed-env') beat shorter prefixes ('exposed-').
    best_prefix = ""
    for prefix in KNOWLEDGE_BASE:
        if key.startswith(prefix) and len(prefix) > len(best_prefix):
            best_prefix = prefix
    if best_prefix:
        return KNOWLEDGE_BASE[best_prefix]

    combined = f"{key} {finding.title}".lower()
    for marker, entry in _REASON_TO_KNOWLEDGE:
        if marker in combined:
            return entry

    safe_detail = mask_secrets_in_text(finding.detail) or finding.title
    safe_fix = mask_secrets_in_text(finding.fix) or "Review this finding and apply the recommended fix."
    return KnowledgeEntry(
        what=mask_secrets_in_text(finding.title),
        risk=safe_detail,
        steps=(safe_fix,),
        severity_note="Verify whether this behavior is expected in your environment.",
    )


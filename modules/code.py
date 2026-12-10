"""Read-only static code and dependency security scanner."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules.findings import (
    Finding,
    calculate_score,
    create_finding,
    get_score_color,
    group_findings,
)
from modules.scan import get_reports_dir
from modules.utils import (
    SEVERITY_COLORS,
    SEVERITY_PRIORITY,
    Severity,
    console,
    format_flag,
)

SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".git",
        "venv",
        ".venv",
        "env",
        "__pycache__",
        "dist",
        "build",
        ".idea",
        ".vscode",
    }
)

ALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".php",
        ".html",
        ".env",
        ".yml",
        ".yaml",
        ".json",
        ".sh",
    }
)

PY_AND_JS_EXTS: frozenset[str] = frozenset({".py", ".js", ".jsx", ".ts", ".tsx"})
ALL_EXTS: frozenset[str] = frozenset({"*"})

MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_FILES = 5000
ONLY_CHOICES: tuple[str, ...] = ("builtin", "bandit", "audit", "semgrep")

GUARD_IGNORE_RE = re.compile(r"(?:#|//)\s*guard:ignore\b", re.IGNORECASE)
SECRET_PLACEHOLDERS: tuple[str, ...] = (
    "changeme",
    "your_",
    "xxx",
    "<",
    "example",
    "${",
    "os.environ",
    "getenv",
)

# Secret detection patterns (Rule 1).
SECRET_ASSIGN_RE = re.compile(
    r"\b[A-Za-z0-9_]*(?:password|passwd|secret|api_key|apikey|token|private_key)[A-Za-z0-9_]*\b"
    r"\s*[:=]\s*(['\"])([^'\"\n]{6,})\1",
    re.IGNORECASE,
)
AWS_KEY_RE = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
PRIVATE_KEY_RE = re.compile(r"(-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)")
GITHUB_TOKEN_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{30,})\b")

ENV_KEY_VALUE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=\s*.+$")


@dataclass(frozen=True, slots=True)
class CodeRule:
    """Single regex-based static analysis rule."""

    rule_id: str
    pattern: re.Pattern[str]
    languages: frozenset[str]
    level: Severity
    title: str
    ref: str
    fix: str


# Built-in rules 2-11 (Rule 1 secret masking & Rule 12 .env checks run alongside).
CODE_RULES: tuple[CodeRule, ...] = (
    CodeRule(
        rule_id="sqli",
        pattern=re.compile(
            r"(?:"
            r"\b(?:execute|query)\s*\([^\n]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*(?:\+|['\"]\s*%|\.format\s*\()"
            r"|"
            r"\b(?:execute|query)\s*\(\s*f['\"][^'\"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b"
            r")",
            re.IGNORECASE,
        ),
        languages=ALL_EXTS,
        level=Severity.DANGER,
        title="Possible SQL injection",
        ref="A03:2021 Injection",
        fix="Use parameterized queries, e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
    ),
    CodeRule(
        rule_id="cmdi",
        pattern=re.compile(
            r"(?:"
            r"\bshell\s*=\s*True\b"
            r"|"
            r"\bos\.system\s*\(\s*(?:f['\"]|['\"][^'\"\n]*['\"]\s*\+|[A-Za-z_][A-Za-z0-9_]*)"
            r"|"
            r"\bchild_process\.exec\s*\(\s*(?:`[^`\n]*\$\{|['\"][^'\"\n]*['\"]\s*\+|[A-Za-z_][A-Za-z0-9_]*)"
            r")"
        ),
        languages=ALL_EXTS,
        level=Severity.DANGER,
        title="Possible command injection",
        ref="A03:2021 Injection",
        fix="Pass arguments as a list with shell=False (e.g. subprocess.run(['cmd', arg]))",
    ),
    CodeRule(
        rule_id="code-exec",
        pattern=re.compile(r"(?<!\.)\b(?:eval|exec)\s*\("),
        languages=PY_AND_JS_EXTS,
        level=Severity.DANGER,
        title="Dynamic code execution (eval/exec)",
        ref="A03:2021 Injection",
        fix="Avoid eval()/exec() on untrusted data; use JSON.parse or ast.literal_eval instead",
    ),
    CodeRule(
        rule_id="xss-sink",
        pattern=re.compile(
            r"(?:\.innerHTML\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b|\|safe\b|\bMarkup\s*\()"
        ),
        languages=ALL_EXTS,
        level=Severity.WARNING,
        title="Possible XSS sink",
        ref="A03:2021 Injection",
        fix="Use textContent or auto-escaping templates instead of raw HTML sinks",
    ),
    CodeRule(
        rule_id="tls-off",
        pattern=re.compile(
            r"(?:\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"
        ),
        languages=ALL_EXTS,
        level=Severity.WARNING,
        title="TLS certificate verification disabled",
        ref="A02:2021 Cryptographic Failures",
        fix="Keep TLS verification enabled (remove verify=False / rejectUnauthorized: false)",
    ),
    CodeRule(
        rule_id="debug-mode",
        pattern=re.compile(r"(?:\bdebug\s*=\s*True\b|\bDEBUG\s*=\s*True\b)"),
        languages=ALL_EXTS,
        level=Severity.WARNING,
        title="Debug mode enabled",
        ref="A05:2021 Security Misconfiguration",
        fix="Disable debug=True / DEBUG = True in production configuration",
    ),
    CodeRule(
        rule_id="bind-all",
        pattern=re.compile(r"""\bhost\s*=\s*['"]0\.0\.0\.0['"]"""),
        languages=ALL_EXTS,
        level=Severity.INFO,
        title="Server binds to all interfaces (0.0.0.0)",
        ref="A05:2021 Security Misconfiguration",
        fix="Bind to 127.0.0.1 for local services or put behind a reverse proxy",
    ),
    CodeRule(
        rule_id="weak-hash",
        pattern=re.compile(
            r"(?:\bhashlib\.(?:md5|sha1)\b|\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\))"
        ),
        languages=ALL_EXTS,
        level=Severity.WARNING,
        title="Weak hashing algorithm (MD5/SHA1)",
        ref="A02:2021 Cryptographic Failures",
        fix="Use bcrypt or argon2 for passwords; use sha256 otherwise",
    ),
    CodeRule(
        rule_id="insecure-deser",
        pattern=re.compile(r"(?:\bpickle\.loads\s*\(|\byaml\.load\s*\(|\bunserialize\s*\()"),
        languages=ALL_EXTS,
        level=Severity.WARNING,
        title="Insecure deserialization",
        ref="A08:2021 Software and Data Integrity Failures",
        fix="Use json.loads() or yaml.safe_load() instead of pickle/unsafe yaml.load",
    ),
    CodeRule(
        rule_id="permissive-cors",
        pattern=re.compile(
            r"""(?:Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|\bCORS\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\))"""
        ),
        languages=ALL_EXTS,
        level=Severity.INFO,
        title="Permissive CORS configuration",
        ref="A01:2021 Broken Access Control",
        fix="Restrict CORS origins to specific trusted domains",
    ),
)

# Map Bandit test IDs to built-in rule IDs to avoid duplicate reports on the same file.
BANDIT_TO_BUILTIN: dict[str, str] = {
    "B102": "code-exec",
    "B104": "bind-all",
    "B105": "secret",
    "B106": "secret",
    "B107": "secret",
    "B201": "debug-mode",
    "B301": "insecure-deser",
    "B303": "weak-hash",
    "B307": "code-exec",
    "B324": "weak-hash",
    "B403": "insecure-deser",
    "B501": "tls-off",
    "B506": "insecure-deser",
    "B602": "cmdi",
    "B605": "cmdi",
    "B608": "sqli",
}


def mask_secret(value: str) -> str:
    """Mask a secret showing at most the first 4 characters followed by '****'."""
    prefix = value[:4] if len(value) >= 4 else value
    return f"{prefix}****"


def _is_placeholder_secret(value: str) -> bool:
    """Return True if a literal secret value looks like a safe placeholder."""
    lower = value.strip().lower()
    return any(marker in lower for marker in SECRET_PLACEHOLDERS)


def _is_scannable_file(path: Path) -> bool:
    """Return True if the file extension or .env filename is in scope."""
    name_lower = path.name.lower()
    if name_lower == ".env" or name_lower.startswith(".env."):
        return True
    return path.suffix.lower() in ALLOWED_EXTENSIONS


def _is_binary_file(path: Path) -> bool:
    """Return True if the first 4 KB contain a NUL byte or file cannot be read."""
    try:
        with path.open("rb") as handle:
            return b"\x00" in handle.read(4096)
    except OSError:
        return True


def _iter_scannable_files(root: Path, max_files: int = MAX_FILES) -> tuple[list[Path], bool]:
    """Walk root safely, skipping build/vendor directories and enforcing max_files."""
    collected: list[Path] = []
    limit_hit = False

    for current_dir, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            file_path = Path(current_dir) / filename
            if not _is_scannable_file(file_path):
                continue
            try:
                if file_path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            if _is_binary_file(file_path):
                continue

            collected.append(file_path)
            if len(collected) >= max_files:
                limit_hit = True
                return collected, limit_hit

    return collected, limit_hit


def _is_comment_line(stripped_line: str) -> bool:
    """Return True for single-line comments in Python, JS, PHP, Shell, or YAML."""
    return stripped_line.startswith(("#", "//", "/*", "*"))


def _strip_comment_tail(line: str, ext: str) -> str:
    """Strip trailing comments for code-execution checks."""
    if ext == ".py":
        return line.split("#", 1)[0]
    if ext in (".js", ".jsx", ".ts", ".tsx", ".php"):
        return line.split("//", 1)[0]
    return line


def _find_secret_on_line(line: str) -> str | None:
    """Return a masked snippet (e.g. SECRET_KEY = \"supe****\") if a secret is found."""
    assign_match = SECRET_ASSIGN_RE.search(line)
    if assign_match:
        full_match = assign_match.group(0)
        var_name = full_match.split("=", 1)[0].split(":", 1)[0].strip()
        quote = assign_match.group(1)
        secret_val = assign_match.group(2)
        if not _is_placeholder_secret(secret_val):
            return f"{var_name} = {quote}{mask_secret(secret_val)}{quote}"

    for regex in (AWS_KEY_RE, PRIVATE_KEY_RE, GITHUB_TOKEN_RE):
        match = regex.search(line)
        if match:
            return mask_secret(match.group(1))
    return None


def _gitignore_lists_env(gitignore_path: Path) -> bool:
    """Return True if a .gitignore file contains an entry ignoring .env files."""
    try:
        content = gitignore_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    for raw_line in content.splitlines():
        entry = raw_line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry in (".env", "/.env", "*.env", ".env*", ".env.*"):
            return True
    return False


def _scan_single_file(
    file_path: Path,
    root: Path,
) -> tuple[list[Finding], set[tuple[str, str]], bool]:
    """Scan one file line by line and return grouped findings, seen (rule, rel), and has_env_kv."""
    rel_path = file_path.relative_to(root).as_posix()
    ext = ".env" if file_path.name.lower().startswith(".env") else file_path.suffix.lower()

    secret_lines: list[int] = []
    masked_samples: list[str] = []
    rule_lines: dict[str, list[int]] = {}
    has_env_kv = False

    try:
        with file_path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                line = raw_line.rstrip("\r\n")
                stripped = line.strip()
                if not stripped:
                    continue
                if GUARD_IGNORE_RE.search(line):
                    continue

                if ext == ".env" and not stripped.startswith("#") and ENV_KEY_VALUE_RE.match(stripped):
                    has_env_kv = True

                # Rule 1: Hardcoded secrets (skip comment lines).
                if not _is_comment_line(stripped):
                    masked = _find_secret_on_line(line)
                    if masked is not None:
                        secret_lines.append(line_no)
                        if masked not in masked_samples:
                            masked_samples.append(masked)

                # Rules 2-11.
                if _is_comment_line(stripped):
                    continue
                for rule in CODE_RULES:
                    if "*" not in rule.languages and ext not in rule.languages:
                        continue
                    target_text = _strip_comment_tail(line, ext) if rule.rule_id == "code-exec" else line
                    if not rule.pattern.search(target_text):
                        continue
                    if rule.rule_id == "insecure-deser" and "yaml.load" in target_text:
                        if "SafeLoader" in target_text or "CSafeLoader" in target_text:
                            continue
                    rule_lines.setdefault(rule.rule_id, []).append(line_no)
    except OSError:
        return [], set(), False

    findings: list[Finding] = []
    seen_builtin: set[tuple[str, str]] = set()

    if secret_lines:
        seen_builtin.add(("secret", rel_path))
        line_str = ", ".join(str(n) for n in secret_lines)
        sample_str = ", ".join(masked_samples[:3])
        findings.append(
            create_finding(
                area="code",
                level=Severity.DANGER,
                title=f"Hardcoded secret in {rel_path}",
                detail=f"{rel_path} lines {line_str} ({sample_str})",
                fix="Move secrets to environment variables or a secret manager.",
                key=f"secret:{rel_path}",
                ref="A07:2021 Identification and Authentication Failures",
            )
        )

    rule_map = {r.rule_id: r for r in CODE_RULES}
    for rule_id, line_nums in rule_lines.items():
        rule = rule_map[rule_id]
        seen_builtin.add((rule_id, rel_path))
        line_str = ", ".join(str(n) for n in line_nums)
        findings.append(
            create_finding(
                area="code",
                level=rule.level,
                title=f"{rule.title} in {rel_path}",
                detail=f"{rel_path} lines {line_str}",
                fix=rule.fix,
                key=f"{rule_id}:{rel_path}",
                ref=rule.ref,
            )
        )

    return findings, seen_builtin, has_env_kv


def run_builtin_scan(
    folder: Path,
    max_files: int = MAX_FILES,
) -> tuple[list[Finding], set[tuple[str, str]], list[Path], bool]:
    """Run built-in rules across scannable files in folder."""
    files, limit_hit = _iter_scannable_files(folder, max_files=max_files)
    findings: list[Finding] = []
    seen_builtin: set[tuple[str, str]] = set()
    env_files_with_kv: list[Path] = []

    for file_path in files:
        file_findings, file_seen, has_env_kv = _scan_single_file(file_path, root=folder)
        findings.extend(file_findings)
        seen_builtin.update(file_seen)
        if has_env_kv:
            env_files_with_kv.append(file_path)

    # Rule 12: .env / .gitignore checks.
    gitignore_path = folder / ".gitignore"
    has_gitignore = gitignore_path.is_file()
    env_ignored = _gitignore_lists_env(gitignore_path) if has_gitignore else False

    if env_files_with_kv and (not has_gitignore or not env_ignored):
        for env_file in env_files_with_kv:
            rel_env = env_file.relative_to(folder).as_posix()
            title = (
                "Secrets file .env is not ignored by git"
                if rel_env == ".env"
                else f"Secrets file {rel_env} is not ignored by git"
            )
            detail = (
                f"{rel_env} contains KEY=VALUE entries and no .gitignore was found"
                if not has_gitignore
                else f"{rel_env} contains KEY=VALUE entries and is not listed in .gitignore"
            )
            findings.append(
                create_finding(
                    area="code",
                    level=Severity.DANGER,
                    title=title,
                    detail=detail,
                    fix="Add '.env' to .gitignore and rotate exposed secrets.",
                    key=f"env-committed:{rel_env}",
                    ref="A05:2021 Security Misconfiguration",
                )
            )

    if limit_hit:
        findings.append(
            create_finding(
                area="code",
                level=Severity.INFO,
                title=f"File limit reached ({max_files} files)",
                detail=f"Stopped scanning after {max_files} files to keep scan fast and memory low.",
                fix="Scan a smaller subfolder if needed.",
                key="file-limit-reached",
            )
        )

    return findings, seen_builtin, files, limit_hit


def _relativize(path_str: str, folder: Path) -> str:
    """Convert an external tool's file path to a POSIX path relative to folder."""
    try:
        return Path(path_str).resolve().relative_to(folder.resolve()).as_posix()
    except (OSError, ValueError):
        try:
            return Path(path_str).relative_to(folder).as_posix()
        except ValueError:
            return Path(path_str).as_posix()


def run_bandit(
    folder: Path,
    files: list[Path],
    seen_builtin: set[tuple[str, str]],
) -> list[Finding]:
    """External tool a: run bandit if Python files exist and bandit is installed."""
    has_py = any(p.suffix.lower() == ".py" for p in files)
    if not has_py:
        return []

    if shutil.which("bandit") is None:
        return [
            create_finding(
                area="code",
                level=Severity.INFO,
                title="Install bandit to enable deeper Python static analysis",
                detail="bandit is not installed on PATH.",
                fix="pip install bandit",
                key="missing-tool-bandit",
            )
        ]

    try:
        res = subprocess.run(
            ["bandit", "-r", str(folder), "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        data = json.loads(res.stdout or "{}")
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
        return []

    sev_map = {
        "HIGH": Severity.DANGER,
        "MEDIUM": Severity.WARNING,
        "LOW": Severity.INFO,
    }
    findings: list[Finding] = []
    for issue in data.get("results", []):
        test_id = str(issue.get("test_id", "BANDIT"))
        rel_path = _relativize(str(issue.get("filename", "")), folder)
        mapped_builtin = BANDIT_TO_BUILTIN.get(test_id)
        if mapped_builtin and (mapped_builtin, rel_path) in seen_builtin:
            continue
        level = sev_map.get(str(issue.get("issue_severity", "LOW")).upper(), Severity.INFO)
        text = str(issue.get("issue_text", "Bandit issue")).strip()
        findings.append(
            create_finding(
                area="code",
                level=level,
                title=f"Bandit {test_id}: {text} ({rel_path})",
                detail=f"{rel_path} line {issue.get('line_number', '?')}",
                fix="Review the flagged Python code and apply Bandit's recommendation.",
                key=f"bandit:{test_id}:{rel_path}",
                ref="A03:2021 Injection",
            )
        )
    return findings


def run_pip_audit(folder: Path) -> list[Finding]:
    """External tool b: run pip-audit when requirements.txt exists."""
    req_file = folder / "requirements.txt"
    if not req_file.is_file():
        return []

    if shutil.which("pip-audit") is None:
        return [
            create_finding(
                area="code",
                level=Severity.INFO,
                title="Install pip-audit to enable Python dependency checks",
                detail="pip-audit is not installed on PATH.",
                fix="pip install pip-audit",
                key="missing-tool-pip-audit",
            )
        ]

    try:
        res = subprocess.run(
            ["pip-audit", "-r", str(req_file), "-f", "json"],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        raw = json.loads(res.stdout or "{}")
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
        return []

    deps = raw.get("dependencies", raw) if isinstance(raw, dict) else raw
    if not isinstance(deps, list):
        return []

    findings: list[Finding] = []
    for dep in deps:
        pkg = str(dep.get("name", "unknown"))
        version = str(dep.get("version", ""))
        for vuln in dep.get("vulns", []):
            vuln_id = str(vuln.get("id", "VULN"))
            fix_versions = vuln.get("fix_versions") or []
            desc = str(vuln.get("description", "")).lower()
            sev_text = str(vuln.get("severity", "")).lower()
            is_high_unfixed = (not fix_versions) and (
                "critical" in desc or "high" in desc or "critical" in sev_text or "high" in sev_text
            )
            level = Severity.DANGER if is_high_unfixed else Severity.WARNING
            if fix_versions:
                fix_cmd = f"pip install --upgrade {pkg}>={fix_versions[0]}"
            else:
                fix_cmd = f"Replace or isolate {pkg} (no fixed version listed)"
            findings.append(
                create_finding(
                    area="code",
                    level=level,
                    title=f"Vulnerable Python package: {pkg}=={version} ({vuln_id})",
                    detail=f"pip-audit reported {vuln_id} for {pkg} {version}.",
                    fix=fix_cmd,
                    key=f"pip-audit:{pkg}:{vuln_id}",
                    ref="A06:2021 Vulnerable and Outdated Components",
                )
            )
    return findings


def run_npm_audit(folder: Path) -> list[Finding]:
    """External tool c: run npm audit when package.json and package-lock.json exist."""
    if not ((folder / "package.json").is_file() and (folder / "package-lock.json").is_file()):
        return []

    if shutil.which("npm") is None:
        return [
            create_finding(
                area="code",
                level=Severity.INFO,
                title="Install npm to enable Node.js dependency audit",
                detail="npm is not installed on PATH.",
                fix="Install Node.js / npm to audit package-lock.json",
                key="missing-tool-npm",
            )
        ]

    try:
        res = subprocess.run(
            ["npm", "audit", "--json"],
            cwd=folder,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        data = json.loads(res.stdout or "{}")
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
        return []

    sev_map = {
        "critical": Severity.DANGER,
        "high": Severity.DANGER,
        "moderate": Severity.WARNING,
        "low": Severity.INFO,
        "info": Severity.INFO,
    }
    findings: list[Finding] = []

    vulns = data.get("vulnerabilities")
    if isinstance(vulns, dict):
        for pkg, info in vulns.items():
            sev = str(info.get("severity", "low")).lower()
            level = sev_map.get(sev, Severity.INFO)
            findings.append(
                create_finding(
                    area="code",
                    level=level,
                    title=f"Vulnerable npm package: {pkg} ({sev})",
                    detail=f"npm audit flagged {pkg} with {sev} severity.",
                    fix="npm audit fix  or upgrade the dependency in package.json",
                    key=f"npm-audit:{pkg}:{sev}",
                    ref="A06:2021 Vulnerable and Outdated Components",
                )
            )
        return findings

    advisories = data.get("advisories")
    if isinstance(advisories, dict):
        for adv in advisories.values():
            pkg = str(adv.get("module_name", "unknown"))
            sev = str(adv.get("severity", "low")).lower()
            level = sev_map.get(sev, Severity.INFO)
            findings.append(
                create_finding(
                    area="code",
                    level=level,
                    title=f"Vulnerable npm package: {pkg} ({sev})",
                    detail=f"npm audit flagged {pkg}: {adv.get('title', '')}",
                    fix="npm audit fix  or upgrade the dependency in package.json",
                    key=f"npm-audit:{pkg}:{sev}",
                    ref="A06:2021 Vulnerable and Outdated Components",
                )
            )
    return findings


def run_semgrep(folder: Path) -> list[Finding]:
    """External tool d: run semgrep if installed on PATH."""
    if shutil.which("semgrep") is None:
        return [
            create_finding(
                area="code",
                level=Severity.INFO,
                title="Install semgrep to enable multi-language pattern checks",
                detail="semgrep is not installed on PATH.",
                fix="pip install semgrep",
                key="missing-tool-semgrep",
            )
        ]

    try:
        res = subprocess.run(
            ["semgrep", "--config", "auto", "--json", "-q", str(folder)],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        data = json.loads(res.stdout or "{}")
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
        return []

    sev_map = {
        "ERROR": Severity.DANGER,
        "WARNING": Severity.WARNING,
        "INFO": Severity.INFO,
    }
    findings: list[Finding] = []
    for item in data.get("results", []):
        check_id = str(item.get("check_id", "semgrep"))
        rel_path = _relativize(str(item.get("path", "")), folder)
        extra = item.get("extra") or {}
        level = sev_map.get(str(extra.get("severity", "INFO")).upper(), Severity.INFO)
        msg = str(extra.get("message", check_id)).strip()
        line_no = (item.get("start") or {}).get("line", "?")
        findings.append(
            create_finding(
                area="code",
                level=level,
                title=f"Semgrep {check_id}: {msg} ({rel_path})",
                detail=f"{rel_path} line {line_no}",
                fix="Review and remediate the pattern flagged by Semgrep.",
                key=f"semgrep:{check_id}:{rel_path}",
                ref="A03:2021 Injection",
            )
        )
    return findings


def _extract_file_and_lines(item: Finding) -> tuple[str, str]:
    """Extract File and Lines display values from a Finding's key and detail."""
    detail = item.detail
    if " lines " in detail:
        file_part, lines_part = detail.split(" lines ", 1)
        return file_part.strip(), lines_part.strip()
    if " line " in detail:
        file_part, line_part = detail.split(" line ", 1)
        return file_part.strip(), line_part.strip()
    if item.key.startswith("env-committed:"):
        return item.key.split(":", 1)[1], "-"
    if item.key.startswith("pip-audit:"):
        return "requirements.txt", "-"
    if item.key.startswith("npm-audit:"):
        return "package-lock.json", "-"
    return "-", "-"


def render_code_report(
    meta: dict[str, str | int],
    findings: list[Finding],
    score: int,
    label: str,
) -> None:
    """Print code scan header, Rich table (with File and Lines), summary, and score."""
    console.print(
        f"[bold]Guard Code Scan[/bold] | Folder: {meta['folder']} | "
        f"Files scanned: {meta['files_scanned']}"
    )

    if findings:
        table = Table(title="Code Security Findings")
        table.add_column("ID", style="cyan", no_wrap=True)
        table.add_column("Level", no_wrap=True)
        table.add_column("Title", style="bold", overflow="fold")
        table.add_column("File", overflow="fold")
        table.add_column("Lines", overflow="fold")
        table.add_column("OWASP", overflow="fold")
        table.add_column("Fix", overflow="fold")

        for item in findings:
            file_col, lines_col = _extract_file_and_lines(item)
            table.add_row(
                item.id,
                format_flag(item.level),
                item.title,
                file_col,
                lines_col,
                item.ref or "-",
                item.fix or "-",
            )
        console.print(table)
    else:
        console.print(Text("No code security issues found.", style="green"))

    dangers = sum(1 for f in findings if f.level == Severity.DANGER)
    warnings = sum(1 for f in findings if f.level == Severity.WARNING)
    infos = sum(1 for f in findings if f.level == Severity.INFO)
    score_color = get_score_color(score)

    console.print(
        f"Summary: [bold]Total findings:[/bold] {len(findings)} | "
        f"[{SEVERITY_COLORS[Severity.DANGER]}]Dangers: {dangers}[/] | "
        f"[{SEVERITY_COLORS[Severity.WARNING]}]Warnings: {warnings}[/] | "
        f"[{SEVERITY_COLORS[Severity.INFO]}]Info: {infos}[/]"
    )
    console.print(
        Text(f"Health Score: {score}/100 ({label})", style=f"bold {score_color}")
    )


def save_code_report(
    payload: dict,
    reports_dir: Path | None = None,
    now: datetime | None = None,
) -> Path:
    """Save code JSON report to ~/.guard/reports/code-YYYYMMDD-HHMMSS.json."""
    target_dir = reports_dir if reports_dir is not None else get_reports_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = (now if now is not None else datetime.now()).strftime("%Y%m%d-%H%M%S")
    report_path = target_dir / f"code-{ts}.json"
    report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return report_path


def run_code(
    folder: str,
    as_json: bool = False,
    save: bool = False,
    no_external: bool = False,
    only: str | None = None,
    reports_dir: Path | None = None,
) -> int:
    """Run read-only code security scan and return 0 (no DANGER), 1 (DANGER), or 2 (missing folder)."""
    msg_console = Console(stderr=True) if as_json else console
    target = Path(folder)

    if not target.exists() or not target.is_dir():
        msg_console.print(
            Text(
                f"Error: Folder '{folder}' does not exist or is not a directory.",
                style=SEVERITY_COLORS[Severity.DANGER],
            )
        )
        return 2

    raw_findings: list[Finding] = []
    seen_builtin: set[tuple[str, str]] = set()
    files: list[Path] = []
    limit_hit = False

    if only in (None, "builtin"):
        builtin_findings, seen_builtin, files, limit_hit = run_builtin_scan(target)
        raw_findings.extend(builtin_findings)
        if limit_hit:
            msg_console.print(
                Text(
                    f"Info: Reached {MAX_FILES} file limit; remaining files skipped.",
                    style=SEVERITY_COLORS[Severity.INFO],
                )
            )
    else:
        files, _ = _iter_scannable_files(target)

    if not no_external and only != "builtin":
        if only in (None, "bandit"):
            raw_findings.extend(run_bandit(target, files, seen_builtin))
        if only in (None, "audit"):
            raw_findings.extend(run_pip_audit(target))
            raw_findings.extend(run_npm_audit(target))
        if only in (None, "semgrep"):
            raw_findings.extend(run_semgrep(target))

    ordered_findings = sorted(
        group_findings(raw_findings),
        key=lambda f: (-SEVERITY_PRIORITY[f.level], f.id),
    )
    score, label = calculate_score(ordered_findings)
    dangers = sum(1 for f in ordered_findings if f.level == Severity.DANGER)
    warnings = sum(1 for f in ordered_findings if f.level == Severity.WARNING)
    infos = sum(1 for f in ordered_findings if f.level == Severity.INFO)

    now = datetime.now()
    meta: dict[str, str | int] = {
        "folder": str(target),
        "files_scanned": len(files),
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
    }
    payload = {
        "meta": meta,
        "score": score,
        "label": label,
        "summary": {
            "total": len(ordered_findings),
            "dangers": dangers,
            "warnings": warnings,
            "info": infos,
        },
        "findings": [f.to_dict() for f in ordered_findings],
    }

    saved_path: Path | None = None
    if save:
        saved_path = save_code_report(payload=payload, reports_dir=reports_dir, now=now)

    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        render_code_report(meta=meta, findings=ordered_findings, score=score, label=label)
        if saved_path is not None:
            console.print(f"Report saved to: {saved_path}")

    return 1 if dangers > 0 else 0

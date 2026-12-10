"""Unit tests for the read-only static code and dependency scanner."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import guard
import modules.utils
from modules.code import (
    mask_secret,
    run_bandit,
    run_builtin_scan,
    run_npm_audit,
    run_pip_audit,
    run_semgrep,
    save_code_report,
)
from modules.utils import Severity


def test_missing_folder_exits_2(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """1. Non-existent folder exits with code 2."""
    code = guard.main(["code", str(tmp_path / "does_not_exist")])
    assert code == 2
    assert "does not exist" in capsys.readouterr().out


def test_walking_skips_ignored_dirs_binary_oversize_and_max_files(tmp_path: Path) -> None:
    """2-5. Skips node_modules, .git, venv, __pycache__, dist, build, binary, >1MB, and stops at max_files."""
    for d in ("node_modules", ".git", "venv", ".venv", "env", "__pycache__", "dist", "build"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "ignored.py").write_text("eval(x)\n", encoding="utf-8")

    (tmp_path / "bin.py").write_bytes(b"eval(x)\x00\x01\x02")
    (tmp_path / "huge.py").write_text("eval(x)\n" + ("a" * (1024 * 1024 + 100)), encoding="utf-8")

    findings, _, files, _ = run_builtin_scan(tmp_path)
    assert files == []
    assert findings == []

    for i in range(4):
        (tmp_path / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    limit_findings, _, limited_files, limit_hit = run_builtin_scan(tmp_path, max_files=2)
    assert limit_hit is True
    assert len(limited_files) == 2
    assert any(f.key == "file-limit-reached" and f.level == Severity.INFO for f in limit_findings)


def test_secrets_masked_in_table_json_save_and_placeholders_ignored(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """6-8, 22. Secrets masked everywhere (table, JSON, saved file); placeholders and os.environ ignored."""
    proj = tmp_path / "proj"
    proj.mkdir()
    reports = tmp_path / "reports"
    real_secret = "super_secret_token_987654"
    gh_token = "ghp_" + ("A" * 34)
    aws_key = "AKIAIOSFODNN7EXAMPLE"

    (proj / "app.py").write_text(
        f'SECRET_KEY = "{real_secret}"\n'
        f'gh = "{gh_token}"\n'
        f'aws = "{aws_key}"\n'
        'pem = "-----BEGIN RSA PRIVATE KEY-----"\n'
        'safe_pw = "changeme"\n'
        'placeholder = "your_api_key_here"\n'
        'tmpl = "${MY_SECRET}"\n'
        'ex = "example_secret_123"\n'
        'xxx_val = "xxxxxxxxxx"\n'
        'angle = "<insert-token>"\n'
        'env_pw = os.environ.get("SECRET_KEY")\n'
        'env_pw2 = os.getenv("API_KEY")\n'
        'env_pw3 = os.environ["TOKEN"]\n',
        encoding="utf-8",
    )

    with patch("modules.code.get_reports_dir", return_value=reports):
        with patch.object(modules.utils.console, "_width", 200):
            code_json = guard.main(["code", str(proj), "--no-external", "--json", "--save"])
            json_out = capsys.readouterr().out
            code_table = guard.main(["code", str(proj), "--no-external"])
            table_out = capsys.readouterr().out

    assert code_json == 1 and code_table == 1

    # Full secrets must NEVER appear in JSON, table, or saved file.
    saved_file = next(reports.glob("code-*.json"))
    saved_text = saved_file.read_text(encoding="utf-8")
    for output in (json_out, table_out, saved_text):
        assert real_secret not in output
        assert gh_token not in output
        assert aws_key not in output
        assert "supe****" in output

    # Verify table includes File and Lines columns and masked snippet.
    assert "File" in table_out
    assert "Lines" in table_out
    assert 'SECRET_KEY = "supe****"' in table_out

    parsed = json.loads(json_out)
    secret_findings = [f for f in parsed["findings"] if f["key"] == "secret:app.py"]
    assert len(secret_findings) == 1
    assert secret_findings[0]["level"] == "DANGER"
    assert "lines 1, 2, 3, 4" in secret_findings[0]["detail"]
    assert 'SECRET_KEY = "supe****"' in secret_findings[0]["detail"]


def test_builtin_rules_and_negative_cases(tmp_path: Path) -> None:
    """9-18, 21. Built-in rules 2-11, parameterized SQL, comments, SafeLoader, and guard:ignore."""
    (tmp_path / "vuln.py").write_text(
        'cursor.execute("SELECT * FROM users WHERE id=" + uid)\n'
        'cursor.execute(f"DELETE FROM users WHERE id={uid}")\n'
        'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n'
        'cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'
        'cursor.execute("UPDATE users SET name = %s" % name)\n'
        'cursor.execute("INSERT INTO logs VALUES ({})".format(msg))\n'
        'subprocess.run(cmd, shell=True)\n'
        'os.system(user_input)\n'
        'subprocess.run(["ls", "-la"])\n'
        'eval(user_code)\n'
        '# eval(commented_out)\n'
        'exec(ignored_call)  # guard:ignore\n'
        'requests.get(url, verify=False)\n'
        'app.run(host="0.0.0.0", debug=True)\n'
        'h = hashlib.md5(data)\n'
        'obj = pickle.loads(raw)\n'
        'safe_y = yaml.load(txt, Loader=SafeLoader)\n'
        'unsafe_y = yaml.load(txt)\n'
        'CORS(app)\n',
        encoding="utf-8",
    )
    (tmp_path / "front.js").write_text(
        'el.innerHTML = userHtml;\n'
        'document.write(x);\n'
        '// eval(jsCommented)\n'
        'eval(jsCode); // guard:ignore\n'
        'child_process.exec(userCmd);\n'
        'const h = createHash("sha1");\n'
        'const tls = { rejectUnauthorized: false };\n'
        'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
        encoding="utf-8",
    )
    (tmp_path / "page.html").write_text("<div>{{ body|safe }}</div>\n", encoding="utf-8")
    (tmp_path / "legacy.php").write_text("<?php $x = unserialize($raw); ?>\n", encoding="utf-8")

    findings, _, _, _ = run_builtin_scan(tmp_path)
    by_key = {f.key: f for f in findings}

    assert by_key["sqli:vuln.py"].level == Severity.DANGER
    assert "lines 1, 2, 5, 6" in by_key["sqli:vuln.py"].detail  # lines 3 & 4 parameterized SQL excluded
    assert by_key["cmdi:vuln.py"].level == Severity.DANGER
    assert "lines 7, 8" in by_key["cmdi:vuln.py"].detail  # line 9 safe list call excluded
    assert by_key["code-exec:vuln.py"].level == Severity.DANGER
    assert "lines 10" in by_key["code-exec:vuln.py"].detail  # lines 11 (#) & 12 (guard:ignore) excluded
    assert by_key["tls-off:vuln.py"].level == Severity.WARNING
    assert by_key["debug-mode:vuln.py"].level == Severity.WARNING
    assert by_key["bind-all:vuln.py"].level == Severity.INFO
    assert by_key["weak-hash:vuln.py"].level == Severity.WARNING
    assert by_key["insecure-deser:vuln.py"].level == Severity.WARNING
    assert "lines 16, 18" in by_key["insecure-deser:vuln.py"].detail  # line 17 SafeLoader excluded
    assert by_key["permissive-cors:vuln.py"].level == Severity.INFO

    assert by_key["xss-sink:front.js"].level == Severity.WARNING
    assert "code-exec:front.js" not in by_key  # // comment and // guard:ignore excluded
    assert by_key["cmdi:front.js"].level == Severity.DANGER
    assert by_key["weak-hash:front.js"].level == Severity.WARNING
    assert by_key["tls-off:front.js"].level == Severity.WARNING
    assert by_key["xss-sink:page.html"].level == Severity.WARNING
    assert by_key["insecure-deser:legacy.php"].level == Severity.WARNING


def test_three_eval_lines_group_into_one_finding(tmp_path: Path) -> None:
    """20. Three eval lines in one file produce ONE finding with all three line numbers."""
    (tmp_path / "multi.py").write_text(
        "eval(a)\n"
        "eval(b)\n"
        "eval(c)\n",
        encoding="utf-8",
    )
    findings, _, _, _ = run_builtin_scan(tmp_path)
    eval_findings = [f for f in findings if f.key == "code-exec:multi.py"]
    assert len(eval_findings) == 1
    assert "lines 1, 2, 3" in eval_findings[0].detail


def test_env_not_ignored_with_and_without_gitignore(tmp_path: Path) -> None:
    """19. .env with KEY=VALUE not in .gitignore (including missing .gitignore) -> DANGER."""
    (tmp_path / ".env").write_text("DB_HOST=localhost\nAPP_MODE=prod\n", encoding="utf-8")

    # Missing .gitignore -> DANGER "Secrets file .env is not ignored by git"
    f_no_gi, _, _, _ = run_builtin_scan(tmp_path)
    env_no_gi = [f for f in f_no_gi if f.key == "env-committed:.env"]
    assert len(env_no_gi) == 1
    assert env_no_gi[0].level == Severity.DANGER
    assert "A05:2021" in env_no_gi[0].ref
    assert env_no_gi[0].title == "Secrets file .env is not ignored by git"

    # .gitignore exists without .env -> DANGER "Secrets file .env is not ignored by git"
    (tmp_path / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
    f_unignored, _, _, _ = run_builtin_scan(tmp_path)
    env_unignored = [f for f in f_unignored if f.key == "env-committed:.env"]
    assert len(env_unignored) == 1
    assert env_unignored[0].level == Severity.DANGER
    assert env_unignored[0].title == "Secrets file .env is not ignored by git"

    # .gitignore lists .env -> clean
    (tmp_path / ".gitignore").write_text("*.pyc\n.env\n", encoding="utf-8")
    f_ignored, _, _, _ = run_builtin_scan(tmp_path)
    assert not any(f.key.startswith("env-") for f in f_ignored)


def test_external_tools_missing_mocked_and_timeout_safe(tmp_path: Path) -> None:
    """24-26. Missing tools -> INFO; mocked bandit/pip-audit/npm/semgrep; timeout -> no crash."""
    py_file = tmp_path / "app.py"
    py_file.write_text("eval(x)\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask==1.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")

    with patch("modules.code.shutil.which", return_value=None):
        assert run_bandit(tmp_path, [py_file], set())[0].level == Severity.INFO
        assert run_pip_audit(tmp_path)[0].level == Severity.INFO
        assert run_npm_audit(tmp_path)[0].level == Severity.INFO
        assert run_semgrep(tmp_path)[0].level == Severity.INFO

    # Subprocess timeout does not crash any external tool runner.
    with patch("modules.code.shutil.which", return_value="/usr/bin/tool"):
        with patch(
            "modules.code.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="tool", timeout=60),
        ):
            assert run_bandit(tmp_path, [py_file], set()) == []
            assert run_pip_audit(tmp_path) == []
            assert run_npm_audit(tmp_path) == []
            assert run_semgrep(tmp_path) == []

    # Mocked bandit JSON mapping & deduplication.
    bandit_json = json.dumps(
        {
            "results": [
                {
                    "test_id": "B307",
                    "filename": str(py_file),
                    "issue_severity": "MEDIUM",
                    "issue_text": "Use of eval",
                    "line_number": 1,
                },
                {
                    "test_id": "B601",
                    "filename": str(py_file),
                    "issue_severity": "HIGH",
                    "issue_text": "Paramiko call",
                    "line_number": 2,
                },
            ]
        }
    )
    with patch("modules.code.shutil.which", return_value="/usr/bin/bandit"):
        with patch(
            "modules.code.subprocess.run",
            return_value=SimpleNamespace(returncode=1, stdout=bandit_json),
        ):
            bandit_res = run_bandit(tmp_path, [py_file], {("code-exec", "app.py")})
    assert len(bandit_res) == 1
    assert bandit_res[0].level == Severity.DANGER

    # Mocked pip-audit JSON mapping.
    pip_json = json.dumps(
        {
            "dependencies": [
                {
                    "name": "flask",
                    "version": "1.0",
                    "vulns": [
                        {"id": "CVE-1", "fix_versions": ["2.3.2"], "description": "moderate"},
                        {"id": "CVE-2", "fix_versions": [], "description": "critical flaw"},
                    ],
                }
            ]
        }
    )
    with patch("modules.code.shutil.which", return_value="/usr/bin/pip-audit"):
        with patch(
            "modules.code.subprocess.run",
            return_value=SimpleNamespace(returncode=1, stdout=pip_json),
        ):
            pip_res = run_pip_audit(tmp_path)
    assert [f.level for f in pip_res] == [Severity.WARNING, Severity.DANGER]
    assert "pip install --upgrade flask>=2.3.2" in pip_res[0].fix

    # Mocked npm audit JSON mapping.
    npm_json = json.dumps(
        {
            "vulnerabilities": {
                "lodash": {"severity": "high"},
                "minimist": {"severity": "moderate"},
                "debug": {"severity": "low"},
            }
        }
    )
    with patch("modules.code.shutil.which", return_value="/usr/bin/npm"):
        with patch(
            "modules.code.subprocess.run",
            return_value=SimpleNamespace(returncode=1, stdout=npm_json),
        ):
            npm_res = run_npm_audit(tmp_path)
    assert [f.level for f in npm_res] == [Severity.DANGER, Severity.WARNING, Severity.INFO]

    # Mocked semgrep JSON mapping.
    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.exec",
                    "path": str(py_file),
                    "start": {"line": 1},
                    "extra": {"severity": "ERROR", "message": "Avoid exec"},
                }
            ]
        }
    )
    with patch("modules.code.shutil.which", return_value="/usr/bin/semgrep"):
        with patch(
            "modules.code.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=semgrep_json),
        ):
            sg_res = run_semgrep(tmp_path)
    assert len(sg_res) == 1 and sg_res[0].level == Severity.DANGER


def test_no_external_never_calls_subprocess_stable_ids_and_readonly(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """23, 27-28. --no-external never calls subprocess; IDs stable; scanned folder untouched."""
    proj = tmp_path / "proj"
    proj.mkdir()
    main_py = proj / "main.py"
    original_content = "h = hashlib.md5(b'a')\n"
    main_py.write_text(original_content, encoding="utf-8")
    before_stat = main_py.stat()
    reports_dir = tmp_path / "reports"

    with patch("modules.code.subprocess.run") as mock_subproc:
        with patch("modules.code.get_reports_dir", return_value=reports_dir):
            c1 = guard.main(["code", str(proj), "--no-external", "--json", "--save"])
            out1 = json.loads(capsys.readouterr().out)

            # Assert folder is untouched (no new files created inside proj, content/mtime unchanged).
            assert list(proj.iterdir()) == [main_py]
            assert main_py.read_text(encoding="utf-8") == original_content
            assert main_py.stat().st_mtime == before_stat.st_mtime

            # Shift line numbers; IDs remain identical across runs.
            main_py.write_text("\n\n\n" + original_content, encoding="utf-8")
            c2 = guard.main(["code", str(proj), "--only", "builtin", "--json"])
            out2 = json.loads(capsys.readouterr().out)

    mock_subproc.assert_not_called()
    assert c1 == 0 and c2 == 0
    assert out1["findings"][0]["id"].startswith("COD-")
    assert out1["findings"][0]["id"] == out2["findings"][0]["id"]
    assert list(reports_dir.glob("code-*.json"))

    fixed_dt = datetime(2026, 12, 10, 11, 30, 0)
    saved = save_code_report({"ok": True}, reports_dir=reports_dir, now=fixed_dt)
    assert saved.name == "code-20261210-113000.json"

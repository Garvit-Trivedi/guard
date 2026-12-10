"""Built-in and optional local-AI explanation command for guard findings."""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from modules import llm
from modules.findings import Finding, find_finding
from modules.knowledge import KnowledgeEntry, get_knowledge
from modules.utils import (
    SEVERITY_COLORS,
    Severity,
    console,
    mask_secrets_in_text,
)


def _render_builtin_panel(finding: Finding, knowledge: KnowledgeEntry) -> None:
    """Render the built-in plain-English explanation inside a Rich panel."""
    color = SEVERITY_COLORS[finding.level]
    safe_title = mask_secrets_in_text(finding.title)
    safe_detail = mask_secrets_in_text(finding.detail)
    steps_lines = "\n".join(
        f"  {idx}. {mask_secrets_in_text(step)}"
        for idx, step in enumerate(knowledge.steps, start=1)
    )

    body = Text()
    body.append("ID: ", style="bold")
    body.append(f"{finding.id}   ")
    body.append("Level: ", style="bold")
    body.append(f"{finding.level.value}\n", style=color)
    body.append("Title: ", style="bold")
    body.append(f"{safe_title}\n")
    if safe_detail:
        body.append("Detail: ", style="bold")
        body.append(f"{safe_detail}\n")
    if finding.ref:
        body.append("OWASP: ", style="bold")
        body.append(f"{finding.ref}\n")
    body.append("\nWhat it is:\n", style="bold cyan")
    body.append(f"  {knowledge.what}\n\n")
    body.append("Risk:\n", style="bold cyan")
    body.append(f"  {knowledge.risk}\n\n")
    body.append("Fix steps:\n", style="bold cyan")
    body.append(f"{steps_lines}\n\n")
    body.append("Could be a false alarm if...\n", style="bold cyan")
    body.append(f"  {knowledge.severity_note}")

    console.print(Panel(body, title=f"Explanation: {finding.id}", border_style=color))


def run_explain(
    finding_id: str,
    use_ai: bool = False,
    model: str = llm.DEFAULT_MODEL,
    as_json: bool = False,
    reports_dir: Path | None = None,
) -> int:
    """Look up a finding by ID and print its built-in (and optional local AI) explanation."""
    msg_console = Console(stderr=True) if as_json else console
    finding = find_finding(finding_id, reports_dir=reports_dir)

    if finding is None:
        msg_console.print(
            Text(
                "No finding with that ID. Run 'guard scan --save' first.",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        return 2

    knowledge = get_knowledge(finding)
    ai_text: str | None = None

    if use_ai:
        try:
            ai_text = llm.explain(finding=finding, knowledge=knowledge, model=model)
        except llm.LocalAIError:
            msg_console.print(
                Text(
                    "Local AI not available, showing built-in explanation",
                    style=SEVERITY_COLORS[Severity.WARNING],
                )
            )

    if as_json:
        safe_finding = finding.to_dict()
        safe_finding["title"] = mask_secrets_in_text(safe_finding["title"])
        safe_finding["detail"] = mask_secrets_in_text(safe_finding["detail"])
        safe_finding["fix"] = mask_secrets_in_text(safe_finding["fix"])
        payload = {
            "finding": safe_finding,
            "knowledge": {
                "what": knowledge.what,
                "risk": knowledge.risk,
                "steps": list(knowledge.steps),
                "severity_note": knowledge.severity_note,
            },
            "ai_explanation": ai_text,
        }
        print(json.dumps(payload, indent=2))
        return 0

    _render_builtin_panel(finding, knowledge)
    if ai_text is not None:
        console.print(
            Panel(
                Text(ai_text),
                title="AI explanation (local model, may be wrong)",
                border_style="blue",
            )
        )
    return 0


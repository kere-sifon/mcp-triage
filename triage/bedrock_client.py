"""Thin wrapper around the ci-triage-agent LangGraph supervisor-worker pipeline."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any

# ci-triage-agent isn't packaged (no [build-system] in its pyproject.toml),
# so we add it to sys.path directly rather than pip installing it editable.
CI_TRIAGE_AGENT_PATH = "/Users/kere/Ci-mvp"
if CI_TRIAGE_AGENT_PATH not in sys.path:
    sys.path.insert(0, CI_TRIAGE_AGENT_PATH)

from src.agents.supervisor import run_triage  # noqa: E402


class BedrockTriageError(RuntimeError):
    """Raised when triage fails due to AWS/Bedrock or pipeline errors."""


@dataclass
class TriageResult:
    """
    Structured triage output.

    NOTE: shape is provisional -- cli.py only reads `markdown_comment` and
    `errors` off run_triage()'s return dict. Print result.keys() during your
    first smoke test; if there's structured per-finding data underneath the
    markdown, add fields here instead of just exposing formatted text.
    """

    repo: str
    sha: str
    summary: str
    errors: list[str] | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "sha": self.sha,
            "summary": self.summary,
            "errors": self.errors,
        }


def _run_langgraph_triage(trivy_file: str | None, semgrep_file: str | None) -> dict[str, Any]:
    """
    Invoke the real ci-triage-agent supervisor-worker graph directly.

    Bypasses the CLI layer entirely -- no subprocess, no PR posting
    (pr_number is always None here). run_triage builds its own Bedrock
    client internally using ci-triage-agent's own config/env vars; this
    wrapper does not construct or pass one.
    """
    if not trivy_file and not semgrep_file:
        raise BedrockTriageError("At least one of trivy_file or semgrep_file is required")

    try:
        result = run_triage(trivy_file=trivy_file, semgrep_file=semgrep_file, pr_number=None)
    except Exception as exc:
        raise BedrockTriageError(f"Triage pipeline failed: {exc}") from exc

    markdown = result.get("markdown_comment", "")
    errors = result.get("errors")

    if not markdown:
        raise BedrockTriageError(f"Triage produced no output. errors={errors}")

    return {"summary": markdown, "errors": errors, "raw": result}


def triage_scan_findings(
    repo: str,
    sha: str,
    *,
    trivy_file: str | None,
    semgrep_file: str | None,
) -> TriageResult:
    """
    Run the LangGraph/Bedrock triage pipeline against scan output files
    already on disk (see scan_reader.scan_file_paths for how the MCP
    server locates them).
    """
    try:
        raw = _run_langgraph_triage(trivy_file, semgrep_file)
    except BedrockTriageError:
        raise
    except Exception as exc:
        raise BedrockTriageError(f"Triage pipeline failed for {repo}@{sha}: {exc}") from exc

    return TriageResult(
        repo=repo,
        sha=sha,
        summary=raw["summary"],
        errors=raw.get("errors"),
        raw=raw.get("raw", {}),
    )

#!/usr/bin/env python3
"""MCP server exposing ci-triage-agent scan listing and Bedrock triage tools."""

from __future__ import annotations

import logging
import sys
import time
from functools import wraps
from typing import Any, Callable, TypeVar

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

from triage.bedrock_client import BedrockTriageError, triage_scan_findings
from triage.scan_reader import (
    ScanNotFoundError,
    list_scan_findings,
    list_scanned_repos as _list_scanned_repos,
    read_history_scan,
    resolve_sha,
    scan_file_paths,
)

# stdout is reserved for MCP JSON-RPC on stdio transport — log to stderr only.
# force=True is required: the mcp SDK's own imports configure root logger
# handlers before this runs, so basicConfig() would otherwise be a silent
# no-op (a well-known gotcha -- see: level changes not taking effect).
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    stream=sys.stderr,
    force=True,
)
logger = logging.getLogger("ci-triage-mcp")

load_dotenv()

mcp = FastMCP(
    "ci-triage",
    instructions=(
        "Security scan triage for Trivy and Semgrep findings. "
        "If you don't already know the exact repo/sha to query, call "
        "list_scanned_repos first to see what's available. "
        "Use list_findings to inspect raw scan output, triage_findings to run "
        "the Bedrock/LangGraph supervisor-worker pipeline, and get_scan_summary "
        "for a combined human-readable report. All three accept sha='latest' "
        "to use the most recently uploaded scan for a repo. "
        "For secrets anywhere in git history (the weekly censcan history scan), use "
        "get_history_secrets."
    ),
)

F = TypeVar("F", bound=Callable[..., Any])


def _log_tool(tool_name: str) -> Callable[[F], F]:
    """Structured stderr logging: tool name, repo/sha, duration, outcome."""

    def decorator(fn: F) -> F:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            repo = kwargs.get("repo", "?")
            sha = kwargs.get("sha", "?")
            started = time.perf_counter()
            logger.info("tool=%s repo=%s sha=%s event=started", tool_name, repo, sha)
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - started) * 1000
                logger.error(
                    "tool=%s repo=%s sha=%s event=failed duration_ms=%.1f error=%s",
                    tool_name,
                    repo,
                    sha,
                    elapsed_ms,
                    exc,
                )
                raise
            elapsed_ms = (time.perf_counter() - started) * 1000
            logger.info(
                "tool=%s repo=%s sha=%s event=succeeded duration_ms=%.1f",
                tool_name,
                repo,
                sha,
                elapsed_ms,
            )
            return result

        return wrapper  # type: ignore[return-value]

    return decorator


@mcp.tool()
@_log_tool("list_scanned_repos")
def list_scanned_repos() -> list[dict[str, Any]]:
    """
    List repos that have scan results available in S3, each with its most
    recently uploaded commit SHA and timestamp.

    Use this first when the user doesn't already know the exact repo/sha
    to query -- e.g. "what's been scanned recently" or before asking for
    "the latest" triage status on a repo. Requires SCAN_RESULTS_S3_BUCKET
    to be configured; returns an empty list otherwise.

    Returns:
        List of {repo_slug, latest_sha, last_modified} dicts. repo_slug
        uses "__" in place of "/" (e.g. "org__name") since that's the
        filesystem/S3-safe form; last_modified is an ISO-8601 timestamp.
    """
    return _list_scanned_repos()


@mcp.tool()
@_log_tool("list_findings")
def list_findings(repo: str, sha: str) -> dict[str, Any]:
    """
    List Trivy and Semgrep findings for a repository commit.

    Reads cached scan JSON written by ci-triage-agent and returns severity
    counts, finding IDs, affected files, and per-finding metadata.

    Args:
        repo: Repository slug, e.g. "myorg/my-service".
        sha: Git commit SHA for the scan artifacts, or "latest" to use the
            most recently uploaded scan for this repo (requires
            SCAN_RESULTS_S3_BUCKET to be configured).

    Returns:
        Structured summary with severity_counts, finding_ids, affected_files,
        and normalized findings from trivy.json and/or semgrep.json.
    """
    try:
        sha = resolve_sha(repo, sha)
    except ScanNotFoundError as exc:
        raise ValueError(str(exc)) from exc

    try:
        summary = list_scan_findings(repo, sha)
        return summary.to_dict()
    except ScanNotFoundError as exc:
        raise ValueError(str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise ValueError(f"Failed to parse scan output for {repo}@{sha}: {exc}") from exc


@mcp.tool()
@_log_tool("triage_findings")
def triage_findings(repo: str, sha: str) -> dict[str, Any]:
    """
    Run the LangGraph supervisor-worker triage pipeline on scan findings.

    Loads Trivy/Semgrep JSON for the given repo/sha and invokes the real
    ci-triage-agent run_triage() directly (no CLI, no PR posting).

    Args:
        repo: Repository slug, e.g. "myorg/my-service".
        sha: Git commit SHA whose scan output should be triaged, or
            "latest" to use the most recently uploaded scan for this repo
            (requires SCAN_RESULTS_S3_BUCKET to be configured).

    Returns:
        TriageResult dict: repo, sha, summary (markdown), and errors.
    """
    try:
        sha = resolve_sha(repo, sha)
    except ScanNotFoundError as exc:
        raise ValueError(str(exc)) from exc

    trivy_path, semgrep_path = scan_file_paths(repo, sha)
    if not trivy_path and not semgrep_path:
        raise ValueError(
            f"No scan output found for {repo}@{sha}. "
            f"Expected trivy.json and/or semgrep.json under SCAN_OUTPUT_DIR."
        )
    try:
        result = triage_scan_findings(
            repo, sha, trivy_file=trivy_path, semgrep_file=semgrep_path
        )
        return result.to_dict()
    except BedrockTriageError as exc:
        raise ValueError(str(exc)) from exc


@mcp.tool()
@_log_tool("get_scan_summary")
def get_scan_summary(repo: str, sha: str) -> str:
    """
    Human-readable combined scan + triage summary for quick chat queries.

    Convenience wrapper that lists raw findings and runs triage, then formats
    a single text report suitable for "what's the triage status on repo X?".

    Args:
        repo: Repository slug, e.g. "myorg/my-service".
        sha: Git commit SHA to summarize, or "latest" to use the most
            recently uploaded scan for this repo (requires
            SCAN_RESULTS_S3_BUCKET to be configured).

    Returns:
        Multi-section plain-text report with raw counts and triage outcome.
    """
    try:
        sha = resolve_sha(repo, sha)
        raw = list_scan_findings(repo, sha)
    except ScanNotFoundError as exc:
        raise ValueError(str(exc)) from exc

    lines = [
        f"# Scan summary: {repo}@{sha[:12]}",
        f"Scan directory: {raw.scan_dir}",
        f"Sources: {', '.join(raw.sources_present) or 'none'}",
        "",
        "## Raw findings",
        f"Total findings: {len(raw.findings)}",
    ]

    if raw.severity_counts:
        counts = ", ".join(f"{k}={v}" for k, v in raw.severity_counts.items())
        lines.append(f"Severity counts: {counts}")
    else:
        lines.append("Severity counts: none")

    if raw.affected_files:
        preview = ", ".join(raw.affected_files[:10])
        suffix = " ..." if len(raw.affected_files) > 10 else ""
        lines.append(f"Affected files ({len(raw.affected_files)}): {preview}{suffix}")

    lines.extend(["", "## Triage"])

    trivy_path, semgrep_path = scan_file_paths(repo, sha)
    try:
        triage = triage_scan_findings(
            repo, sha, trivy_file=trivy_path, semgrep_file=semgrep_path
        )
    except BedrockTriageError as exc:
        lines.append(f"Triage unavailable: {exc}")
        return "\n".join(lines)

    lines.append(triage.summary or "No triage summary returned.")
    if triage.errors:
        lines.append(f"Errors reported: {triage.errors}")

    return "\n".join(lines)


@mcp.tool()
@_log_tool("get_history_secrets")
def get_history_secrets(date: str = "latest", repo: str | None = None) -> dict[str, Any]:
    """
    Secrets found in git history by censcan's weekly history scan (every commit on every branch
    of every org repo, gitleaks with values redacted).

    Use for "what did the history scan find", "which repos have leaked secrets", or to check
    whether a secret was ever committed. Push-time scans only see current files; this catches
    keys that were committed and later deleted, which stay recoverable until rotated.

    Args:
        date: "latest" (default) or the run date as YYYY-MM-DD.
        repo: optional "org/name" to show only that repo's hits.

    Returns:
        scanned_at, run_url, total, by_repo counts, still_in_current_files, and leaks: each with
        repo, id (gitleaks rule), path, line, commit, date, author and in_current_tree.
        Remediation is rotating the secret; deleting the file doesn't remove it from history.
    """
    result = read_history_scan(date)
    if repo:
        leaks = [leak for leak in result["leaks"] if leak.get("repo", "").lower() == repo.lower().strip("/")]
        result = {**result, "leaks": leaks, "total": len(leaks),
                  "still_in_current_files": sum(1 for leak in leaks if leak.get("in_current_tree")),
                  "by_repo": {repo: len(leaks)} if leaks else {}}
    return result


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

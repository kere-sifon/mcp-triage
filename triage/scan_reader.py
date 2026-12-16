"""Parse Trivy and Semgrep JSON scan output produced by ci-triage-agent."""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger("ci-triage-mcp.scan_reader")

# TODO: Point this at wherever ci-triage-agent writes scan artifacts.
# Expected layout (override via SCAN_OUTPUT_DIR env var):
#   {SCAN_OUTPUT_DIR}/{repo_slug}/{sha}/trivy.json
#   {SCAN_OUTPUT_DIR}/{repo_slug}/{sha}/semgrep.json
DEFAULT_SCAN_OUTPUT_DIR = os.environ.get("SCAN_OUTPUT_DIR", "./scan-output")

# Optional S3 fallback: if a file isn't found locally, try fetching it from
# here before giving up. Mirrors the upload step in action.yml's
# "Upload scan results to S3" step -- same repo_slug/sha layout.
SCAN_RESULTS_S3_BUCKET = os.environ.get("SCAN_RESULTS_S3_BUCKET")
SCAN_RESULTS_S3_PREFIX = os.environ.get("SCAN_RESULTS_S3_PREFIX", "")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
AWS_PROFILE = os.environ.get("AWS_PROFILE")  # local dev only

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")


class ScanNotFoundError(FileNotFoundError):
    """Raised when scan JSON files are missing for a repo/sha pair."""


@dataclass
class Finding:
    """Normalized finding from Trivy or Semgrep."""

    id: str
    source: str  # "trivy" | "semgrep"
    severity: str
    title: str
    file: str | None = None
    package: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass
class FindingsSummary:
    """Structured summary returned by list_findings."""

    repo: str
    sha: str
    scan_dir: str
    severity_counts: dict[str, int]
    finding_ids: list[str]
    affected_files: list[str]
    findings: list[Finding]
    sources_present: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "sha": self.sha,
            "scan_dir": self.scan_dir,
            "severity_counts": self.severity_counts,
            "finding_ids": self.finding_ids,
            "affected_files": self.affected_files,
            "sources_present": self.sources_present,
            "findings": [
                {
                    "id": f.id,
                    "source": f.source,
                    "severity": f.severity,
                    "title": f.title,
                    "file": f.file,
                    "package": f.package,
                }
                for f in self.findings
            ],
        }


def _repo_slug(repo: str) -> str:
    """Convert 'org/name' to a filesystem-safe slug."""
    return re.sub(r"[^a-zA-Z0-9._-]+", "__", repo.strip("/"))


def _scan_dir_for(repo: str, sha: str, base_dir: str | None = None) -> Path:
    root = Path(base_dir or DEFAULT_SCAN_OUTPUT_DIR).expanduser()
    return root / _repo_slug(repo) / sha


def _s3_client():
    if AWS_PROFILE:
        session = boto3.Session(profile_name=AWS_PROFILE, region_name=AWS_REGION)
    else:
        session = boto3.Session(region_name=AWS_REGION)
    return session.client("s3", region_name=AWS_REGION)


def _fetch_missing_from_s3(repo: str, sha: str, scan_dir: Path) -> None:
    """
    Best-effort: for any of trivy.json/semgrep.json missing locally, try
    downloading from SCAN_RESULTS_S3_BUCKET (written by action.yml's
    "Upload scan results to S3" step) into scan_dir. Silently does nothing
    if SCAN_RESULTS_S3_BUCKET isn't set. A file missing in S3 too (e.g. that
    scanner found nothing, or hasn't run) is not an error here -- the
    caller's existing "no sources present" check handles that.
    """
    if not SCAN_RESULTS_S3_BUCKET:
        return

    repo_slug = _repo_slug(repo)
    key_prefix = f"{SCAN_RESULTS_S3_PREFIX}/" if SCAN_RESULTS_S3_PREFIX else ""
    key_root = f"{key_prefix}{repo_slug}/{sha}"

    try:
        client = _s3_client()
    except (BotoCoreError, ClientError) as exc:
        logger.warning("Could not create S3 client for scan fallback: %s", exc)
        return

    for filename in ("trivy.json", "semgrep.json"):
        local_path = scan_dir / filename
        if local_path.is_file():
            continue  # already have it locally, don't re-fetch

        key = f"{key_root}/{filename}"
        try:
            scan_dir.mkdir(parents=True, exist_ok=True)
            client.download_file(SCAN_RESULTS_S3_BUCKET, key, str(local_path))
            logger.info("Fetched s3://%s/%s -> %s", SCAN_RESULTS_S3_BUCKET, key, local_path)
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code in ("404", "NoSuchKey"):
                logger.debug("No %s in S3 for %s@%s (key=%s)", filename, repo, sha, key)
            else:
                logger.warning("S3 fetch failed for %s: %s", key, exc)
        except BotoCoreError as exc:
            logger.warning("S3 fetch failed for %s: %s", key, exc)


def _list_repo_slugs_s3() -> list[str]:
    """Best-effort list of repo_slug 'directories' present in S3."""
    if not SCAN_RESULTS_S3_BUCKET:
        return []
    try:
        client = _s3_client()
    except (BotoCoreError, ClientError) as exc:
        logger.warning("Could not list repos from S3: %s", exc)
        return []

    prefix = f"{SCAN_RESULTS_S3_PREFIX}/" if SCAN_RESULTS_S3_PREFIX else ""
    slugs: set[str] = set()
    try:
        paginator = client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=SCAN_RESULTS_S3_BUCKET, Prefix=prefix, Delimiter="/"):
            for common_prefix in page.get("CommonPrefixes", []):
                slug = common_prefix["Prefix"][len(prefix):].rstrip("/")
                if slug and not slug.startswith("_"):  # _history etc. are not repos
                    slugs.add(slug)
    except (BotoCoreError, ClientError) as exc:
        logger.warning("Error listing S3 repo prefixes: %s", exc)
    return sorted(slugs)


def _list_shas_for_slug_s3(repo_slug: str) -> list[tuple[str, str]]:
    """Return [(sha, iso_last_modified), ...] for a repo_slug, newest first."""
    if not SCAN_RESULTS_S3_BUCKET:
        return []
    try:
        client = _s3_client()
    except (BotoCoreError, ClientError) as exc:
        logger.warning("Could not list shas from S3: %s", exc)
        return []

    prefix = f"{SCAN_RESULTS_S3_PREFIX}/" if SCAN_RESULTS_S3_PREFIX else ""
    full_prefix = f"{prefix}{repo_slug}/"
    latest_by_sha: dict[str, Any] = {}
    try:
        paginator = client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=SCAN_RESULTS_S3_BUCKET, Prefix=full_prefix):
            for obj in page.get("Contents", []):
                rest = obj["Key"][len(full_prefix):]
                parts = rest.split("/", 1)
                if len(parts) < 2:
                    continue
                sha = parts[0]
                last_modified = obj["LastModified"]
                if sha not in latest_by_sha or last_modified > latest_by_sha[sha]:
                    latest_by_sha[sha] = last_modified
    except (BotoCoreError, ClientError) as exc:
        logger.warning("Error listing S3 shas for %s: %s", repo_slug, exc)
        return []

    ordered = sorted(latest_by_sha.items(), key=lambda kv: kv[1], reverse=True)
    return [(sha, lm.isoformat()) for sha, lm in ordered]


def list_scanned_repos() -> list[dict[str, str | None]]:
    """
    List repos with scan results in S3, each with its most recently
    uploaded commit SHA and when it landed. Empty list if
    SCAN_RESULTS_S3_BUCKET isn't configured or nothing has been uploaded yet.
    """
    results: list[dict[str, str | None]] = []
    for slug in _list_repo_slugs_s3():
        shas = _list_shas_for_slug_s3(slug)
        if shas:
            sha, last_modified = shas[0]
            results.append({"repo_slug": slug, "latest_sha": sha, "last_modified": last_modified})
        else:
            results.append({"repo_slug": slug, "latest_sha": None, "last_modified": None})
    return results


def list_recent_shas(repo: str, *, limit: int = 5) -> list[dict[str, str]]:
    """List the most recent commit SHAs with scan output in S3 for a repo."""
    slug = _repo_slug(repo)
    shas = _list_shas_for_slug_s3(slug)[:limit]
    return [{"sha": sha, "last_modified": lm} for sha, lm in shas]


def resolve_sha(repo: str, sha: str) -> str:
    """
    If sha == "latest" (case-insensitive), resolve to the most recently
    uploaded commit SHA in S3 for this repo. Otherwise return sha unchanged.
    """
    if sha.strip().lower() != "latest":
        return sha

    recent = list_recent_shas(repo, limit=1)
    if not recent:
        raise ScanNotFoundError(
            f"Requested sha='latest' for {repo} but no scan results were found in S3. "
            f"Set SCAN_RESULTS_S3_BUCKET, or provide an explicit sha."
        )
    return recent[0]["sha"]


def _normalize_severity(value: str | None) -> str:
    if not value:
        return "UNKNOWN"
    normalized = value.strip().upper()
    # Semgrep uses ERROR/WARNING; map to HIGH/MEDIUM for consistency.
    mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "WARN": "MEDIUM",
        "NOTE": "INFO",
    }
    normalized = mapping.get(normalized, normalized)
    return normalized if normalized in SEVERITY_ORDER else "UNKNOWN"


def _parse_trivy(payload: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for result in payload.get("Results") or []:
        target = result.get("Target")
        for vuln in result.get("Vulnerabilities") or []:
            finding_id = vuln.get("VulnerabilityID") or vuln.get("ID") or "unknown-trivy-id"
            findings.append(
                Finding(
                    id=finding_id,
                    source="trivy",
                    severity=_normalize_severity(vuln.get("Severity")),
                    title=vuln.get("Title") or vuln.get("Description") or finding_id,
                    file=target,
                    package=vuln.get("PkgName"),
                    raw=vuln,
                )
            )
        for misconfig in result.get("Misconfigurations") or []:
            finding_id = misconfig.get("ID") or misconfig.get("AVDID") or "unknown-trivy-misconfig"
            findings.append(
                Finding(
                    id=finding_id,
                    source="trivy",
                    severity=_normalize_severity(misconfig.get("Severity")),
                    title=misconfig.get("Title") or misconfig.get("Description") or finding_id,
                    file=target,
                    raw=misconfig,
                )
            )
    return findings


def _parse_semgrep(payload: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for result in payload.get("results") or []:
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        finding_id = result.get("check_id") or "unknown-semgrep-id"
        severity = _normalize_severity(extra.get("severity") or metadata.get("severity"))
        findings.append(
            Finding(
                id=finding_id,
                source="semgrep",
                severity=severity,
                title=extra.get("message") or metadata.get("name") or finding_id,
                file=result.get("path"),
                raw=result,
            )
        )
    return findings


def _load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}, got {type(data).__name__}")
    return data


def _build_summary(repo: str, sha: str, scan_dir: Path, findings: list[Finding], sources: list[str]) -> FindingsSummary:
    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    for finding in findings:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1

    affected_files = sorted({f.file for f in findings if f.file})
    finding_ids = [f.id for f in findings]

    return FindingsSummary(
        repo=repo,
        sha=sha,
        scan_dir=str(scan_dir),
        severity_counts={k: v for k, v in severity_counts.items() if v > 0},
        finding_ids=finding_ids,
        affected_files=affected_files,
        findings=findings,
        sources_present=sources,
    )


def scan_file_paths(
    repo: str,
    sha: str,
    *,
    scan_output_dir: str | None = None,
) -> tuple[str | None, str | None]:
    """
    Return (trivy_path, semgrep_path) as strings for files that exist on
    disk, or None for whichever is missing. Used to hand raw file paths to
    ci-triage-agent's run_triage(), which does its own JSON parsing.
    """
    scan_dir = _scan_dir_for(repo, sha, scan_output_dir)
    _fetch_missing_from_s3(repo, sha, scan_dir)
    trivy_path = scan_dir / "trivy.json"
    semgrep_path = scan_dir / "semgrep.json"
    return (
        str(trivy_path) if trivy_path.is_file() else None,
        str(semgrep_path) if semgrep_path.is_file() else None,
    )


def list_scan_findings(
    repo: str,
    sha: str,
    *,
    scan_output_dir: str | None = None,
) -> FindingsSummary:
    """
    Load and summarize Trivy + Semgrep JSON for a repo/commit.

    Raises ScanNotFoundError if neither scan file exists.
    """
    scan_dir = _scan_dir_for(repo, sha, scan_output_dir)
    _fetch_missing_from_s3(repo, sha, scan_dir)
    trivy_path = scan_dir / "trivy.json"
    semgrep_path = scan_dir / "semgrep.json"

    findings: list[Finding] = []
    sources: list[str] = []

    if trivy_path.is_file():
        findings.extend(_parse_trivy(_load_json(trivy_path)))
        sources.append("trivy")

    if semgrep_path.is_file():
        findings.extend(_parse_semgrep(_load_json(semgrep_path)))
        sources.append("semgrep")

    if not sources:
        raise ScanNotFoundError(
            f"No scan output found for {repo}@{sha}. "
            f"Expected trivy.json and/or semgrep.json under {scan_dir}. "
            f"Set SCAN_OUTPUT_DIR to your ci-triage-agent artifact path."
        )

    return _build_summary(repo, sha, scan_dir, findings, sources)


# ─── Weekly git-history secret scan (censcan history-scan) ────────────────────
# censcan uploads it outside the per-repo layout:
#   {prefix/}_history/latest.json  and  {prefix/}_history/{YYYY-MM-DD}/history.json
# Local copies are cached under {SCAN_OUTPUT_DIR}/_history/.


def read_history_scan(date: str = "latest", *, base_dir: str | None = None) -> dict[str, Any]:
    """Load a censcan history-scan result: 'latest' or a YYYY-MM-DD run date."""
    date = (date or "latest").strip().lower()
    if date != "latest" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ValueError("date must be 'latest' or YYYY-MM-DD")
    rel = "latest.json" if date == "latest" else f"{date}/history.json"
    local = Path(base_dir or DEFAULT_SCAN_OUTPUT_DIR).expanduser() / "_history" / rel

    if SCAN_RESULTS_S3_BUCKET:
        key_prefix = f"{SCAN_RESULTS_S3_PREFIX}/" if SCAN_RESULTS_S3_PREFIX else ""
        key = f"{key_prefix}_history/{rel}"
        try:
            local.parent.mkdir(parents=True, exist_ok=True)
            _s3_client().download_file(SCAN_RESULTS_S3_BUCKET, key, str(local))  # always refresh
        except (BotoCoreError, ClientError) as exc:
            logger.warning("Could not fetch s3://%s/%s: %s", SCAN_RESULTS_S3_BUCKET, key, exc)

    if not local.is_file():
        raise ScanNotFoundError(
            f"No history scan found for {date!r} (looked in S3 _history/{rel} and {local}). "
            "Run censcan-history-scan or check SCAN_RESULTS_S3_BUCKET."
        )
    data = json.loads(local.read_text(encoding="utf-8"))
    leaks = data.get("leaks") or []
    by_repo: dict[str, int] = {}
    for leak in leaks:
        by_repo[leak.get("repo", "?")] = by_repo.get(leak.get("repo", "?"), 0) + 1
    return {
        "scanned_at": data.get("scanned_at"),
        "run_url": data.get("run_url"),
        "total": len(leaks),
        "by_repo": dict(sorted(by_repo.items(), key=lambda kv: -kv[1])),
        "still_in_current_files": sum(1 for leak in leaks if leak.get("in_current_tree")),
        "leaks": leaks,
        "errors": data.get("errors") or [],
    }

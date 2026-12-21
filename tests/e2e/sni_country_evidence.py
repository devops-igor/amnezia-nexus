"""Closed, non-secret evidence helpers for the country SNI workflow E2E (issue #1141).

The live country workflow suite records one closed evidence file per run. Its
writer and report allowlists live here so the suite stays focused on the
workflow assertions and within the SG1 file-size ceiling.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from tests.e2e import sni_country_fixture as country_fixture
from tests.e2e import sni_fixture as fixture

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = Path(
    os.environ.get(
        "E2E_SNI_COUNTRY_EVIDENCE_DIR",
        str(REPO_ROOT / "test-artifacts" / "sni-country-verification"),
    )
)
EVIDENCE_PATH = EVIDENCE_DIR / "evidence.json"


def iso(moment: datetime) -> str:
    """Format one UTC instant in the RFC 3339 form the API emits."""
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def ts(value: str) -> datetime:
    """Parse one API RFC 3339 timestamp."""
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def code(body: Any) -> str:
    """Return the structured error code of one API response body."""
    return str(body.get("error") or "") if isinstance(body, dict) else ""


def detail(body: Any) -> str:
    """Return the operator-visible detail of one API error body."""
    return str(body.get("detail") or "") if isinstance(body, dict) else ""


def evidence_add(test: str, **fields: Any) -> None:
    """Merge one check's closed, non-secret result fields into the evidence file."""
    data: Dict[str, Any] = {}
    if EVIDENCE_PATH.is_file():
        try:
            data = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
    entry = {"test": test, "recorded_at": iso(datetime.now(timezone.utc))}
    entry.update(fields)
    data["country"] = country_fixture.COUNTRY
    data["zone"] = fixture.ZONE
    data["checks"] = [c for c in data.get("checks", []) if c.get("test") != test] + [entry]
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    temp = EVIDENCE_PATH.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temp, EVIDENCE_PATH)


def report_subset(report: Any) -> Dict[str, Any]:
    """Return only the closed allowlist of scan-report fields for evidence."""
    if not isinstance(report, dict):
        return {}
    rows = []
    for row in report.get("results") or []:
        if not isinstance(row, dict):
            continue
        rows.append(
            {
                key: row[key]
                for key in (
                    "domain",
                    "status",
                    "compatibility",
                    "resolved_ips",
                    "scope",
                    "engine_profile",
                    "recommended",
                    "sample_count",
                    "observation_count",
                    "success_count",
                )
                if key in row
            }
        )
    subset = {
        key: report[key]
        for key in ("outcome", "reason", "scope", "engine_profile", "scanned_at")
        if key in report
    }
    subset["results"] = rows
    return subset


def row(report: Any, domain: str) -> Dict[str, Any]:
    """Return one candidate's row from a scan report, failing when it is absent."""
    rows = {
        str(row.get("domain", "")).lower(): row
        for row in (report or {}).get("results") or []
        if isinstance(row, dict)
    }
    assert domain in rows, f"scan report carries no result for {domain}: {sorted(rows)}"
    return rows[domain]

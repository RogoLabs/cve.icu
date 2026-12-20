#!/usr/bin/env python3
"""
CWE Analysis Module

Weakness types across the site's counted CVEs. Counts come from every record
(the shared record source), not from the per-year top-20 lists in cve_YYYY.json:
summing those dropped any CWE outside a year's top 20, which reported 70
distinct weakness types where NVD uses hundreds.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


try:
    from data.logging_config import get_logger
except ImportError:  # pragma: no cover - depends on how the module is imported
    from logging_config import get_logger  # type: ignore[no-redef]

try:
    from cwe_names import cwe_name
    from record_source import RecordSource, default_record_source
except ImportError:  # pragma: no cover - depends on how the module is imported
    from data.cwe_names import cwe_name
    from data.record_source import RecordSource, default_record_source

logger = get_logger(__name__)


def record_cwes(record: dict[str, Any]) -> set[str]:
    """Bare CWE numbers on one NVD record, English entries only, NVD-CWE-* placeholders dropped."""
    found: set[str] = set()
    for weakness in record.get("cve", {}).get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            value = desc.get("value", "")
            if desc.get("lang") == "en" and value.startswith("CWE-"):
                found.add(value[4:])
    return found


@dataclass
class CWEAnalyzer:
    """Handles CWE-specific analysis and data processing"""

    base_dir: Path
    cache_dir: Path
    data_dir: Path
    quiet: bool = False
    current_year: int = field(default_factory=lambda: datetime.now(UTC).year)
    source: RecordSource | None = None

    def __post_init__(self) -> None:
        """Convert path arguments to Path objects if needed."""
        self.base_dir = Path(self.base_dir)
        self.cache_dir = Path(self.cache_dir)
        self.data_dir = Path(self.data_dir)

    def _tally(self, year: int | None = None) -> tuple[Counter[str], int, int]:
        """(CVEs per CWE, CVEs with at least one CWE, CVEs in scope)."""
        source = self.source or default_record_source(self.quiet)
        per_cwe: Counter[str] = Counter()
        with_cwe = 0
        in_scope = 0
        for record, _pub in source.counted_records(year):
            in_scope += 1
            cwes = record_cwes(record)
            if cwes:
                with_cwe += 1
                per_cwe.update(cwes)
        return per_cwe, with_cwe, in_scope

    @staticmethod
    def _entries(per_cwe: Counter[str]) -> list[dict[str, Any]]:
        entries = []
        # Ties broken by CWE number: Counter keeps insertion order, which follows
        # set iteration and so changes between runs with Python's hash seed.
        ranked = sorted(per_cwe.items(), key=lambda kv: (-kv[1], int(kv[0]) if kv[0].isdigit() else 1 << 30, kv[0]))
        for cwe_id, count in ranked:
            name = cwe_name(cwe_id)
            entries.append(
                {
                    "id": cwe_id,
                    "cwe": f"CWE-{cwe_id}",
                    "count": count,
                    "description": name or f"CWE-{cwe_id}",
                    "name": f"CWE-{cwe_id}: {name}" if name else f"CWE-{cwe_id}",
                }
            )
        return entries

    def _payload(self, year: int | None) -> dict[str, Any]:
        per_cwe, with_cwe, in_scope = self._tally(year)
        entries = self._entries(per_cwe)
        payload: dict[str, Any] = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            # Distinct CVEs carrying at least one CWE: a CVE with two counts once.
            "total_cves_with_cwe": with_cwe,
            "total_cves": in_scope,
            # CVE-to-CWE assignments, the denominator for per-CWE shares.
            "total_cwe_assignments": sum(per_cwe.values()),
            "total_unique_cwes": len(per_cwe),
            "top_cwes": entries,
            "top_cwes_limited": entries[:20],
        }
        if year is not None:
            payload["year"] = year
        return payload

    def generate_cwe_analysis(self, all_year_data: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Write cwe_analysis.json across every counted CVE."""
        if not self.quiet:
            logger.info("  🔍 Generating CWE analysis...")
        analysis = self._payload(None)
        with open(self.data_dir / "cwe_analysis.json", "w") as f:
            json.dump(analysis, f, indent=2)
        if not self.quiet:
            logger.info(f"  ✅ Generated CWE analysis with {analysis['total_unique_cwes']:,} unique CWEs")
        return analysis

    def generate_current_year_cwe_analysis(self, current_year_data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write cwe_analysis_current_year.json for CVEs published this year."""
        if not self.quiet:
            logger.info("    🔍 Generating current year CWE analysis...")
        analysis = self._payload(self.current_year)
        with open(self.data_dir / "cwe_analysis_current_year.json", "w") as f:
            json.dump(analysis, f, indent=2)
        if not self.quiet:
            logger.info(f"    ✅ Generated current year CWE analysis with {analysis['total_unique_cwes']} CWEs")
        return analysis

"""The record population every analysis counts.

CVEYearsAnalyzer parses the NVD feed once and buckets it by publication year.
Analyses take that analyzer as their ``source`` and iterate
``counted_records()`` instead of re-reading nvd.json, so the 1.8 GB feed is
decoded once per build and no page can count a different set of CVEs from the
yearly totals (a CVE- identifier, not rejected, published 1999 to date).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Any, Protocol


class RecordSource(Protocol):
    """Yields (nvd_record, publication_datetime) for each counted CVE."""

    def counted_records(self, year: int | None = None) -> Iterator[tuple[dict[str, Any], datetime]]: ...


def default_record_source(quiet: bool = False) -> RecordSource:
    """A fresh CVEYearsAnalyzer, for analyses run on their own outside build.py."""
    try:
        from cve_years import CVEYearsAnalyzer
    except ImportError:  # pragma: no cover - depends on how the module is imported
        from data.cve_years import CVEYearsAnalyzer
    analyzer: RecordSource = CVEYearsAnalyzer(quiet=quiet)
    return analyzer

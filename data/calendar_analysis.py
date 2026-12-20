#!/usr/bin/env python3
"""
Calendar Analysis Module for CVE.ICU

Daily publication counts for the calendar heatmap and the homepage's recent-days
chart. Counts come from the same record population as the yearly totals
(CVEYearsAnalyzer.counted_records), so a year on the calendar always sums to the
year on every other page.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any


try:
    from data.logging_config import get_logger
except ImportError:  # pragma: no cover - depends on how the module is imported
    from logging_config import get_logger  # type: ignore[no-redef]

try:
    from cve_years import best_cvss_score
    from record_source import RecordSource, default_record_source
except ImportError:  # pragma: no cover - depends on how the module is imported
    from data.cve_years import best_cvss_score
    from data.record_source import RecordSource, default_record_source

logger = get_logger(__name__)


@dataclass
class CalendarAnalyzer:
    """Analyzer for generating calendar-based CVE publication data"""

    base_dir: Path
    cache_dir: Path
    data_dir: Path
    quiet: bool = False
    source: RecordSource | None = None
    _full: dict[str, Any] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        """Convert path arguments to Path objects."""
        self.base_dir = Path(self.base_dir)
        self.cache_dir = Path(self.cache_dir)
        self.data_dir = Path(self.data_dir)

    def _daily_tallies(self) -> tuple[dict[str, int], dict[str, list[float]]]:
        """Per-day CVE counts and per-day CVSS scores (one score per CVE)."""
        source = self.source or default_record_source(self.quiet)
        counts: dict[str, int] = defaultdict(int)
        scores: dict[str, list[float]] = defaultdict(list)
        for cve_data, pub_date in source.counted_records():
            key = pub_date.strftime("%Y-%m-%d")
            counts[key] += 1
            score = best_cvss_score(cve_data)
            if score is not None:
                scores[key].append(score)
        return counts, scores

    @staticmethod
    def _date_span(first: date, last: date) -> list[str]:
        """Every date from first to last inclusive, so quiet days show as zero, not gaps."""
        days = []
        d = first
        while d <= last:
            days.append(d.isoformat())
            d += timedelta(days=1)
        return days

    @staticmethod
    def _summarise(days: list[dict[str, Any]]) -> dict[str, Any]:
        """Totals, averages and the peak for a run of daily entries."""
        total = sum(d["value"] for d in days)
        active = [d for d in days if d["value"] > 0]
        scored = sum(d.get("cvss_count", 0) for d in days)
        score_sum = sum(d.get("cvss_sum", 0.0) for d in days)
        peak = max(active, key=lambda d: d["value"]) if active else None
        return {
            "total_cves": total,
            "days_in_range": len(days),
            "total_days_with_data": len(active),
            # Over active days, as labelled on the site: weekends and holidays
            # carry no publications and would otherwise drag the figure down.
            "average_per_active_day": round(total / len(active), 2) if active else 0,
            "average_per_day": round(total / len(days), 2) if days else 0,
            "peak_day": {"date": peak["date"] if peak else None, "count": peak["value"] if peak else 0},
            # Weighted by CVE: the mean of the daily means let a 3-CVE day
            # count as much as a 400-CVE day.
            "average_cvss": round(score_sum / scored, 2) if scored else None,
            "total_with_scores": scored,
        }

    def generate_calendar_analysis(self) -> dict[str, Any] | None:
        """Write calendar_analysis.json covering 1999 to today."""
        if self._full is not None:
            return self._full
        logger.info("  📅 Generating calendar analysis...")

        counts, scores = self._daily_tallies()
        if not counts:
            logger.error("  ❌ No CVE data available for calendar analysis")
            return None

        first = date.fromisoformat(min(counts))
        last = max(date.fromisoformat(max(counts)), datetime.now(UTC).date())
        daily_data: list[dict[str, Any]] = []
        for key in self._date_span(first, last):
            entry: dict[str, Any] = {"date": key, "value": counts.get(key, 0)}
            if day_scores := scores.get(key):
                entry["avg_cvss"] = round(sum(day_scores) / len(day_scores), 1)
                entry["cvss_count"] = len(day_scores)
                entry["cvss_sum"] = round(sum(day_scores), 1)
            daily_data.append(entry)

        stats = self._summarise(daily_data)
        stats["date_range"] = {"start": daily_data[0]["date"], "end": daily_data[-1]["date"]}

        self._full = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "statistics": stats,
            "daily_data": daily_data,
            "metadata": {
                "total_records": stats["total_cves"],
                "total_days": len(daily_data),
                "data_source": "NVD",
                "analysis_type": "calendar_heatmap",
            },
        }
        with open(self.data_dir / "calendar_analysis.json", "w") as f:
            json.dump(self._full, f, separators=(",", ":"))

        if not self.quiet:
            logger.info(f"  ✅ Generated calendar analysis with {len(daily_data):,} days of data")
        return self._full

    def generate_current_year_calendar_analysis(self) -> dict[str, Any] | None:
        """Write calendar_analysis_current_year.json, reusing the full analysis."""
        logger.info("  📅 Generating current year calendar analysis...")
        full = self.generate_calendar_analysis()
        if not full:
            return None

        current_year = datetime.now(UTC).year
        days = [d for d in full["daily_data"] if d["date"].startswith(str(current_year))]
        stats = {"year": current_year, **self._summarise(days)}

        result = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "statistics": stats,
            "daily_data": days,
            "metadata": {
                "year": current_year,
                "total_days": len(days),
                "data_source": "NVD",
                "analysis_type": "current_year_calendar",
            },
        }
        with open(self.data_dir / "calendar_analysis_current_year.json", "w") as f:
            json.dump(result, f, indent=2)

        if not self.quiet:
            logger.info(f"  ✅ Generated current year calendar analysis with {len(days):,} days")
        return result


if __name__ == "__main__":
    base_dir = Path(__file__).parent.parent
    analyzer = CalendarAnalyzer(base_dir, base_dir / "data" / "cache", base_dir / "web" / "data")
    ok = analyzer.generate_current_year_calendar_analysis() is not None
    logger.info("✅ Calendar analysis complete" if ok else "❌ Calendar analysis failed")

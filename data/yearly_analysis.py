#!/usr/bin/env python3
"""
Yearly Analysis Module

Year-over-year growth for the site. The year files themselves are produced by
cve_years.py; this module only compares them.

Year-to-date comparisons are taken through the last *complete* UTC day. The
snapshot behind a build always holds a partial "today", and comparing that
partial day with a full day a year earlier biased the headline growth figure
downward every day, and to roughly -100% on 1 January.
"""

from __future__ import annotations

import calendar
import json
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any


# Logging setup
try:
    from data.logging_config import get_logger
except ImportError:  # pragma: no cover - depends on how the module is imported
    from logging_config import get_logger  # type: ignore[no-redef]

logger = get_logger(__name__)


def utc_today() -> date:
    """Today's date in UTC, the timezone NVD publication dates are in."""
    return datetime.now(UTC).date()


def same_day_prior_year(day: date) -> date:
    """The same calendar date one year earlier; 29 February maps to the 28th."""
    try:
        return day.replace(year=day.year - 1)
    except ValueError:
        return date(day.year - 1, 2, 28)


def count_through(daily_counts: dict[str, int], cutoff: date) -> int:
    """Sum daily counts for every date on or before cutoff (keys are YYYY-MM-DD)."""
    limit = cutoff.isoformat()
    return sum(int(v) for k, v in daily_counts.items() if k <= limit)


def pct_change(new: float, old: float) -> float | None:
    """Percent change from old to new, or None when there is no base to compare with."""
    if not old:
        return None
    return round((new - old) / old * 100, 1)


def daily_counts_of(year_data: dict[str, Any] | None) -> dict[str, int] | None:
    """The per-day counts inside a cve_YYYY.json payload, if it carries them."""
    if not year_data:
        return None
    counts = year_data.get("date_data", {}).get("daily_analysis", {}).get("daily_counts")
    return counts if counts else None


def ytd_comparison(
    current: dict[str, Any] | None,
    previous: dict[str, Any] | None,
    today: date,
) -> dict[str, Any]:
    """Compare the current year with the same span of the previous one.

    Returns a dict with None for every figure that cannot be computed honestly
    (no complete day yet this year, or no daily counts for the prior year).
    """
    cutoff = today - timedelta(days=1)
    result: dict[str, Any] = {
        "ytd_through": None,
        "ytd_cves_through": None,
        "prev_year_ytd_actual": None,
        "ytd_vs_prev_ytd": None,
        "ytd_absolute": None,
        "projected_full_year": None,
    }
    if cutoff.year != today.year:
        # 1 January: no complete day of the new year exists yet.
        return result

    cur_daily = daily_counts_of(current)
    if cur_daily is None:
        return result

    cur_ytd = count_through(cur_daily, cutoff)
    result["ytd_through"] = cutoff.isoformat()
    result["ytd_cves_through"] = cur_ytd

    days_elapsed = cutoff.timetuple().tm_yday
    days_in_year = 366 if calendar.isleap(today.year) else 365
    result["projected_full_year"] = round(cur_ytd / days_elapsed * days_in_year)

    prev_daily = daily_counts_of(previous)
    if prev_daily is not None:
        prev_ytd = count_through(prev_daily, same_day_prior_year(cutoff))
        result["prev_year_ytd_actual"] = prev_ytd
        result["ytd_vs_prev_ytd"] = pct_change(cur_ytd, prev_ytd)
        result["ytd_absolute"] = cur_ytd - prev_ytd
    return result


@dataclass
class YearlyAnalyzer:
    """Year-over-year growth across the site's year files."""

    base_dir: Path
    cache_dir: Path
    data_dir: Path
    quiet: bool = False
    current_year: int = field(default_factory=lambda: utc_today().year)
    available_years: list[int] = field(init=False)

    def __post_init__(self) -> None:
        """Convert path arguments and set up derived attributes."""
        self.base_dir = Path(self.base_dir)
        self.cache_dir = Path(self.cache_dir)
        self.data_dir = Path(self.data_dir)
        self.available_years = list(range(1999, self.current_year + 1))

    def _load_year_file(self, year: int) -> dict[str, Any] | None:
        """Read cve_YYYY.json from the output directory, for callers that hold summaries only."""
        year_file = self.data_dir / f"cve_{year}.json"
        try:
            with open(year_file) as f:
                data: dict[str, Any] = json.load(f)
                return data
        except (OSError, json.JSONDecodeError) as e:
            logger.warning(f"Could not read {year_file.name}: {e}")
            return None

    def generate_year_data_json(self) -> list[dict[str, Any]]:
        """Generate cve_YYYY.json for every year (used by the standalone rebuild script).

        Raises rather than inventing numbers: a placeholder dataset here once
        carried made-up CNA names and counts, which must never reach the site.
        """
        from cve_years import CVEYearsAnalyzer

        analyzer = CVEYearsAnalyzer(quiet=self.quiet)
        analyzer.ensure_data_loaded()

        all_year_data = []
        for year in self.available_years:
            year_data = analyzer.get_year_data(year)
            if not year_data:
                logger.warning(f"No data available for {year}")
                continue
            with open(self.data_dir / f"cve_{year}.json", "w") as f:
                json.dump(year_data, f, indent=2, default=str)
            all_year_data.append(year_data)
            logger.info(f"Generated cve_{year}.json ({year_data.get('total_cves', 0):,} CVEs)")

        logger.info(f"Generated {len(all_year_data)} year data files")
        return all_year_data

    def generate_growth_analysis(
        self, all_year_data: list[dict[str, Any]], today: date | None = None
    ) -> dict[str, Any]:
        """Year-over-year growth for every year, with a fair comparison for the partial one.

        Args:
            all_year_data: per-year payloads from cve_years.py.
            today: the build date (UTC). Injected by tests; defaults to now.
        """
        logger.info("Generating growth trend analysis...")
        today = today or utc_today()
        current_year = today.year

        by_year = sorted(all_year_data, key=lambda x: x["year"])
        growth_data: list[dict[str, Any]] = []

        for i, year_data in enumerate(by_year):
            year = year_data["year"]
            count = year_data["total_cves"]
            prev = by_year[i - 1] if i > 0 else None
            prev_count = prev["total_cves"] if prev else None

            if year == current_year:
                prev_full = prev if prev and prev["year"] == year - 1 else None
                if prev_full is not None and daily_counts_of(prev_full) is None:
                    # Summaries omit daily counts; the year file on disk has them.
                    prev_full = self._load_year_file(year - 1) or prev_full
                ytd = ytd_comparison(year_data, prev_full, today)
                growth_data.append(
                    {
                        "year": year,
                        "cves": count,
                        # Same-span comparison is the headline rate for a partial year.
                        "growth_rate": ytd["ytd_vs_prev_ytd"],
                        "growth_absolute": ytd["ytd_absolute"],
                        "is_ytd": True,
                        "ytd_vs_prev_full": pct_change(count, prev_count) if prev_count else None,
                        **ytd,
                    }
                )
            else:
                growth_data.append(
                    {
                        "year": year,
                        "cves": count,
                        "growth_rate": pct_change(count, prev_count) if prev_count is not None else None,
                        "growth_absolute": count - prev_count if prev_count is not None else None,
                        "is_ytd": False,
                    }
                )

        # Three-year moving average over completed years only.
        for i, entry in enumerate(growth_data):
            window = [
                g["growth_rate"]
                for g in growth_data[max(0, i - 2) : i + 1]
                if not g["is_ytd"] and g["growth_rate"] is not None
            ]
            entry["growth_rate_3yr_avg"] = (
                round(sum(window) / len(window), 1) if window and not entry["is_ytd"] else entry["growth_rate"]
            )

        completed = [g for g in growth_data if not g["is_ytd"] and g["growth_rate"] is not None]
        current_entry = next((g for g in growth_data if g["is_ytd"]), None)

        growth_analysis = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "growth_data": growth_data,
            "avg_annual_growth": round(sum(g["growth_rate"] for g in completed) / len(completed), 1)
            if completed
            else None,
            "highest_growth_year": max(completed, key=lambda x: x["growth_rate"]) if completed else None,
            "lowest_growth_year": min(completed, key=lambda x: x["growth_rate"]) if completed else None,
            "current_year_ytd": current_entry,
        }

        output_file = self.data_dir / "growth_analysis.json"
        with open(output_file, "w") as f:
            json.dump(growth_analysis, f, indent=2)

        if not self.quiet:
            logger.info(f"Generated growth analysis with {len(growth_data)} years of data")
        return growth_analysis

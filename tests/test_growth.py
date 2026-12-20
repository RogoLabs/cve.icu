"""Year-over-year growth: the comparison must cover the same span of both years."""

from __future__ import annotations

import json
from datetime import date, timedelta

import pytest

from data.yearly_analysis import (
    YearlyAnalyzer,
    count_through,
    same_day_prior_year,
    ytd_comparison,
)


def year_payload(year: int, per_day: int, through: date | None = None) -> dict:
    """A cve_YYYY.json-shaped payload with a flat daily count."""
    end = through or date(year, 12, 31)
    days = {}
    d = date(year, 1, 1)
    while d <= end:
        days[d.isoformat()] = per_day
        d += timedelta(days=1)
    return {
        "year": year,
        "total_cves": per_day * len(days),
        "date_data": {"daily_analysis": {"daily_counts": days}},
    }


class TestHelpers:
    def test_count_through_is_inclusive(self):
        counts = {"2026-01-01": 1, "2026-01-02": 2, "2026-01-03": 4}
        assert count_through(counts, date(2026, 1, 2)) == 3

    def test_leap_day_maps_to_28th(self):
        assert same_day_prior_year(date(2028, 2, 29)) == date(2027, 2, 28)
        assert same_day_prior_year(date(2027, 3, 1)) == date(2026, 3, 1)


class TestYtdComparison:
    def test_new_years_day_has_no_comparison(self):
        """On 1 January no full day exists yet, so nothing is compared (was ~-100%)."""
        today = date(2027, 1, 1)
        cur = year_payload(2027, 5, through=today)
        prev = year_payload(2026, 100)
        result = ytd_comparison(cur, prev, today)
        assert result["ytd_vs_prev_ytd"] is None
        assert result["projected_full_year"] is None
        assert result["ytd_through"] is None

    def test_partial_today_is_excluded(self):
        """Today's partial count must not be compared with a full day a year ago."""
        today = date(2026, 12, 20)
        cur = year_payload(2026, 100, through=today - timedelta(days=1))
        cur["date_data"]["daily_analysis"]["daily_counts"][today.isoformat()] = 7  # partial day
        prev = year_payload(2025, 100)
        result = ytd_comparison(cur, prev, today)
        assert result["ytd_through"] == "2026-12-19"
        assert result["ytd_vs_prev_ytd"] == 0.0
        assert result["ytd_cves_through"] == result["prev_year_ytd_actual"]

    def test_growth_and_projection(self):
        today = date(2026, 1, 11)  # ten complete days
        cur = year_payload(2026, 20, through=today)
        prev = year_payload(2025, 10)
        result = ytd_comparison(cur, prev, today)
        assert result["ytd_vs_prev_ytd"] == 100.0
        assert result["ytd_absolute"] == 100
        assert result["projected_full_year"] == 20 * 365

    def test_missing_prior_year_gives_none_not_zero(self):
        today = date(2026, 6, 1)
        result = ytd_comparison(year_payload(2026, 10, through=today), None, today)
        assert result["ytd_vs_prev_ytd"] is None
        assert result["projected_full_year"] is not None


class TestGrowthAnalysis:
    @pytest.fixture
    def analyzer(self, tmp_path):
        return YearlyAnalyzer(tmp_path, tmp_path, tmp_path, quiet=True, current_year=2026)

    def test_rows_and_ytd(self, analyzer, tmp_path):
        today = date(2026, 3, 1)
        data = [
            year_payload(2024, 10),
            year_payload(2025, 20),
            year_payload(2026, 40, through=today),
        ]
        g = analyzer.generate_growth_analysis(data, today=today)
        rows = {r["year"]: r for r in g["growth_data"]}
        assert rows[2024]["growth_rate"] is None  # no prior year on record
        assert rows[2025]["growth_rate"] == pytest.approx(100.0, abs=0.5)
        assert rows[2026]["is_ytd"] is True
        assert rows[2026]["ytd_vs_prev_ytd"] == 100.0
        assert g["current_year_ytd"]["ytd_through"] == "2026-02-28"
        assert json.loads((tmp_path / "growth_analysis.json").read_text())["growth_data"]

    def test_summary_without_daily_counts_reads_year_file(self, analyzer, tmp_path):
        """Callers holding summaries (no daily counts) fall back to cve_YYYY.json on disk."""
        today = date(2026, 3, 1)
        prev_full = year_payload(2025, 20)
        (tmp_path / "cve_2025.json").write_text(json.dumps(prev_full))
        prev_summary = {"year": 2025, "total_cves": prev_full["total_cves"]}
        g = analyzer.generate_growth_analysis([prev_summary, year_payload(2026, 20, through=today)], today=today)
        assert g["current_year_ytd"]["ytd_vs_prev_ytd"] == 0.0

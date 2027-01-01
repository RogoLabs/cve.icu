"""The shared record population and the analyses that read it."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from calendar_analysis import CalendarAnalyzer
from cpe_analysis import CPEAnalyzer
from cve_years import CVEYearsAnalyzer, best_cvss_score


def record(cve_id: str, published: str, score: float | None = None, cpe: str | None = None) -> dict:
    cve: dict = {"id": cve_id, "published": published, "vulnStatus": "Analyzed", "metrics": {}}
    if score is not None:
        cve["metrics"]["cvssMetricV31"] = [{"type": "Primary", "cvssData": {"baseScore": score}}]
    if cpe:
        cve["configurations"] = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}]
    return {"cve": cve}


class FakeSource:
    """A RecordSource over an in-memory list."""

    def __init__(self, records: list[dict]):
        self.rows = [(r, datetime.fromisoformat(r["cve"]["published"])) for r in records]

    def counted_records(self, year=None):
        return iter([(r, d) for r, d in self.rows if year is None or d.year == year])


class TestCountedRecords:
    def test_excludes_pre_1999_and_future_years(self):
        analyzer = CVEYearsAnalyzer(quiet=True)
        this_year = datetime.now(UTC).year
        rows = {
            1998: [(record("CVE-1999-0001", "1998-05-01T00:00:00"), datetime(1998, 5, 1))],
            2005: [(record("CVE-2005-0001", "2005-01-01T00:00:00"), datetime(2005, 1, 1))],
            this_year + 1: [(record("CVE-X", f"{this_year + 1}-01-01T00:00:00"), datetime(this_year + 1, 1, 1))],
        }
        analyzer.year_cve_buckets = rows
        analyzer.year_buckets_built = True
        ids = [r["cve"]["id"] for r, _ in analyzer.counted_records()]
        assert ids == ["CVE-2005-0001"]
        assert [r["cve"]["id"] for r, _ in analyzer.counted_records(2005)] == ["CVE-2005-0001"]


class TestBestCvssScore:
    def test_prefers_primary_entry(self):
        rec = {
            "cve": {
                "metrics": {
                    "cvssMetricV31": [
                        {"type": "Secondary", "cvssData": {"baseScore": 9.8}},
                        {"type": "Primary", "cvssData": {"baseScore": 5.0}},
                    ]
                }
            }
        }
        assert best_cvss_score(rec) == 5.0

    def test_v4_only_record_is_scored(self):
        rec = {"cve": {"metrics": {"cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 8.7}}]}}}
        assert best_cvss_score(rec) == 8.7

    def test_unscored(self):
        assert best_cvss_score({"cve": {"metrics": {}}}) is None


class TestCalendar:
    @pytest.fixture
    def calendar(self, tmp_path):
        source = FakeSource(
            [
                record("CVE-2020-1", "2020-01-01T10:00:00", score=10.0),
                *[record(f"CVE-2020-{i}", "2020-01-03T10:00:00", score=2.0) for i in range(2, 6)],
            ]
        )
        return CalendarAnalyzer(tmp_path, tmp_path, tmp_path, quiet=True, source=source)

    def test_quiet_days_are_zero_not_missing(self, calendar):
        days = calendar.generate_calendar_analysis()["daily_data"]
        assert [d["value"] for d in days[:3]] == [1, 0, 4]

    def test_cvss_average_is_weighted_by_cve(self, calendar):
        stats = calendar.generate_calendar_analysis()["statistics"]
        # (10 + 4 * 2) / 5, not the mean of the daily means (10 + 2) / 2 = 6
        assert stats["average_cvss"] == 3.6
        assert stats["total_cves"] == 5
        assert stats["average_per_active_day"] == 2.5

    def test_full_analysis_runs_once(self, calendar):
        first = calendar.generate_calendar_analysis()
        assert calendar.generate_calendar_analysis() is first


class TestCpe:
    def test_year_filter_and_counts(self, tmp_path):
        source = FakeSource(
            [
                record("CVE-2020-1", "2020-02-01T00:00:00", cpe="cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"),
                record("CVE-2021-1", "2021-02-01T00:00:00", cpe="cpe:2.3:o:acme:os:2:*:*:*:*:*:*:*"),
            ]
        )
        cpe = CPEAnalyzer(tmp_path, tmp_path, tmp_path, quiet=True, current_year=2021, source=source)
        vendors = cpe.generate_cpe_analysis([])["top_vendors"]
        assert [(v["vendor"], v["count"]) for v in vendors] == [("acme", 2)]
        products = cpe.generate_current_year_cpe_analysis({})["top_products"]
        assert [(p["product"], p["count"]) for p in products] == [("os", 1)]

    def test_new_year_without_cpe_data_still_writes_the_file(self, tmp_path):
        # January 1: the new year has CVEs, but NVD hasn't added CPE data yet.
        source = FakeSource(
            [
                record("CVE-2026-1", "2026-12-31T00:00:00", cpe="cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"),
                record("CVE-2027-1", "2027-01-01T00:00:00"),
            ]
        )
        cpe = CPEAnalyzer(tmp_path, tmp_path, tmp_path, quiet=True, current_year=2027, source=source)
        result = cpe.generate_current_year_cpe_analysis({})
        assert result["year"] == 2027
        assert result["total_unique_cpes"] == 0
        assert result["top_vendors"] == []
        written = json.loads((tmp_path / "cpe_analysis_current_year.json").read_text())
        assert written == result


class TestCwe:
    def test_counts_every_cwe_and_distinct_cves(self, tmp_path):
        from cwe_analysis import CWEAnalyzer

        def with_cwes(cve_id, *cwes):
            r = record(cve_id, "2026-01-05T00:00:00")
            r["cve"]["weaknesses"] = [
                {"description": [{"lang": "en", "value": c} for c in cwes]},
            ]
            return r

        source = FakeSource(
            [
                with_cwes("CVE-2026-1", "CWE-79", "CWE-89"),
                with_cwes("CVE-2026-2", "CWE-79"),
                with_cwes("CVE-2026-3", "NVD-CWE-noinfo"),
                record("CVE-2026-4", "2026-01-05T00:00:00"),
            ]
        )
        cwe = CWEAnalyzer(tmp_path, tmp_path, tmp_path, quiet=True, current_year=2026, source=source)
        result = cwe.generate_cwe_analysis()
        assert result["total_cves_with_cwe"] == 2  # distinct CVEs, placeholder excluded
        assert result["total_cwe_assignments"] == 3
        assert result["total_unique_cwes"] == 2
        top = result["top_cwes"][0]
        assert (top["id"], top["count"], top["description"]) == ("79", 2, "Cross-site Scripting (XSS)")


class TestCpeTally:
    def test_largest_cves_are_ranked_with_ties_in_feed_order(self, tmp_path):
        def rec(n: int, entries: int) -> dict:
            r = record(f"CVE-2020-{n:04d}", "2020-01-01T00:00:00")
            match = {"vulnerable": True, "criteria": "cpe:2.3:a:ibm:db2:1:*:*:*:*:*:*:*"}
            r["cve"]["configurations"] = [{"nodes": [{"cpeMatch": [match] * entries}]}]
            return r

        sizes = [1, 3, 2] * 10  # more CVEs than the list holds, many tied
        source = FakeSource([rec(i, n) for i, n in enumerate(sizes)])
        result = CPEAnalyzer(tmp_path, tmp_path, tmp_path, quiet=True, source=source).generate_cpe_analysis([])

        expected = sorted(enumerate(sizes), key=lambda row: -row[1])[:20]
        assert result["cves_with_most_cpes"] == [{"cve": f"CVE-2020-{i:04d}", "cpe_count": n} for i, n in expected]
        assert result["total_cpe_entries"] == sum(sizes)
        assert result["total_cves_with_cpes"] == 30
        assert result["cpe_type_distribution"] == [{"type": "Application", "count": 60, "percentage": 100.0}]

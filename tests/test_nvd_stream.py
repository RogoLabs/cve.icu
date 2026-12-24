"""Streaming the NVD feed and slimming its records."""

from __future__ import annotations

import copy
import json
from datetime import datetime

import pytest
from cpe_analysis import CPEAnalyzer
from cve_years import CVEYearsAnalyzer, best_cvss_score
from cwe_analysis import CWEAnalyzer, record_cwes
from nvd_stream import PackedRecords, slim_record, stream_records


def full_record(cve_id: str = "CVE-2026-0001", status: str = "Analyzed") -> dict:
    """An NVD 2.0 record with every field the analyses read, plus ones they do not."""
    return {
        "cve": {
            "id": cve_id,
            "sourceIdentifier": "secure@microsoft.com",
            "published": "2026-03-10T17:15:00.000",
            "lastModified": "2026-03-12T09:00:00.000",
            "vulnStatus": status,
            "cveTags": [{"sourceIdentifier": "x", "tags": ["disputed"]}],
            "descriptions": [
                {"lang": "en", "value": "A long description " * 40},
                {"lang": "es", "value": "Una descripcion larga " * 40},
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                            "attackVector": "NETWORK",
                        },
                        "exploitabilityScore": 3.9,
                        "impactScore": 5.9,
                    },
                    {
                        "source": "secure@microsoft.com",
                        "type": "Secondary",
                        "cvssData": {"version": "3.1", "baseScore": 8.8, "baseSeverity": "HIGH"},
                    },
                ],
                "cvssMetricV2": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {"version": "2.0", "baseScore": 7.5},
                        "baseSeverity": "HIGH",
                    }
                ],
            },
            "weaknesses": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "description": [{"lang": "en", "value": "CWE-79"}, {"lang": "es", "value": "CWE-79"}],
                },
                {"source": "x", "type": "Secondary", "description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},
            ],
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "negate": False,
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "120.0",
                                    "matchCriteriaId": "A1B2C3",
                                },
                                {
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:o:microsoft:windows_11:-:*:*:*:*:*:*:*",
                                    "matchCriteriaId": "D4E5F6",
                                },
                            ],
                        }
                    ]
                }
            ],
            "references": [
                {"url": "https://msrc.microsoft.com/a", "source": "x", "tags": ["Vendor Advisory", "Patch"]},
                {"url": "https://example.com/b", "source": "x"},
            ],
        }
    }


def write_feed(path, records, sep=","):
    path.write_text("[" + sep.join(json.dumps(r) for r in records) + "]", encoding="utf-8")


class TestStreamRecords:
    @pytest.mark.parametrize("chunk_size", [7, 64, 1 << 20])
    def test_yields_every_record_across_chunk_boundaries(self, tmp_path, chunk_size):
        records = [full_record(f"CVE-2026-{i:04d}") for i in range(25)]
        write_feed(tmp_path / "nvd.json", records)
        got = list(stream_records(tmp_path / "nvd.json", chunk_size=chunk_size))
        assert got == records

    def test_whitespace_between_records(self, tmp_path):
        records = [{"cve": {"id": "CVE-1"}}, {"cve": {"id": "CVE-2"}}]
        (tmp_path / "nvd.json").write_text("\n [\n" + ",\n  ".join(map(json.dumps, records)) + "\n]\n")
        assert list(stream_records(tmp_path / "nvd.json", chunk_size=5)) == records

    def test_empty_array(self, tmp_path):
        (tmp_path / "nvd.json").write_text("[]")
        assert list(stream_records(tmp_path / "nvd.json")) == []

    def test_truncated_feed_raises(self, tmp_path):
        """A cut-off download must fail the build, not shrink it silently."""
        write_feed(tmp_path / "nvd.json", [full_record("CVE-1"), full_record("CVE-2")])
        text = (tmp_path / "nvd.json").read_text()
        (tmp_path / "nvd.json").write_text(text[: len(text) // 2 + 100])
        with pytest.raises(ValueError):
            list(stream_records(tmp_path / "nvd.json", chunk_size=256))

    def test_missing_closing_bracket_raises(self, tmp_path):
        (tmp_path / "nvd.json").write_text('[{"cve": {"id": "CVE-1"}},')
        with pytest.raises(ValueError, match="closing"):
            list(stream_records(tmp_path / "nvd.json"))

    def test_not_an_array_raises(self, tmp_path):
        (tmp_path / "nvd.json").write_text('{"cve": {}}')
        with pytest.raises(ValueError, match="not a JSON array"):
            list(stream_records(tmp_path / "nvd.json"))


class TestSlimRecord:
    def test_drops_unread_fields(self):
        slim = slim_record(full_record())["cve"]
        assert "descriptions" not in slim
        assert "url" not in slim["references"][0]
        assert len(slim["references"]) == 1  # untagged references carry nothing counted
        match = slim["configurations"][0]["nodes"][0]["cpeMatch"][0]
        assert set(match) == {"criteria", "vulnerable"}
        assert "vectorString" not in slim["metrics"]["cvssMetricV31"][0]["cvssData"]

    def test_does_not_modify_the_input(self):
        raw = full_record()
        before = copy.deepcopy(raw)
        slim_record(raw)
        assert raw == before

    def test_every_extractor_reads_the_same_values(self):
        """The guarantee slimming rests on: nothing an analysis reads changes."""
        raw = full_record()
        slim = slim_record(copy.deepcopy(raw))
        years = CVEYearsAnalyzer(quiet=True)
        for extract in (
            years.extract_all_cvss_versions,
            years.extract_severity_info,
            years.extract_cwe_info,
            years.extract_cpe_vendor_info,
            years.extract_vendor_info,
            years.parse_cve_date,
            best_cvss_score,
            record_cwes,
        ):
            assert extract(slim) == extract(raw), extract.__name__
        ref_tags = lambda r: [t for ref in r["cve"].get("references", []) for t in ref.get("tags", [])]  # noqa: E731
        assert ref_tags(slim) == ref_tags(raw)
        for key in ("id", "vulnStatus", "cveTags", "sourceIdentifier"):
            assert slim["cve"][key] == raw["cve"][key]

    def test_analyses_match_on_full_and_slim_records(self, tmp_path):
        raws = [full_record(f"CVE-2026-{i:04d}") for i in range(3)]
        raws[1]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = (
            "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"
        )

        class Source:
            def __init__(self, records):
                self.rows = [(r, datetime(2026, 3, 10)) for r in records]

            def counted_records(self, year=None):
                return iter(self.rows)

        def run(records, out):
            out.mkdir()
            cpe = CPEAnalyzer(out, out, out, quiet=True, current_year=2026, source=Source(records))
            cwe = CWEAnalyzer(out, out, out, quiet=True, current_year=2026, source=Source(records))
            return cpe._tally(), cwe._tally()

        assert run(raws, tmp_path / "full") == run([slim_record(r) for r in raws], tmp_path / "slim")


class TestPackedRecords:
    @pytest.mark.parametrize("count", [0, 1, 499, 500, 501, 1203])
    @pytest.mark.parametrize("flush", [True, False])
    def test_returns_every_row_in_order(self, count, flush):
        rows = [(slim_record(full_record(f"CVE-2026-{i:04d}")), datetime(2026, 1, 1, i % 24)) for i in range(count)]
        packed = PackedRecords()
        for row in rows:
            packed.append(row)
        if flush:
            packed.flush()
        assert len(packed) == count
        assert list(packed) == rows
        assert list(packed) == rows  # readable more than once

    def test_changing_a_read_record_does_not_change_the_store(self):
        packed = PackedRecords()
        packed.append((slim_record(full_record()), datetime(2026, 1, 1)))
        packed.flush()
        next(iter(packed))[0]["cve"].clear()
        assert next(iter(packed))[0]["cve"]["id"] == "CVE-2026-0001"


class TestYearBuckets:
    def test_streams_and_filters_the_feed(self, tmp_path):
        records = [
            full_record("CVE-2026-0001"),
            full_record("CVE-2026-0002", status="Rejected"),
            {"cve": {"id": "NOT-A-CVE", "published": "2026-01-01T00:00:00.000"}},
            full_record("CVE-2026-0003"),
        ]
        write_feed(tmp_path / "nvd.json", records)
        analyzer = CVEYearsAnalyzer(quiet=True)
        analyzer.data_file = tmp_path / "nvd.json"
        kept = [r["cve"]["id"] for r, _ in analyzer.counted_records()]
        assert kept == ["CVE-2026-0001", "CVE-2026-0003"]
        assert "descriptions" not in next(analyzer.counted_records())[0]["cve"]


class TestFeedValidation:
    def downloader(self, tmp_path):
        from download_cve_data import CVEDataDownloader

        return CVEDataDownloader(cache_dir=tmp_path, quiet=True)

    def test_valid_feed_passes_and_scan_is_reused(self, tmp_path):
        feed = tmp_path / "nvd.json"
        write_feed(feed, [full_record("CVE-2025-0001"), full_record("CVE-2026-0002"), {"cve": {"id": "X"}}])
        d = self.downloader(tmp_path)
        assert d.validate_json_format(feed)
        scan = d.scan_feed(feed)
        assert scan == {"total_records": 3, "cve_records": 2, "year_counts": {2025: 1, 2026: 1}}
        assert d.scan_feed(feed) is scan  # one pass per build

    def test_truncated_feed_fails_validation(self, tmp_path):
        feed = tmp_path / "nvd.json"
        write_feed(feed, [full_record("CVE-2026-0001"), full_record("CVE-2026-0002")])
        feed.write_text(feed.read_text()[:-200])
        assert not self.downloader(tmp_path).validate_json_format(feed)

    def test_feed_without_cves_fails_validation(self, tmp_path):
        feed = tmp_path / "nvd.json"
        write_feed(feed, [{"cve": {"id": "NOT-A-CVE"}}])
        assert not self.downloader(tmp_path).validate_json_format(feed)

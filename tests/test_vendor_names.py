"""Tests for CPE vendor display names."""

from datetime import datetime

from cpe_analysis import CPEAnalyzer
from cve_years import CVEYearsAnalyzer
from vendor_names import vendor_display_name


class TestVendorDisplayName:
    def test_known_vendors_keep_their_spelling(self):
        assert vendor_display_name("ibm") == "IBM"
        assert vendor_display_name("redhat") == "Red Hat"
        assert vendor_display_name("hp") == "HP"
        assert vendor_display_name("dlink") == "D-Link"
        assert vendor_display_name("opensuse") == "openSUSE"

    def test_unknown_vendor_falls_back_to_title_case(self):
        assert vendor_display_name("microsoft") == "Microsoft"
        assert vendor_display_name("francisco_burzi") == "Francisco Burzi"

    def test_year_vendors_use_display_names(self):
        record = {
            "cve": {
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "cpe:2.3:a:ibm:db2:*:*:*:*:*:*:*:*"},
                                    {"criteria": "cpe:2.3:o:redhat:linux:*:*:*:*:*:*:*:*"},
                                    {"criteria": "cpe:2.3:a:ibm:websphere:*:*:*:*:*:*:*:*"},
                                ]
                            }
                        ]
                    }
                ]
            }
        }
        analyzer = CVEYearsAnalyzer.__new__(CVEYearsAnalyzer)
        assert analyzer.extract_cpe_vendor_info(record) == ["IBM", "Red Hat"]


def cpe_record(*criteria: str) -> dict:
    return {
        "cve": {"configurations": [{"nodes": [{"cpeMatch": [{"criteria": c, "vulnerable": True} for c in criteria]}]}]}
    }


class TestProductsPageVendorNames:
    def test_cpe_analysis_adds_display_names(self, tmp_path):
        rows = [
            (cpe_record("cpe:2.3:a:ibm:db2:11.5:*:*:*:*:*:*:*"), datetime(2026, 3, 10)),
            (cpe_record("cpe:2.3:o:redhat:enterprise_linux:8:*:*:*:*:*:*:*"), datetime(2026, 3, 11)),
        ]

        class Source:
            def counted_records(self, year=None):
                return iter(rows)

        analyzer = CPEAnalyzer(tmp_path, tmp_path, tmp_path, quiet=True, current_year=2026, source=Source())
        for result in (analyzer.generate_cpe_analysis([]), analyzer.generate_current_year_cpe_analysis({})):
            vendors = {v["vendor"]: v["vendor_name"] for v in result["top_vendors"]}
            assert vendors == {"ibm": "IBM", "redhat": "Red Hat"}
            assert {p["vendor_name"] for p in result["top_products"]} == {"IBM", "Red Hat"}
            assert {c["vendor_name"] for c in result["top_cpes"]} == {"IBM", "Red Hat"}

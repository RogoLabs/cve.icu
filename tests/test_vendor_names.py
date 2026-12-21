"""Tests for CPE vendor display names."""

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

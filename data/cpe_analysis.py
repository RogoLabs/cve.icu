#!/usr/bin/env python3
"""
CPE Analysis Module
Handles all CPE (Common Platform Enumeration) related data processing and analysis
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
    from record_source import RecordSource, default_record_source
except ImportError:  # pragma: no cover - depends on how the module is imported
    from data.record_source import RecordSource, default_record_source

try:
    from vendor_names import vendor_display_name
except ImportError:  # pragma: no cover - depends on how the module is imported
    from data.vendor_names import vendor_display_name

logger = get_logger(__name__)


# How many CVEs the "most CPE entries" list names.
LARGEST_CVES = 20


@dataclass
class CPETally:
    """Vulnerable CPE matches over a set of CVEs."""

    cpe_counts: Counter[str]
    cves_with_cpes: int
    largest_cves: list[tuple[str, int]]


@dataclass
class CPEAnalyzer:
    """Handles CPE-specific analysis and data processing"""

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

    def extract_cpe_vendor(self, cpe_string: str) -> str:
        """Extract vendor from CPE string (cpe:2.3:a:vendor:product:...)"""
        try:
            parts = cpe_string.split(":")
            if len(parts) >= 4:
                return parts[3]  # vendor is at index 3
            return "unknown"
        except (TypeError, AttributeError, IndexError):
            return "unknown"

    def extract_cpe_product(self, cpe_string: str) -> str:
        """Extract product from CPE string (cpe:2.3:a:vendor:product:...)"""
        try:
            parts = cpe_string.split(":")
            if len(parts) >= 5:
                return parts[4]  # product is at index 4
            return "unknown"
        except (TypeError, AttributeError, IndexError):
            return "unknown"

    def extract_cpe_type(self, cpe_string: str) -> str:
        """Extract CPE type from CPE string (a=application, o=operating_system, h=hardware)"""
        try:
            parts = cpe_string.split(":")
            if len(parts) >= 3:
                cpe_type = parts[2]
                type_map = {"a": "Application", "o": "Operating System", "h": "Hardware"}
                return type_map.get(cpe_type, "Unknown")
            return "Unknown"
        except (TypeError, AttributeError, IndexError):
            return "Unknown"

    def generate_cpe_analysis(self, all_year_data: list[dict[str, Any]]) -> dict[str, Any]:
        """Generate CPE analysis across all years"""
        if not self.quiet:
            logger.info("  🔍 Generating CPE analysis...")

        tally = self._tally()
        if not tally:
            logger.warning("  ⚠️  No CPE data found, generating minimal analysis")
            return self._generate_minimal_cpe_analysis()

        cpe_analysis = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            **self._summarize(tally, top_cpes=50, top_names=20),
        }
        with open(self.data_dir / "cpe_analysis.json", "w") as f:
            json.dump(cpe_analysis, f, indent=2)

        logger.info(f"  ✅ Generated CPE analysis with {cpe_analysis['total_unique_cpes']:,} unique CPEs")
        return cpe_analysis

    def generate_current_year_cpe_analysis(self, current_year_data: dict[str, Any]) -> dict[str, Any]:
        """Generate current year CPE analysis"""
        logger.info("    🔍 Generating current year CPE analysis...")

        tally = self._tally(year=self.current_year)
        if tally:
            summary = self._summarize(tally, top_cpes=30, top_names=15)
        else:
            # Normal for the first days of a year: NVD adds CPE configurations
            # days after a CVE is published, so on January 1 the new year has
            # CVEs but no product data yet. Publish an empty analysis for the
            # year rather than nothing, which the build treats as a missing
            # artifact and fails on (every run of 2027-01-01 did).
            logger.warning(f"    ⚠️  No CPE data found for {self.current_year} yet, publishing an empty analysis")
            summary = {k: v for k, v in self._generate_minimal_cpe_analysis().items() if k != "generated_at"}

        cpe_analysis = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "year": self.current_year,
            **summary,
        }
        with open(self.data_dir / "cpe_analysis_current_year.json", "w") as f:
            json.dump(cpe_analysis, f, indent=2)

        logger.info(
            f"    ✅ Generated current year CPE analysis with {cpe_analysis['total_unique_cpes']:,} unique CPEs"
        )
        return cpe_analysis

    def _summarize(self, tally: CPETally, top_cpes: int, top_names: int) -> dict[str, Any]:
        """The published figures for one tally."""
        # Vendors, products and types all follow from the CPE string, so they are
        # added up from the unique strings rather than kept for every entry.
        vendor_counts: Counter[str] = Counter()
        # Keyed by vendor and product: the bare product name merges different
        # vendors' products (Samsung's and Google's "android", Adobe's and SAP's "commerce").
        product_counts: Counter[tuple[str, str]] = Counter()
        type_counts: Counter[str] = Counter()
        for cpe, count in tally.cpe_counts.items():
            vendor = self.extract_cpe_vendor(cpe)
            vendor_counts[vendor] += count
            product_counts[(vendor, self.extract_cpe_product(cpe))] += count
            type_counts[self.extract_cpe_type(cpe)] += count
        entries = tally.cpe_counts.total()

        return {
            "total_unique_cpes": len(tally.cpe_counts),
            "total_cpe_entries": entries,
            "total_cves_with_cpes": tally.cves_with_cpes,
            "total_unique_vendors": len(vendor_counts),
            "total_unique_products": len(product_counts),
            "top_cpes": [
                {
                    "cpe": cpe,
                    "count": count,
                    "vendor": (vendor := self.extract_cpe_vendor(cpe)),
                    "vendor_name": vendor_display_name(vendor),
                    "product": self.extract_cpe_product(cpe),
                    "type": self.extract_cpe_type(cpe),
                }
                for cpe, count in tally.cpe_counts.most_common(top_cpes)
            ],
            "top_vendors": [
                {"vendor": vendor, "vendor_name": vendor_display_name(vendor), "count": count}
                for vendor, count in vendor_counts.most_common(top_names)
            ],
            "top_products": [
                {"vendor": vendor, "vendor_name": vendor_display_name(vendor), "product": product, "count": count}
                for (vendor, product), count in product_counts.most_common(top_names)
            ],
            "cpe_type_distribution": [
                {"type": cpe_type, "count": count, "percentage": round(count / entries * 100, 1)}
                for cpe_type, count in type_counts.most_common()
            ],
            "cves_with_most_cpes": [{"cve": cve, "cpe_count": count} for cve, count in tally.largest_cves],
            "average_cpes_per_cve": round(entries / tally.cves_with_cpes, 1),
        }

    def _tally(self, year: int | None = None) -> CPETally | None:
        """Count vulnerable CPE matches on the site's counted records.

        Reads the shared record source rather than re-parsing nvd.json, so
        rejected and pre-1999 records are excluded exactly as in the yearly
        totals, and the feed is decoded once per build. Counts as it reads: a
        list of all 2.7 million entries took hundreds of megabytes.
        """
        source = self.source or default_record_source(self.quiet)
        cpe_counts: Counter[str] = Counter()
        cves_with_cpes = 0
        largest: list[tuple[str, int]] = []

        try:
            for cve_item, _pub in source.counted_records(year):
                cve_data = cve_item.get("cve", cve_item)
                found = 0
                for config in cve_data.get("configurations", []) or []:
                    for node in config.get("nodes", []) or []:
                        for cpe_match in node.get("cpeMatch", []) or []:
                            if not cpe_match.get("vulnerable", False):
                                continue
                            if cpe_string := cpe_match.get("criteria", ""):
                                cpe_counts[cpe_string] += 1
                                found += 1
                if not found:
                    continue
                cves_with_cpes += 1
                if len(largest) < LARGEST_CVES or found > largest[-1][1]:
                    largest.append((cve_data.get("id", ""), found))
                    # Stable, so equal counts stay in feed order.
                    largest.sort(key=lambda row: row[1], reverse=True)
                    del largest[LARGEST_CVES:]
        except (OSError, ValueError) as e:
            logger.error(f"    ❌ Could not read CVE records for CPE analysis: {e}")
            return None

        if not cpe_counts:
            return None
        if not self.quiet:
            scope = f" for {year}" if year else ""
            logger.info(f"    ✅ Processed {cpe_counts.total():,} CPE entries from {cves_with_cpes:,} CVEs{scope}")
        return CPETally(cpe_counts, cves_with_cpes, largest)

    def _generate_minimal_cpe_analysis(self) -> dict[str, Any]:
        """Generate minimal CPE analysis when no data is available"""
        return {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "total_unique_cpes": 0,
            "total_cpe_entries": 0,
            "total_cves_with_cpes": 0,
            "total_unique_vendors": 0,
            "total_unique_products": 0,
            "top_cpes": [],
            "top_vendors": [],
            "top_products": [],
            "cpe_type_distribution": [],
            "cves_with_most_cpes": [],
            "average_cpes_per_cve": 0,
        }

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

        # Process raw CVE data to extract CPE information
        cpe_data = self._process_cpe_data_from_cache()

        if not cpe_data:
            logger.warning("  ⚠️  No CPE data found, generating minimal analysis")
            return self._generate_minimal_cpe_analysis()

        # Analyze CPE patterns
        cpe_counts = Counter(cpe_data["cpe_list"])
        vendor_counts = Counter(cpe_data["vendor_list"])
        # Keyed by vendor and product: the bare product name merges different
        # vendors' products (Samsung's and Google's "android", Adobe's and SAP's "commerce").
        product_counts = Counter(zip(cpe_data["vendor_list"], cpe_data["product_list"], strict=True))
        type_counts = Counter(cpe_data["type_list"])

        # Get top CPEs
        top_cpes = []
        for cpe, count in cpe_counts.most_common(50):
            vendor = self.extract_cpe_vendor(cpe)
            product = self.extract_cpe_product(cpe)
            cpe_type = self.extract_cpe_type(cpe)

            top_cpes.append(
                {
                    "cpe": cpe,
                    "count": count,
                    "vendor": vendor,
                    "vendor_name": vendor_display_name(vendor),
                    "product": product,
                    "type": cpe_type,
                }
            )

        # Get top vendors
        top_vendors = [
            {"vendor": vendor, "vendor_name": vendor_display_name(vendor), "count": count}
            for vendor, count in vendor_counts.most_common(20)
        ]

        # Get top products
        top_products = [
            {"vendor": vendor, "vendor_name": vendor_display_name(vendor), "product": product, "count": count}
            for (vendor, product), count in product_counts.most_common(20)
        ]

        # CPE type distribution
        cpe_type_distribution = [
            {"type": cpe_type, "count": count, "percentage": round(count / len(cpe_data["type_list"]) * 100, 1)}
            for cpe_type, count in type_counts.most_common()
        ]

        # Calculate CVEs with most CPEs
        cve_cpe_counts = Counter(cpe_data["cve_list"])
        cves_with_most_cpes = []
        for cve, cpe_count in cve_cpe_counts.most_common(20):
            cves_with_most_cpes.append({"cve": cve, "cpe_count": cpe_count})

        cpe_analysis = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "total_unique_cpes": len(cpe_counts),
            "total_cpe_entries": len(cpe_data["cpe_list"]),
            "total_cves_with_cpes": len(set(cpe_data["cve_list"])),
            "total_unique_vendors": len(vendor_counts),
            "total_unique_products": len(product_counts),
            "top_cpes": top_cpes,
            "top_vendors": top_vendors,
            "top_products": top_products,
            "cpe_type_distribution": cpe_type_distribution,
            "cves_with_most_cpes": cves_with_most_cpes,
            "average_cpes_per_cve": round(len(cpe_data["cpe_list"]) / len(set(cpe_data["cve_list"])), 1)
            if cpe_data["cve_list"]
            else 0,
        }

        # Save to file
        output_file = self.data_dir / "cpe_analysis.json"
        with open(output_file, "w") as f:
            json.dump(cpe_analysis, f, indent=2)

        logger.info(f"  ✅ Generated CPE analysis with {len(cpe_counts):,} unique CPEs")
        return cpe_analysis

    def generate_current_year_cpe_analysis(self, current_year_data: dict[str, Any]) -> dict[str, Any]:
        """Generate current year CPE analysis"""
        logger.info("    🔍 Generating current year CPE analysis...")

        # Process current year CPE data from cache
        current_year_cpe_data = self._process_current_year_cpe_data()

        if not current_year_cpe_data:
            logger.warning(f"    ⚠️  No CPE data found for {self.current_year}")
            return {}

        # Analyze current year CPE patterns
        cpe_counts = Counter(current_year_cpe_data["cpe_list"])
        vendor_counts = Counter(current_year_cpe_data["vendor_list"])
        # Keyed by vendor and product: the bare product name merges different
        # vendors' products (Samsung's and Google's "android", Adobe's and SAP's "commerce").
        product_counts = Counter(
            zip(current_year_cpe_data["vendor_list"], current_year_cpe_data["product_list"], strict=True)
        )
        type_counts = Counter(current_year_cpe_data["type_list"])

        # Get top CPEs for current year
        top_cpes = []
        for cpe, count in cpe_counts.most_common(30):
            vendor = self.extract_cpe_vendor(cpe)
            product = self.extract_cpe_product(cpe)
            cpe_type = self.extract_cpe_type(cpe)

            top_cpes.append(
                {
                    "cpe": cpe,
                    "count": count,
                    "vendor": vendor,
                    "vendor_name": vendor_display_name(vendor),
                    "product": product,
                    "type": cpe_type,
                }
            )

        # Get top vendors for current year
        top_vendors = [
            {"vendor": vendor, "vendor_name": vendor_display_name(vendor), "count": count}
            for vendor, count in vendor_counts.most_common(15)
        ]

        # Get top products for current year
        top_products = [
            {"vendor": vendor, "vendor_name": vendor_display_name(vendor), "product": product, "count": count}
            for (vendor, product), count in product_counts.most_common(15)
        ]

        # CPE type distribution for current year
        cpe_type_distribution = [
            {
                "type": cpe_type,
                "count": count,
                "percentage": round(count / len(current_year_cpe_data["type_list"]) * 100, 1),
            }
            for cpe_type, count in type_counts.most_common()
        ]

        # Calculate CVEs with most CPEs for current year
        cve_cpe_counts = Counter(current_year_cpe_data["cve_list"])
        cves_with_most_cpes = []
        for cve, cpe_count in cve_cpe_counts.most_common(20):
            cves_with_most_cpes.append({"cve": cve, "cpe_count": cpe_count})

        current_year_cpe_analysis = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "year": self.current_year,
            "total_unique_cpes": len(cpe_counts),
            "total_cpe_entries": len(current_year_cpe_data["cpe_list"]),
            "total_cves_with_cpes": len(set(current_year_cpe_data["cve_list"])),
            "total_unique_vendors": len(vendor_counts),
            "total_unique_products": len(product_counts),
            "top_cpes": top_cpes,
            "top_vendors": top_vendors,
            "top_products": top_products,
            "cpe_type_distribution": cpe_type_distribution,
            "cves_with_most_cpes": cves_with_most_cpes,
            "average_cpes_per_cve": round(
                len(current_year_cpe_data["cpe_list"]) / len(set(current_year_cpe_data["cve_list"])), 1
            )
            if current_year_cpe_data["cve_list"]
            else 0,
        }

        # Save current year analysis
        current_year_file = self.data_dir / "cpe_analysis_current_year.json"
        with open(current_year_file, "w") as f:
            json.dump(current_year_cpe_analysis, f, indent=2)

        logger.info(f"    ✅ Generated current year CPE analysis with {len(cpe_counts)} unique CPEs")
        return current_year_cpe_analysis

    def _process_cpe_data_from_cache(self) -> dict[str, list[str]] | None:
        """CPE entries across every counted CVE."""
        return self._collect_cpe_data()

    def _process_current_year_cpe_data(self) -> dict[str, list[str]] | None:
        """CPE entries for CVEs published in the current year."""
        return self._collect_cpe_data(year=self.current_year)

    def _collect_cpe_data(self, year: int | None = None) -> dict[str, list[str]] | None:
        """Walk vulnerable CPE matches on the site's counted records.

        Reads the shared record source rather than re-parsing nvd.json, so
        rejected and pre-1999 records are excluded exactly as in the yearly
        totals, and the feed is decoded once per build.
        """
        source = self.source or default_record_source(self.quiet)
        cpe_list: list[str] = []
        vendor_list: list[str] = []
        product_list: list[str] = []
        type_list: list[str] = []
        cve_list: list[str] = []

        try:
            for cve_item, _pub in source.counted_records(year):
                cve_data = cve_item.get("cve", cve_item)
                cve_id = cve_data.get("id", "")
                for config in cve_data.get("configurations", []) or []:
                    for node in config.get("nodes", []) or []:
                        for cpe_match in node.get("cpeMatch", []) or []:
                            if not cpe_match.get("vulnerable", False):
                                continue
                            if cpe_string := cpe_match.get("criteria", ""):
                                cpe_list.append(cpe_string)
                                cve_list.append(cve_id)
                                vendor_list.append(self.extract_cpe_vendor(cpe_string))
                                product_list.append(self.extract_cpe_product(cpe_string))
                                type_list.append(self.extract_cpe_type(cpe_string))
        except (OSError, ValueError) as e:
            logger.error(f"    ❌ Could not read CVE records for CPE analysis: {e}")
            return None

        if not cpe_list:
            return None
        if not self.quiet:
            scope = f" for {year}" if year else ""
            logger.info(f"    ✅ Processed {len(cpe_list):,} CPE entries from {len(set(cve_list)):,} CVEs{scope}")

        return {
            "cpe_list": cpe_list,
            "vendor_list": vendor_list,
            "product_list": product_list,
            "type_list": type_list,
            "cve_list": cve_list,
        }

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

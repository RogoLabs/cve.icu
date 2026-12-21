#!/usr/bin/env python3
"""
CVE Years Analyzer
Processes CVE data from JSONL file and generates yearly analysis data
Handles historical data (1999-2016) and individual years (2017-present)

Performance Optimizations (2026-01-10):
- Optimized JSON loading with orjson (when available)
- Cached date parsing for repeated date strings
- Pre-computed lookup tables for severity normalization
- Reduced memory allocations in hot loops
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from download_cve_data import CVEDataDownloader


try:
    from cwe_names import cwe_name
except ImportError:  # pragma: no cover - depends on how the module is imported
    from data.cwe_names import cwe_name


# orjson parses the 1.8 GB feed several times faster than the stdlib. It is an
# optional speedup, not a dependency: pip-audit flags orjson 3.13.0 with
# advisories that have no fixed release yet. Install it locally if you want it.
try:
    import orjson
except ImportError:  # pragma: no cover - optional speedup
    orjson = None  # type: ignore[assignment]

try:
    from data.logging_config import get_logger
except ImportError:  # pragma: no cover - depends on how the module is imported
    from logging_config import get_logger  # type: ignore[no-redef]

logger = get_logger(__name__)


# Pre-computed severity normalization lookup (faster than match/case in hot loop)
_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "C": "CRITICAL",
    "HIGH": "HIGH",
    "H": "HIGH",
    "MEDIUM": "MEDIUM",
    "MED": "MEDIUM",
    "M": "MEDIUM",
    "LOW": "LOW",
    "L": "LOW",
    "NONE": "NONE",
    "N": "NONE",
}


@lru_cache(maxsize=10000)
def _fast_parse_date(date_str: str) -> datetime | None:
    """Parse ISO date string with caching for repeated values."""
    if not date_str:
        return None
    try:
        return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def primary_metric(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The NVD-assessed ("Primary") entry from a metrics list, else the first.

    A record can carry both NVD's own score and a CNA's ("Secondary"), in either
    order. Taking entries[0] blindly mixed the two sources between records.
    """
    for entry in entries:
        if entry.get("type") == "Primary":
            return entry
    return entries[0]


# Version preference when one score must represent a CVE: newest first.
CVSS_METRIC_KEYS: tuple[tuple[str, str], ...] = (
    ("cvssMetricV40", "v4.0"),
    ("cvssMetricV31", "v3.1"),
    ("cvssMetricV30", "v3.0"),
    ("cvssMetricV2", "v2.0"),
)


def best_cvss_score(cve_data: dict[str, Any]) -> float | None:
    """One base score per CVE: the newest CVSS version, NVD's own entry preferred."""
    metrics = cve_data.get("cve", {}).get("metrics", {})
    for key, _label in CVSS_METRIC_KEYS:
        entries = metrics.get(key)
        if entries:
            score = (primary_metric(entries).get("cvssData") or {}).get("baseScore")
            try:
                return float(score)
            except (TypeError, ValueError):
                continue
    return None


def _normalize_severity_fast(severity: str | None) -> str:
    """Normalize severity using pre-computed lookup table."""
    if not severity:
        return "UNKNOWN"
    key = severity.strip().upper()
    return _SEVERITY_MAP.get(key, key or "UNKNOWN")


@dataclass
class CVEYearsAnalyzer:
    """Analyzes CVE data by year and generates structured data for visualization"""

    quiet: bool = False
    base_dir: Path = field(default_factory=lambda: Path(__file__).parent)
    downloader: CVEDataDownloader = field(default=None, init=False)
    data_file: Path | None = None
    year_data_cache: dict[int, dict[str, Any]] = field(default_factory=dict)
    cna_list: dict[str, Any] = field(default_factory=dict)
    cna_name_map: dict[str, str] = field(default_factory=dict)
    all_cves_cache: list[dict[str, Any]] | None = None
    year_cve_buckets: dict[int, list[tuple[dict[str, Any], datetime]]] = field(default_factory=dict)
    year_buckets_built: bool = False
    epss_mapping: dict[str, dict[str, Any]] = field(default_factory=dict)
    kev_mapping: dict[str, bool] = field(default_factory=dict)
    threat_mappings_loaded: bool = False

    def __post_init__(self) -> None:
        """Initialize downloader and log startup."""
        self.downloader = CVEDataDownloader(quiet=self.quiet)
        if not self.quiet:
            logger.info("📊 CVE Years Analyzer Initialized")
            logger.info(f"📅 Target coverage: 1999-{datetime.now(UTC).year}")

    def extract_severity_info(self, cve_data: dict[str, Any]) -> dict[str, Any]:
        """Extract normalized CVSS severity and score from a CVE record.

        This is intentionally conservative and mirrors the original notebook
        logic: prefer v3.1, then v3.0, then v2.0, and fall back to
        "UNKNOWN"/0.0 when nothing is available.

        Performance: Uses pre-computed lookup table instead of match/case.
        """
        # NVD 1.1+ style: metrics are under cve.metrics
        metrics = cve_data.get("cve", {}).get("metrics", {})

        # Helper to extract from a metrics list by key (optimized)
        def _from_metrics(key: str, version_label: str) -> dict[str, Any] | None:
            entries = metrics.get(key)
            if not entries:
                return None
            metric = primary_metric(entries).get("cvssData") or {}
            score = metric.get("baseScore")
            severity = metric.get("baseSeverity")
            try:
                score_val = float(score)
            except (TypeError, ValueError):
                score_val = 0.0
            return {
                "version": version_label,
                "severity": _normalize_severity_fast(severity),
                "score": score_val,
            }

        # Preference order: v4.0 (if present), then v3.1, v3.0, v2.0
        for key, label in (
            ("cvssMetricV40", "v4.0"),
            ("cvssMetricV31", "v3.1"),
            ("cvssMetricV30", "v3.0"),
            ("cvssMetricV2", "v2.0"),
        ):
            info = _from_metrics(key, label)
            if info is not None:
                return info

        # Fallback: some legacy records may expose a flatter shape; be lenient
        try:
            base_metric = cve_data.get("impact", {}).get("baseMetricV3", {}).get("cvssV3", {})
            if base_metric:
                score = base_metric.get("baseScore", 0.0)
                severity = base_metric.get("baseSeverity", "UNKNOWN")
                return {
                    "version": "v3.0",
                    "severity": _normalize_severity_fast(severity),
                    "score": float(score) if score is not None else 0.0,
                }
        except (TypeError, KeyError, ValueError):
            pass

        # Ultimate fallback
        return {"version": "unknown", "severity": "UNKNOWN", "score": 0.0}

    def extract_all_cvss_versions(self, cve_data: dict[str, Any]) -> list[dict[str, Any]]:
        """Extract ALL CVSS versions present in a CVE record.

        Unlike extract_severity_info which returns only the highest-priority
        version, this returns every version so each can be counted independently
        in the CVSS statistics.
        """
        results = []
        metrics = cve_data.get("cve", {}).get("metrics", {})

        for key, version_label in (
            ("cvssMetricV40", "v4.0"),
            ("cvssMetricV31", "v3.1"),
            ("cvssMetricV30", "v3.0"),
            ("cvssMetricV2", "v2.0"),
        ):
            entries = metrics.get(key)
            if not entries:
                continue
            metric = primary_metric(entries).get("cvssData") or {}
            score = metric.get("baseScore")
            severity = metric.get("baseSeverity")
            try:
                score_val = float(score)
            except (TypeError, ValueError):
                continue
            results.append(
                {
                    "version": version_label,
                    "severity": _normalize_severity_fast(severity),
                    "score": score_val,
                }
            )

        if not results:
            # Fallback for legacy flat shape
            try:
                base_metric = cve_data.get("impact", {}).get("baseMetricV3", {}).get("cvssV3", {})
                if base_metric:
                    score = base_metric.get("baseScore", 0.0)
                    severity = base_metric.get("baseSeverity", "UNKNOWN")
                    results.append(
                        {
                            "version": "v3.0",
                            "severity": _normalize_severity_fast(severity),
                            "score": float(score) if score is not None else 0.0,
                        }
                    )
            except (TypeError, KeyError, ValueError):
                pass

        return results

    def parse_cve_date(self, cve_data: dict[str, Any]) -> datetime | None:
        """Extract a publication date for a CVE record.

        Tries multiple known NVD-style shapes and falls back to lastModified or
        the year embedded in the CVE ID if necessary.

        Performance: Uses cached date parsing for repeated date strings.
        """
        # Prioritize cve['published'] and similar keys (NVD JSONL structure)
        for key in ("published", "publishedDate", "publishDate"):
            date_str = cve_data.get("cve", {}).get(key)
            if not date_str:
                date_str = cve_data.get(key)
            if date_str:
                # Use cached parsing for better performance
                result = _fast_parse_date(date_str)
                if result:
                    return result

        # Try lastModified style keys as a fallback
        for key in ("lastModified", "lastModifiedDate"):
            date_str = cve_data.get(key)
            if not date_str:
                date_str = cve_data.get("cve", {}).get(key)
            if date_str:
                result = _fast_parse_date(date_str)
                if result:
                    return result

        # Legacy / alternative layouts: sometimes dates are nested under cve
        # metadata or configurations – keep this best-effort and very defensive.
        try:
            meta = cve_data.get("cve", {}).get("CVE_data_meta", {})
            # Some feeds include date in a "DATE_PUBLIC"-style field; rarely used.
            for key in ("DATE_PUBLIC", "date_public", "date"):
                date_str = meta.get(key)
                if date_str:
                    result = _fast_parse_date(date_str)
                    if result:
                        return result
        except (KeyError, TypeError, AttributeError):
            pass

        # As a last resort, derive a year from the CVE ID itself; this at least
        # lets us bucket by year when no explicit published date is available.
        try:
            cve_id = cve_data.get("cve", {}).get("id") or cve_data.get("cve", {}).get("CVE_data_meta", {}).get("ID", "")
            if isinstance(cve_id, str) and cve_id.startswith("CVE-"):
                parts = cve_id.split("-")
                if len(parts) >= 3:
                    year = int(parts[1])
                    # Use January 1st of that year as a synthetic publication date
                    return datetime(year, 1, 1)
        except (ValueError, KeyError, TypeError, IndexError):
            pass

        # If everything fails, return None so callers can skip this CVE
        return None

    def ensure_data_loaded(self) -> None:
        """Ensure CVE data is downloaded and available"""
        if self.data_file is None:
            if not self.quiet:
                logger.info("🔽 Loading CVE data...")
            self.data_file = self.downloader.ensure_data_available()
            if not self.quiet:
                logger.info(f"✅ Data loaded from: {self.data_file}")

    def _load_all_cves(self) -> list[dict[str, Any]]:
        """Load all CVE records once and cache for reuse across year processing."""
        if self.all_cves_cache is not None:
            return self.all_cves_cache

        self.ensure_data_loaded()
        if not self.quiet:
            logger.debug("  📊 Reading JSON array format...")

        if self.data_file is None:
            self.all_cves_cache = []
            return self.all_cves_cache

        try:
            if orjson is not None:
                self.all_cves_cache = orjson.loads(self.data_file.read_bytes())
            else:
                with open(self.data_file, encoding="utf-8") as f:
                    self.all_cves_cache = json.load(f)
            if not self.quiet:
                logger.debug(f"  📊 Loaded {len(self.all_cves_cache or []):,} CVE records")
        except (json.JSONDecodeError, ValueError, OSError) as e:
            logger.error(f"  ❌ Failed to parse JSON: {e}")
            self.all_cves_cache = []

        return self.all_cves_cache

    def _ensure_year_buckets(self) -> None:
        """Bucket CVEs by publication year in a single pass."""
        if self.year_buckets_built:
            return

        all_cves = self._load_all_cves()
        buckets: defaultdict[int, list[tuple[dict[str, Any], datetime]]] = defaultdict(list)

        for cve_idx, cve_data in enumerate(all_cves):
            if cve_idx % 10000 == 0 and cve_idx > 0 and not self.quiet:
                logger.debug(f"  📊 Indexed {cve_idx:,} CVEs by publication year...")

            cve_id = cve_data.get("cve", {}).get("id", "")
            if not cve_id.startswith("CVE-"):
                continue

            vuln_status = cve_data.get("cve", {}).get("vulnStatus", "")
            if "Rejected" in vuln_status:
                continue

            pub_date = self.parse_cve_date(cve_data)
            if pub_date is None:
                continue

            buckets[pub_date.year].append((cve_data, pub_date))

        self.year_cve_buckets = dict(buckets)
        self.year_buckets_built = True

        # Buckets now hold references to CVE records; drop list container overhead.
        self.all_cves_cache = None

    def _ensure_threat_mappings_loaded(self) -> None:
        """Load EPSS and KEV mappings once for all year analyses."""
        if self.threat_mappings_loaded:
            return

        try:
            epss_json = self.downloader.epss_parsed_file
            if not epss_json.exists():
                epss_json = self.downloader.parse_epss_csv()
            if epss_json and Path(epss_json).exists():
                with open(epss_json, encoding="utf-8") as ef:
                    self.epss_mapping = json.load(ef)
            else:
                self.epss_mapping = {}
        except (FileNotFoundError, json.JSONDecodeError, OSError) as e:
            logger.debug(f"EPSS data not available: {e}")
            self.epss_mapping = {}

        try:
            kev_json = self.downloader.kev_parsed_file
            if not kev_json.exists():
                kev_json = self.downloader.parse_kev_json()
            if kev_json and Path(kev_json).exists():
                with open(kev_json, encoding="utf-8") as kf:
                    raw = json.load(kf)
                    self.kev_mapping = {k: bool(v) for k, v in raw.items()}
            else:
                self.kev_mapping = {}
        except (FileNotFoundError, json.JSONDecodeError, OSError) as e:
            logger.debug(f"KEV data not available: {e}")
            self.kev_mapping = {}

        self.threat_mappings_loaded = True

    def process_year_data(self, year: int) -> dict[str, Any]:
        """Process CVE data for a specific year"""
        if year in self.year_data_cache:
            return self.year_data_cache[year]

        self.ensure_data_loaded()

        if not self.quiet:
            logger.info(f"📊 Processing CVE data for {year}...")

        # Initialize counters using defaultdict for cleaner code
        monthly_counts = [0] * 12
        daily_counts: defaultdict[str, int] = defaultdict(int)
        cvss_data = {
            "v2.0": {"severity_counts": Counter(), "score_distribution": Counter(), "total": 0},
            "v3.0": {"severity_counts": Counter(), "score_distribution": Counter(), "total": 0},
            "v3.1": {"severity_counts": Counter(), "score_distribution": Counter(), "total": 0},
            "v4.0": {"severity_counts": Counter(), "score_distribution": Counter(), "total": 0},
            "unknown": {"severity_counts": Counter(), "score_distribution": Counter(), "total": 0},
        }
        vendor_counts = Counter()
        cwe_counts = Counter()
        status_counts = Counter()
        tag_counts = Counter()
        reference_tag_counts = Counter()
        cpe_vendor_counts = Counter()

        try:
            self._ensure_year_buckets()
        except (json.JSONDecodeError, OSError) as e:
            logger.error(f"  ❌ Failed to index CVE data by year: {e}")
            return self.create_empty_year_data(year)

        # EPSS summary buckets for this year (using precomputed mapping)
        epss_buckets = {
            "epss_gt_0_1": 0,
            "epss_gt_0_5": 0,
            "epss_gt_0_9": 0,
        }

        # KEV summary for this year: just a simple count of KEV CVEs
        kev_summary = {
            "kev_count": 0,
        }

        self._ensure_threat_mappings_loaded()

        year_records = self.year_cve_buckets.get(year, [])
        if not self.quiet:
            logger.debug(f"  📊 Processing {len(year_records):,} CVEs bucketed for {year}")

        # Process each CVE record for the selected year
        total_cves = 0
        for cve_idx, (cve_data, pub_date) in enumerate(year_records):
            if cve_idx % 10000 == 0 and cve_idx > 0 and not self.quiet:
                logger.debug(f"  📊 Processed {cve_idx:,} CVEs...")

            try:
                cve_id = cve_data.get("cve", {}).get("id", "")
                vuln_status = cve_data.get("cve", {}).get("vulnStatus", "")

                total_cves += 1

                month_idx = pub_date.month - 1
                monthly_counts[month_idx] += 1

                date_str = pub_date.strftime("%Y-%m-%d")
                daily_counts[date_str] += 1

                all_cvss = self.extract_all_cvss_versions(cve_data)
                if all_cvss:
                    for severity_info in all_cvss:
                        cvss_version = severity_info["version"]
                        severity = severity_info["severity"]
                        score = severity_info["score"]

                        if cvss_version in cvss_data:
                            cvss_data[cvss_version]["severity_counts"][severity] += 1
                            score_key = round(float(score), 1) if score > 0 else 0.0
                            cvss_data[cvss_version]["score_distribution"][score_key] += 1
                            cvss_data[cvss_version]["total"] += 1
                        else:
                            cvss_data["unknown"]["severity_counts"][severity] += 1
                            score_key = round(float(score), 1) if score > 0 else 0.0
                            cvss_data["unknown"]["score_distribution"][score_key] += 1
                            cvss_data["unknown"]["total"] += 1
                else:
                    cvss_data["unknown"]["severity_counts"]["UNKNOWN"] += 1
                    cvss_data["unknown"]["score_distribution"][0.0] += 1
                    cvss_data["unknown"]["total"] += 1

                # EPSS aggregation
                try:
                    if getattr(self, "epss_mapping", None):
                        epss = self.epss_mapping.get(cve_id)
                        if epss:
                            epss_score = float(epss.get("epss_score") or 0.0)
                            if epss_score > 0.1:
                                epss_buckets["epss_gt_0_1"] += 1
                            if epss_score > 0.5:
                                epss_buckets["epss_gt_0_5"] += 1
                            if epss_score > 0.9:
                                epss_buckets["epss_gt_0_9"] += 1
                except (TypeError, ValueError, KeyError):
                    pass

                # KEV aggregation (simple count per year)
                try:
                    if getattr(self, "kev_mapping", None):
                        if self.kev_mapping.get(cve_id):
                            kev_summary["kev_count"] += 1
                except (TypeError, KeyError):
                    pass

                # Additional fields
                status_counts[vuln_status] += 1

                cve_tags = cve_data.get("cve", {}).get("cveTags", [])
                for tag in cve_tags:
                    if isinstance(tag, str):
                        tag_counts[tag] += 1
                    elif isinstance(tag, dict) and "tag" in tag:
                        tag_counts[tag["tag"]] += 1

                references = cve_data.get("cve", {}).get("references", [])
                for ref in references:
                    ref_tags = ref.get("tags", [])
                    for tag in ref_tags:
                        reference_tag_counts[tag] += 1

                cpe_vendors = self.extract_cpe_vendor_info(cve_data)
                for vendor in cpe_vendors:
                    cpe_vendor_counts[vendor] += 1

                vendors = self.extract_vendor_info(cve_data)
                for vendor in vendors:
                    vendor_counts[vendor] += 1

                cwes = self.extract_cwe_info(cve_data)
                for cwe in cwes:
                    cwe_counts[cwe] += 1

            except (json.JSONDecodeError, KeyError, ValueError, IndexError) as e:
                if cve_idx <= 10:
                    logger.warning(f"  ⚠️  Error processing CVE {cve_idx}: {e}")
                continue

        # Prepare daily publication analysis
        complete_daily_counts = self.create_complete_daily_array(daily_counts, year)

        if complete_daily_counts:
            non_zero_days = {k: v for k, v in complete_daily_counts.items() if v > 0}
            if non_zero_days:
                daily_values = list(non_zero_days.values())
                daily_analysis = {
                    "total_days": len(non_zero_days),
                    # Over every day in range (to today for the current year).
                    "avg_per_day": round(sum(daily_values) / len(complete_daily_counts), 2),
                    # Over days with at least one publication; this was what
                    # avg_per_day used to hold, which overstated it.
                    "avg_per_active_day": round(sum(daily_values) / len(daily_values), 2),
                    "highest_day": {"date": max(non_zero_days, key=non_zero_days.get), "count": max(daily_values)},
                    "lowest_day": {"date": min(non_zero_days, key=non_zero_days.get), "count": min(daily_values)},
                    "daily_counts": complete_daily_counts,
                }
            else:
                daily_analysis = {
                    "total_days": 0,
                    "avg_per_day": 0,
                    "avg_per_active_day": 0,
                    "highest_day": {"date": "", "count": 0},
                    "lowest_day": {"date": "", "count": 0},
                    "daily_counts": complete_daily_counts,
                }
        else:
            daily_analysis = {
                "total_days": 0,
                "avg_per_day": 0,
                "avg_per_active_day": 0,
                "highest_day": {"date": "", "count": 0},
                "lowest_day": {"date": "", "count": 0},
                "daily_counts": {},
            }

        year_data = {
            "year": year,
            "total_cves": total_cves,
            "date_data": {
                "monthly_distribution": {str(i + 1): monthly_counts[i] for i in range(12)},
                "daily_analysis": daily_analysis,
            },
            "cvss": {
                **{
                    version: {
                        "total": data["total"],
                        "severity_distribution": dict(data["severity_counts"]),
                        "score_distribution": dict(data["score_distribution"]),
                    }
                    for version, data in cvss_data.items()
                    if data["total"] > 0
                },
                "epss_summary": epss_buckets,
            },
            "kev": kev_summary,
            "vendors": {
                "cna_assigners": [{"name": vendor, "count": count} for vendor, count in vendor_counts.most_common(20)],
                "cpe_vendors": [
                    {"name": vendor, "count": count} for vendor, count in cpe_vendor_counts.most_common(20)
                ],
            },
            "cwe": {
                "top_cwes": [
                    {"cwe": cwe, "count": count, "name": cwe_name(cwe.removeprefix("CWE-"))}
                    for cwe, count in cwe_counts.most_common(20)
                ]
            },
            "metadata": {
                "vulnerability_status": [
                    {"status": status, "count": count} for status, count in status_counts.most_common(10)
                ],
                "cve_tags": [{"tag": tag, "count": count} for tag, count in tag_counts.most_common(10)],
                "reference_tags": [{"tag": tag, "count": count} for tag, count in reference_tag_counts.most_common(20)],
            },
            "processing_stats": {"processed_at": datetime.now().isoformat(), "data_source": "data/cache/nvd.json"},
        }

        self.year_data_cache[year] = year_data

        if not self.quiet:
            logger.info(f"  ✅ Found {total_cves} CVEs for {year}")
        return year_data

    def create_complete_daily_array(self, daily_counts: dict[str, int], year: int) -> dict[str, int]:
        """Create complete daily array with zeros for missing dates to prevent UI issues"""
        try:
            # Create date range for the entire year
            start_date = datetime(year, 1, 1)
            if year == datetime.now(UTC).year:
                # For current year, only go up to today
                end_date = datetime.now(UTC).date()
            else:
                # For past years, include the entire year
                end_date = datetime(year, 12, 31).date()

            complete_daily_counts = {}
            current_date = start_date.date()

            while current_date <= end_date:
                date_str = current_date.strftime("%Y-%m-%d")
                complete_daily_counts[date_str] = daily_counts.get(date_str, 0)
                current_date += timedelta(days=1)

            return complete_daily_counts

        except (ValueError, OSError) as e:
            logger.warning(f"⚠️  Warning: Could not create complete daily array: {e}")
            return daily_counts

    def extract_cwe_info(self, cve_data: dict[str, Any]) -> list[str]:
        """Extract CWE (Common Weakness Enumeration) information from CVE data"""
        cwes: list[str] = []
        try:
            # Look for CWE information in the weaknesses section
            weaknesses = cve_data.get("cve", {}).get("weaknesses", [])

            for weakness in weaknesses:
                descriptions = weakness.get("description", [])
                for desc in descriptions:
                    if desc.get("lang") == "en":  # English descriptions only
                        cwe_value = desc.get("value", "")
                        if cwe_value and cwe_value.startswith("CWE-"):
                            # Filter out "Missing" CWEs as per original notebook
                            if "Missing_" not in cwe_value:
                                cwes.append(cwe_value)

            return cwes

        except (KeyError, TypeError, AttributeError):
            return []

    def extract_identifier_info(self, cve_data: dict[str, Any]) -> list[str]:
        """Extract CVE identifiers and references information (secure hostname check)"""
        identifiers: list[str] = []
        try:
            # Extract references/identifiers from the CVE data
            references = cve_data.get("cve", {}).get("references", [])
            for ref in references:
                if url := ref.get("url", ""):
                    try:
                        parsed = urlparse(url)
                        hostname = parsed.hostname or ""
                        # Use match/case for hostname classification
                        match hostname:
                            case "github.com":
                                identifiers.append("GitHub")
                            case h if h.endswith(".github.com"):
                                identifiers.append("GitHub")
                            case "nvd.nist.gov":
                                identifiers.append("NVD")
                            case "cve.mitre.org":
                                identifiers.append("MITRE")
                            case "security-tracker.debian.org":
                                identifiers.append("Debian")
                            case "access.redhat.com":
                                identifiers.append("Red Hat")
                            case "ubuntu.com":
                                identifiers.append("Ubuntu")
                            case h if h.endswith(".ubuntu.com"):
                                identifiers.append("Ubuntu")
                            case h if "bugzilla" in h:
                                identifiers.append("Bugzilla")
                            case "exploit-db.com" | "www.exploit-db.com":
                                identifiers.append("Exploit-DB")
                            case h if h:
                                identifiers.append(h)
                    except (ValueError, TypeError, AttributeError):
                        pass
            return identifiers
        except (KeyError, TypeError, AttributeError):
            return []

    def extract_cpe_vendor_info(self, cve_data: dict[str, Any]) -> list[str]:
        """Extract vendor information from CPE (Common Platform Enumeration) data"""
        vendors: list[str] = []
        try:
            # Look in cve.configurations for CPE data (it's a list, not dict with nodes)
            configurations = cve_data.get("cve", {}).get("configurations", [])

            # configurations is a list of configuration objects
            for config in configurations:
                # Each config has nodes
                nodes = config.get("nodes", [])
                for node in nodes:
                    cpe_matches = node.get("cpeMatch", [])
                    for cpe in cpe_matches:
                        # The CPE URI is in 'criteria' field, not 'cpe23Uri'
                        cpe_uri = cpe.get("criteria", "")
                        if not cpe_uri:
                            # Fallback to cpe23Uri if criteria is empty
                            cpe_uri = cpe.get("cpe23Uri", "")

                        if cpe_uri and cpe_uri.startswith("cpe:2.3:"):
                            # Parse CPE format: cpe:2.3:part:vendor:product:version:...
                            parts = cpe_uri.split(":")
                            if len(parts) > 3:
                                vendor = parts[3].replace("_", " ").title()
                                if vendor and vendor.lower() not in ["*", "n/a", "unknown", "-", ""]:
                                    vendors.append(vendor)

            return list(set(vendors))  # Remove duplicates

        except (KeyError, TypeError, AttributeError):
            return []

    def extract_vendor_info(self, cve_data):
        """Extract CNA (CVE Numbering Authority) information for this CVE.

        This extracts only the actual CNA that assigned the CVE ID, not the
        affected vendors/products (which are in CPE data).
        """
        vendors: set[str] = set()

        try:
            cve = cve_data.get("cve", {})

            # Preferred: CNA/container shortName or name
            cna_container = cve.get("cnaContainer", {})
            provider = cna_container.get("providerMetadata", {})
            for key in ("shortName", "name"):
                name = provider.get(key)
                if isinstance(name, str) and name.strip():
                    vendors.add(name.strip())

            # Legacy / alternate fields
            for key in ("assignerShortName", "assigner"):
                name = cve.get(key)
                if isinstance(name, str) and name.strip():
                    vendors.add(name.strip())

            # NOTE: Do NOT include CPE vendors here - those are affected products,
            # not the CNA that assigned the CVE. CPE vendors are tracked separately
            # in extract_cpe_vendor_info() and cpe_vendors field.

        except (KeyError, TypeError, AttributeError):
            # Best-effort only
            pass

        return list(vendors)

    def counted_records(self, year: int | None = None) -> Iterator[tuple[dict[str, Any], datetime]]:
        """Every record the site counts, with its publication date.

        The one population all analyses share: a CVE- identifier, not rejected,
        a usable publication date, and published 1999 through the current year.
        Reusing it means the feed is parsed once per build and no page can count
        a different set of CVEs from the yearly totals.

        Args:
            year: limit to one publication year.
        """
        self._ensure_year_buckets()
        last = datetime.now(UTC).year
        years = [year] if year is not None else sorted(y for y in self.year_cve_buckets if 1999 <= y <= last)
        for y in years:
            yield from self.year_cve_buckets.get(y, [])

    def count_excluded_pre_1999(self) -> int:
        """Count non-rejected CVEs whose publication date predates the CVE program.

        These are legacy CVEs backdated to their original 1988-1998 disclosure
        (e.g. CVE-1999-0001, published 1997-12-01). ``cve_all.json`` is assembled
        from the 1999+ year files, so these records are dropped there, while
        ``cna_analysis.json`` counts every non-rejected V5 record regardless of
        date. Reporting the number lets validation subtract a *known* offset
        instead of absorbing it into a tolerance. See docs/COUNTING.md.
        """
        self._ensure_year_buckets()
        return sum(len(bucket) for year, bucket in self.year_cve_buckets.items() if year < 1999)

    def get_year_data(self, year: int) -> dict[str, Any]:
        """Main method to get processed data for a specific year"""
        current_year = datetime.now(UTC).year

        if year < 1999 or year > current_year:
            raise ValueError(f"Year {year} is outside valid range (1999-{current_year})")

        return self.process_year_data(year)

    def get_all_years_data(self) -> dict[int, dict[str, Any]]:
        """Get data for all available years"""
        current_year = datetime.now(UTC).year
        all_data: dict[int, dict[str, Any]] = {}

        logger.info(f"📊 Processing all years (1999-{current_year})...")

        for year in range(1999, current_year + 1):
            try:
                all_data[year] = self.get_year_data(year)
            except (ValueError, KeyError, json.JSONDecodeError, OSError) as e:
                logger.warning(f"⚠️  Failed to process {year}: {e}")
                # Create empty data structure for failed years
                all_data[year] = {
                    "year": year,
                    "total_cves": 0,
                    "monthly_counts": [0] * 12,
                    "severity_distribution": {},
                    "top_vendors": [],
                    "top_cwes": [],
                    "error": str(e),
                }

        return all_data

    def generate_summary_stats(self) -> dict[str, Any]:
        """Generate overall summary statistics"""
        self.ensure_data_loaded()

        logger.info("📊 Generating summary statistics...")

        total_cves = 0
        year_counts: Counter[int] = Counter()
        severity_counts: Counter[str] = Counter()

        if self.data_file is None:
            return {}

        with open(self.data_file, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                try:
                    cve_data = json.loads(line)
                    cve_id = cve_data.get("cve", {}).get("CVE_data_meta", {}).get("ID", "")

                    if cve_id.startswith("CVE-"):
                        total_cves += 1

                        # Count by year
                        pub_date = self.parse_cve_date(cve_data)
                        if pub_date:
                            year_counts[pub_date.year] += 1
                        else:
                            # Fallback to CVE ID year
                            year = int(cve_id.split("-")[1])
                            year_counts[year] += 1

                        # Count by severity
                        severity_info = self.extract_severity_info(cve_data)
                        severity_counts[severity_info["severity"]] += 1

                except (json.JSONDecodeError, KeyError, ValueError, IndexError):
                    continue

        return {
            "total_cves": total_cves,
            "year_range": (min(year_counts.keys()), max(year_counts.keys())),
            "years_covered": len(year_counts),
            "year_distribution": dict(sorted(year_counts.items())),
            "severity_distribution": dict(severity_counts.most_common()),
            "generated_at": datetime.now().isoformat(),
        }


def main() -> None:
    """Main entry point for standalone testing"""
    import argparse

    parser = argparse.ArgumentParser(description="Analyze CVE data by year")
    parser.add_argument("--year", type=int, help="Analyze specific year")
    parser.add_argument("--summary", action="store_true", help="Generate summary statistics")
    parser.add_argument("--all-years", action="store_true", help="Process all years")

    args = parser.parse_args()

    analyzer = CVEYearsAnalyzer()

    if args.summary:
        stats = analyzer.generate_summary_stats()
        print(json.dumps(stats, indent=2))
    elif args.year:
        year_data = analyzer.get_year_data(args.year)
        print(json.dumps(year_data, indent=2, default=str))
    elif args.all_years:
        all_data = analyzer.get_all_years_data()
        print(f"Processed {len(all_data)} years")
        for year, data in sorted(all_data.items()):
            print(f"  {year}: {data['total_cves']} CVEs")
    else:
        print("Please specify --year, --summary, or --all-years")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
CVE.ICU Static Site Generator
Fixed build system that works with existing code structure
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Annotated, Any, cast

import jinja2
import requests


# Add data folder to path for imports
sys.path.append("data")

import typer
from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from data.async_downloader import AsyncCVEDownloader
from data.logging_config import LogLevel, get_logger, setup_logging


logger = get_logger(__name__)
console = Console()

# Create Typer app
app = typer.Typer(
    name="cve-icu",
    help="CVE.ICU Static Site Generator - Build and manage vulnerability intelligence site.",
    add_completion=True,
    rich_markup_mode="rich",
    invoke_without_command=True,  # Allow running without subcommand
)


def _validated_log_level(value: str) -> LogLevel:
    """Coerce a free-form --log-level string to the accepted literal set.

    Typer hands us an arbitrary str, so an unrecognised value would otherwise
    reach setup_logging and be silently accepted.
    """
    level = value.upper()
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise typer.BadParameter(f"Invalid log level {value!r}. Choose from DEBUG, INFO, WARNING, ERROR, CRITICAL.")
    return cast("LogLevel", level)


@app.callback(invoke_without_command=True)
def default_command(
    ctx: typer.Context,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Minimal output mode for CI/CD")] = False,
    refresh_data: Annotated[
        bool, typer.Option("--refresh-data", "-r", help="Download fresh CVE data before building")
    ] = False,
    force_refresh: Annotated[
        bool, typer.Option("--force-refresh", "-f", help="Force re-download even if cache is valid")
    ] = False,
    validate_flag: Annotated[bool, typer.Option("--validate", help="Validate data consistency after build")] = False,
    accept_baseline: Annotated[
        bool,
        typer.Option("--accept-baseline", help="Skip the source-manifest regression check"),
    ] = False,
    strict: Annotated[bool, typer.Option("--strict", help="Treat data guards as fatal outside CI")] = False,
    log_level: Annotated[str, typer.Option("--log-level", help="Logging level (DEBUG, INFO, WARNING, ERROR)")] = "INFO",
) -> None:
    """Default command - runs build if no subcommand specified.

    This maintains backward compatibility with the original CLI:
        python build.py              # Runs build
        python build.py --quiet      # Runs build in quiet mode
        python build.py build        # Explicitly runs build subcommand
    """
    # If a subcommand is being invoked, skip this callback
    if ctx.invoked_subcommand is not None:
        return

    # No subcommand - run build with the provided options
    build(
        quiet=quiet,
        refresh_data=refresh_data,
        force_refresh=force_refresh,
        accept_baseline=accept_baseline,
        strict=strict,
        validate=validate_flag,
        log_level=log_level,
    )


class CVESiteBuilder:
    """Main class for building the CVE.ICU static site"""

    def __init__(self, quiet: bool = False) -> None:
        self.quiet: bool = quiet or os.getenv("CVE_BUILD_QUIET", "").lower() in ("1", "true", "yes")
        self.current_year: int = datetime.now(UTC).year
        self.available_years: list[int] = list(range(1999, self.current_year + 1))

        # Regression guard configuration. See verify_no_regression() for how
        # the allowance was derived; it is deliberately much tighter than a
        # percentage band would be.
        self.published_totals_url: str = "https://cve.icu/data/cve_all.json"
        # Count of non-rejected CVEs published before 1999, measured during the
        # year-data pass and emitted into cve_all.json so validation can subtract
        # a real number instead of guessing. See docs/COUNTING.md.
        self.excluded_pre_1999: int | None = None
        # The CVEYearsAnalyzer from the year pass, reused by later analyses so the
        # NVD feed is parsed once. None until generate_year_data_json() runs.
        self.year_analyzer: Any = None
        self.regression_allowance: int = 10
        # Measured from the producer's last run (source_age_hours), not from
        # our download. The producer moved to an hourly cron on 2026-09-22, but
        # GitHub drops most scheduled triggers, so observed publish gaps run
        # 5-7h. A day is comfortably clear of that spread while still catching
        # a feed that has genuinely stopped.
        self.max_source_age_hours: float = 24.0
        # cvelistV5 is updated every few minutes, so a checkout two days old
        # means the fetch has been failing, not that nothing was published.
        self.max_v5_age_hours: float = 48.0
        # Measured from the dates inside the feeds, not file times. CISA
        # releases KEV several times a week (allowing for holidays); EPSS daily.
        self.max_kev_age_days: float = 14.0
        self.max_epss_age_days: float = 3.0
        self.accept_baseline: bool = False
        # These guards exist to stop bad data being *published*. A local build
        # publishes nothing, so blocking a developer working from a deliberately
        # old cache is friction with no safety benefit. CI is the deploy path,
        # so there they are fatal; locally they warn. --strict forces fatal
        # anywhere, which is how you test the guard itself.
        self.strict_data_guards: bool = bool(os.getenv("CI"))
        self.base_dir: Path = Path(__file__).parent
        self.output_root_dir: Path = self.base_dir / "web"
        self.templates_dir: Path = self.base_dir / "templates"
        self.source_static_dir: Path = self.output_root_dir / "static"
        self.data_scripts_dir: Path = self.base_dir / "data"
        self.cache_dir: Path = self.data_scripts_dir / "cache"
        self._set_output_dirs(self.output_root_dir)

        # Set up Jinja2 environment
        self.jinja_env = Environment(
            loader=FileSystemLoader(self.templates_dir), autoescape=select_autoescape(["html", "xml"])
        )

        # Add custom filters and globals
        self.jinja_env.globals["current_year"] = self.current_year
        self.jinja_env.globals["available_years"] = self.available_years
        self.jinja_env.filters["format_number"] = self.format_number

        if not self.quiet:
            logger.info("🚀 CVE.ICU Build System Initialized")
            logger.info(f"📅 Current Year: {self.current_year}")
            logger.info(f"📊 Coverage: 1999-{self.current_year} ({len(self.available_years)} years)")
            logger.info(f"🌐 Web output: {self.web_dir}")
            logger.debug(f"📁 Data scripts: {self.data_scripts_dir}")

    def _set_output_dirs(self, web_dir: Path) -> None:
        """Update output directory paths for staged/production builds."""
        self.web_dir = web_dir
        self.static_dir = self.web_dir / "static"
        self.data_dir = self.web_dir / "data"

    def print_verbose(self, message: str) -> None:
        """Print message only if not in quiet mode"""
        if not self.quiet:
            logger.info(message)

    def print_always(self, message: str) -> None:
        """Print message regardless of quiet mode (for errors and essential info)"""
        logger.info(message)

    @staticmethod
    @cache
    def format_number(num: int | float) -> str:
        """Format numbers for display (e.g., 1000 -> 1K). Cached for performance."""
        if num >= 1000000:
            return f"{num / 1000000:.1f}M"
        elif num >= 1000:
            return f"{num / 1000:.1f}K"
        return str(num)

    def verify_source_manifest(self, accept_baseline: bool = False) -> dict[str, Any] | None:
        """Run the producer-manifest gates before any bulk download.

        Returns the manifest when one is available, else None. Raises when the
        producer reports a degraded run or the snapshot has regressed against
        the last one we accepted.
        """
        from download_cve_data import CVEDataDownloader

        checker = CVEDataDownloader(cache_dir=self.cache_dir, quiet=self.quiet)
        manifest = checker.fetch_source_manifest()
        if manifest is None:
            logger.warning("⚠️  Proceeding without manifest verification")
            return None

        if accept_baseline:
            logger.warning("⚠️  --accept-baseline: skipping manifest regression check")
        else:
            checker.verify_manifest_healthy(manifest)
            checker.verify_manifest_not_regressed(manifest, checker.fetch_baseline_manifest())
        return dict(manifest)

    def refresh_data(self, force: bool = False, accept_baseline: bool = False) -> bool:
        """Refresh CVE data from all sources using async parallel downloads.

        Downloads data from 5 sources in parallel (~3x faster than sequential):
        - NVD CVE database
        - CNA organization list
        - CNA name mappings
        - EPSS exploit prediction scores
        - CISA KEV catalog

        Args:
            force: Force re-download even if cache is valid

        Returns:
            True if all critical downloads succeeded
        """
        self.print_verbose("📥 Refreshing CVE data from all sources...")

        # The refresh does not go through CVEDataDownloader.ensure_data_available(),
        # which holds the manifest gate. Run the same checks here so a manual
        # --refresh-data cannot skip verification.
        source_manifest = self.verify_source_manifest(accept_baseline=accept_baseline)

        try:
            downloader = AsyncCVEDownloader(
                cache_dir=self.cache_dir,
                quiet=self.quiet,
            )
            results = downloader.download_all_sync(force=force, manifest=source_manifest)

            # Check for critical failures (NVD is required)
            nvd_result = results.get("nvd")
            if not nvd_result or not nvd_result.success:
                reason = nvd_result.error if nvd_result else "no result"
                logger.error(f"❌ NVD download failed - cannot proceed: {reason}")
                return False

            # Record the manifest the downloaded bytes match, which is a newer
            # one than we gated when a publish landed mid-download.
            if downloader.accepted_manifest is not None:
                from download_cve_data import CVEDataDownloader

                CVEDataDownloader(cache_dir=self.cache_dir, quiet=self.quiet).persist_accepted_manifest(
                    downloader.accepted_manifest
                )

            # Parse supplemental data
            downloader.parse_epss()
            downloader.parse_kev()

            # Log summary
            successful = sum(1 for r in results.values() if r.success)
            self.print_verbose(f"✅ Data refresh complete: {successful}/{len(results)} sources")

            return True

        except ImportError as e:
            # httpx is optional. Previously this returned True, so a refresh
            # reported success in about a second having downloaded nothing.
            # Fall back to the synchronous downloader, which uses requests.
            logger.warning(f"⚠️  Async downloads unavailable: {e}")
            logger.info("   Falling back to sequential downloads (pip install httpx to parallelise)")
            return self.refresh_data_sync(force=force, manifest=source_manifest)
        except Exception as e:
            logger.error(f"❌ Data refresh failed: {e}")
            return False

    def refresh_data_sync(self, force: bool = False, manifest: dict[str, Any] | None = None) -> bool:
        """Sequential fallback for when httpx is unavailable.

        Slower than the async path but functionally equivalent, and honest: it
        actually downloads, and reports failure when it fails.
        """
        from download_cve_data import CVEDataDownloader

        downloader = CVEDataDownloader(cache_dir=self.cache_dir, quiet=self.quiet)
        try:
            # Covers nvd.json plus the CNA mapping files, and verifies the
            # snapshot against the manifest.
            downloader.download_data(force=force, manifest=manifest)
            downloader.download_cna_mapping_files()

            if downloader.download_epss_data(force=force):
                downloader.parse_epss_csv()
            if downloader.download_kev_data(force=force):
                downloader.parse_kev_json()

            # download_data may have resolved a newer snapshot than the one we
            # gated, if a publish landed mid-download. Record what we actually have.
            accepted = downloader.accepted_manifest
            if accepted is not None:
                downloader.persist_accepted_manifest(accepted)

            self.print_verbose("✅ Data refresh complete (sequential)")
            return True
        except Exception as e:
            logger.error(f"❌ Sequential data refresh failed: {e}")
            return False

    def clean_build(self) -> None:
        """Clean and recreate the active output directory."""
        self.print_verbose("🧹 Cleaning web directory...")

        if self.web_dir.exists():
            shutil.rmtree(self.web_dir)

        self.web_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.print_verbose("✅ Web directory cleaned and recreated")

    def ensure_static_assets(self) -> None:
        """Ensure static assets are in place"""
        self.print_verbose("📁 Checking static assets...")

        if not self.static_dir.exists():
            if self.source_static_dir.exists() and self.static_dir != self.source_static_dir:
                self.print_verbose("📦 Copying static assets into staged output...")
                shutil.copytree(self.source_static_dir, self.static_dir)
            else:
                self.print_verbose("⚠️  Warning: Static directory not found, creating...")
                self.static_dir.mkdir(parents=True, exist_ok=True)

        # Check for required files
        required_files = ["css/style.css", "js/app.js", "images/logo.png"]

        for file_path in required_files:
            full_path = self.static_dir / file_path
            if full_path.exists():
                self.print_verbose(f"  ✅ Found {file_path}")
            else:
                self.print_verbose(f"  ⚠️  Missing {file_path}")

        # Preserve root-level deployment files (for example GitHub Pages custom domain).
        for root_file_name in ["CNAME"]:
            source_root_file = self.output_root_dir / root_file_name
            destination_root_file = self.web_dir / root_file_name
            if source_root_file.exists():
                shutil.copy2(source_root_file, destination_root_file)
                self.print_verbose(f"  ✅ Preserved {root_file_name}")

        self.print_verbose("✅ Static assets check complete")

    def validate_build_outputs(self) -> None:
        """Validate critical artifacts before publishing staged output."""
        required_html = [
            "index.html",
            "years.html",
            "cna-hub.html",
            "cna.html",
            "cpe.html",
            "cvss.html",
            "cwe.html",
            "calendar.html",
            "growth.html",
            "scoring.html",
            "epss.html",
            "kev.html",
            "data-quality.html",
            "about.html",
        ]
        required_json = [
            "cna_analysis.json",
            "cna_analysis_current_year.json",
            "cpe_analysis.json",
            "cpe_analysis_current_year.json",
            "cvss_analysis.json",
            "cvss_analysis_current_year.json",
            "cwe_analysis.json",
            "cwe_analysis_current_year.json",
            "calendar_analysis.json",
            "calendar_analysis_current_year.json",
            "growth_analysis.json",
            "yearly_summary.json",
            "cve_all.json",
            "epss_analysis.json",
            "kev_analysis.json",
            "risk_matrix.json",
            "scoring_comparison.json",
            "data_quality.json",
            "homepage_summary.json",
        ]

        missing_html = [name for name in required_html if not (self.web_dir / name).exists()]
        missing_json = [name for name in required_json if not (self.data_dir / name).exists()]
        if missing_html or missing_json:
            missing = ", ".join([*missing_html, *[f"data/{name}" for name in missing_json]])
            raise RuntimeError(f"Missing required build artifacts: {missing}")

    def publish_staged_site(self, staged_web_dir: Path) -> None:
        """Atomically replace production web output with staged build."""
        final_web_dir = self.output_root_dir
        backup_web_dir = self.base_dir / ".web_backup"

        if backup_web_dir.exists():
            shutil.rmtree(backup_web_dir)

        if final_web_dir.exists():
            final_web_dir.rename(backup_web_dir)

        try:
            staged_web_dir.rename(final_web_dir)
        except OSError as exc:
            if backup_web_dir.exists() and not final_web_dir.exists():
                backup_web_dir.rename(final_web_dir)
            raise RuntimeError(f"Failed to publish staged site: {exc}") from exc
        else:
            if backup_web_dir.exists():
                shutil.rmtree(backup_web_dir)

    def generate_year_data_json(self) -> list[dict[str, Any]]:
        """Generate JSON data files for all available years"""
        self.print_verbose("📊 Generating year data JSON files...")

        try:
            # Import the real CVE years analyzer
            from cve_years import CVEYearsAnalyzer

            self.print_verbose("🔽 Initializing CVE data processing...")
            analyzer = CVEYearsAnalyzer(quiet=self.quiet)

            # Load the feed before the per-year loop. requests exceptions
            # subclass OSError, so a failed download inside the loop was caught
            # as one bad year: on 2026-10-30 a connection reset dropped 1999,
            # the next year's call downloaded again, and the build carried on
            # until the zero-year guard stopped it. RuntimeError escapes the
            # fallback handlers below and fails the build with the real cause.
            try:
                analyzer.ensure_data_loaded()
            except (OSError, ValueError) as e:
                raise RuntimeError(f"CVE data download failed: {e}") from e

            # Generate data for all years
            all_year_data = []

            for year in self.available_years:
                self.print_verbose(f"  📅 Processing year {year}...")

                try:
                    # Use the real analyzer to get year data
                    year_data = analyzer.get_year_data(year)

                    if year_data:
                        # Save individual year file
                        year_file = self.data_dir / f"cve_{year}.json"
                        with open(year_file, "w") as f:
                            json.dump(year_data, f, indent=2, default=str)

                        all_year_data.append(year_data)
                        self.print_verbose(
                            f"    ✅ Generated cve_{year}.json ({year_data.get('total_cves', 0):,} CVEs)"
                        )
                    else:
                        self.print_verbose(f"    ⚠️  Skipped {year} - no data available")

                except (KeyError, json.JSONDecodeError, OSError) as e:
                    # A missing year is not a gap to paper over: it would publish
                    # totals short by that year. Fail with the cause instead.
                    raise RuntimeError(f"Failed to process {year}: {e}") from e

            # The buckets are populated by now, so this is a cheap lookup rather
            # than a second pass over the feed.
            self.excluded_pre_1999 = analyzer.count_excluded_pre_1999()
            self.print_verbose(
                f"  📅 {self.excluded_pre_1999:,} non-rejected CVEs published pre-1999 (excluded from year files)"
            )

            # Only the year loop reads these; the analyzer itself lives to the end.
            analyzer.release_threat_mappings()

            # Hand the already-parsed records to the other analyses, so the
            # 1.8 GB feed is decoded once per build rather than once per module.
            self.year_analyzer = analyzer

            self.print_always(f"✅ Generated {len(all_year_data)} year data files")
            return all_year_data

        except ImportError as e:
            # Never substitute placeholder numbers: an earlier fallback here wrote
            # invented year totals, which the regression guard only caught when
            # the live site happened to be reachable.
            raise RuntimeError(f"Failed to import CVE years analyzer: {e}") from e

    def generate_combined_analysis_json(self, all_year_data: list[dict[str, Any]]) -> dict[str, str]:
        """Generate combined analysis JSON files"""
        logger.info("📊 Generating combined analysis JSON files...")

        # Generate comprehensive CNA analysis using CVE V5 as authoritative source
        try:
            from cve_v5_processor import CVEV5Processor

            if not self.quiet:
                logger.info("  🏢 Generating comprehensive CNA analysis from CVE V5 data...")
            v5_processor = CVEV5Processor(self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet)
            cna_analysis = v5_processor.generate_comprehensive_cna_analysis()

            if cna_analysis:
                if not self.quiet:
                    logger.info(
                        f"  ✅ Generated cna_analysis.json with {cna_analysis['total_cnas']} CNAs (CVE V5 authoritative)"
                    )
            else:
                logger.error("  ❌ CVE V5 CNA analysis failed")
            # Holds an EPSS lookup of its own; free it before the next one loads.
            del v5_processor

        except (ImportError, json.JSONDecodeError, OSError, subprocess.SubprocessError) as e:
            logger.error(f"  ❌ Error generating CVE V5 CNA analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  CNA analysis will be missing")

        # Generate current year CNA analysis using CVE V5 data
        try:
            from cve_v5_processor import CVEV5Processor

            if not self.quiet:
                logger.info("  🗓️  Generating current year CNA analysis from CVE V5 data...")
            v5_processor = CVEV5Processor(self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet)
            current_cna_analysis = v5_processor.generate_current_year_analysis()

            if current_cna_analysis:
                if not self.quiet:
                    logger.info(
                        f"  ✅ Generated cna_analysis_current_year.json with {current_cna_analysis['total_cnas']} CNAs (CVE V5 authoritative)"
                    )
            else:
                logger.error("  ❌ CVE V5 current year analysis failed")

        except (ImportError, json.JSONDecodeError, OSError, subprocess.SubprocessError) as e:
            logger.error(f"  ❌ Error generating CVE V5 current year CNA analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Current year CNA analysis will be missing")

        # Fall back to NVD-based CNA analysis if CVE V5 artifacts are unavailable.
        if (
            not (self.data_dir / "cna_analysis.json").exists()
            or not (self.data_dir / "cna_analysis_current_year.json").exists()
        ):
            self.generate_cna_analysis_fallback(all_year_data)

        # Generate CPE analysis
        try:
            from cpe_analysis import CPEAnalyzer

            if not self.quiet:
                logger.info("  🔍 Generating comprehensive CPE analysis...")
            cpe_analyzer = CPEAnalyzer(
                self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet, source=self.year_analyzer
            )
            cpe_analysis = cpe_analyzer.generate_cpe_analysis(all_year_data)

            if cpe_analysis:
                if not self.quiet:
                    logger.info(
                        f"  ✅ Generated cpe_analysis.json with {cpe_analysis['total_unique_cpes']:,} unique CPEs"
                    )
            else:
                logger.error("  ❌ CPE analysis failed")

        except (ImportError, json.JSONDecodeError, OSError) as e:
            logger.error(f"  ❌ Error generating CPE analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  CPE analysis will be missing")

        # Generate current year CPE analysis
        try:
            from cpe_analysis import CPEAnalyzer

            if not self.quiet:
                logger.info("  📅 Generating current year CPE analysis...")
            cpe_analyzer = CPEAnalyzer(
                self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet, source=self.year_analyzer
            )
            current_year_data = next((data for data in all_year_data if data["year"] == datetime.now(UTC).year), {})
            current_cpe_analysis = cpe_analyzer.generate_current_year_cpe_analysis(current_year_data)

            if current_cpe_analysis:
                if not self.quiet:
                    logger.info(
                        f"  ✅ Generated cpe_analysis_current_year.json with {current_cpe_analysis['total_unique_cpes']:,} unique CPEs"
                    )
            else:
                logger.error("  ❌ Current year CPE analysis failed")

        except (ImportError, json.JSONDecodeError, OSError, KeyError) as e:
            logger.error(f"  ❌ Error generating current year CPE analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Current year CPE analysis will be missing")

        # Generate CVSS analysis
        try:
            from cvss_analysis import CVSSAnalyzer

            if not self.quiet:
                logger.info("  📊 Generating comprehensive CVSS analysis...")
            cvss_analyzer = CVSSAnalyzer(self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet)
            cvss_analysis = cvss_analyzer.generate_cvss_analysis(all_year_data)

            if cvss_analysis:
                if not self.quiet:
                    logger.info("  ✅ Comprehensive CVSS analysis generated")
            else:
                logger.error("  ❌ Comprehensive CVSS analysis failed")

        except (ImportError, json.JSONDecodeError, OSError) as e:
            logger.error(f"  ❌ Error generating comprehensive CVSS analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Comprehensive CVSS analysis will be missing")

        # Generate current year CVSS analysis
        try:
            current_year_entry: dict[str, Any] | None = next(
                (d for d in all_year_data if d.get("year") == self.current_year), None
            )
            if current_year_entry:
                if not self.quiet:
                    logger.info("  📅 Generating current year CVSS analysis...")
                current_year_cvss_analysis = cvss_analyzer.generate_current_year_cvss_analysis(current_year_entry)

                if current_year_cvss_analysis:
                    if not self.quiet:
                        logger.info("  ✅ Current year CVSS analysis generated")
                else:
                    logger.error("  ❌ Current year CVSS analysis failed")
            else:
                logger.warning(f"  ⚠️  No data found for current year {self.current_year}")

        except (ImportError, json.JSONDecodeError, OSError, KeyError) as e:
            logger.error(f"  ❌ Error generating current year CVSS analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Current year CVSS analysis will be missing")

        # Generate CWE analysis
        try:
            from cwe_analysis import CWEAnalyzer

            if not self.quiet:
                logger.info("  🔍 Generating comprehensive CWE analysis...")
            cwe_analyzer = CWEAnalyzer(
                self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet, source=self.year_analyzer
            )
            cwe_analysis = cwe_analyzer.generate_cwe_analysis(all_year_data)

            if cwe_analysis:
                if not self.quiet:
                    logger.info(
                        f"  ✅ Generated cwe_analysis.json with {cwe_analysis['total_unique_cwes']} unique CWEs"
                    )
            else:
                logger.error("  ❌ CWE analysis failed")

        except (ImportError, json.JSONDecodeError, OSError) as e:
            logger.error(f"  ❌ Error generating CWE analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  CWE analysis will be missing")

        # Generate current year CWE analysis
        try:
            current_year_entry = next((d for d in all_year_data if d.get("year") == self.current_year), None)
            if current_year_entry:
                if not self.quiet:
                    logger.info("  📅 Generating current year CWE analysis...")
                current_year_cwe_analysis = cwe_analyzer.generate_current_year_cwe_analysis(current_year_entry)

                if current_year_cwe_analysis:
                    if not self.quiet:
                        logger.info(
                            f"  ✅ Generated cwe_analysis_current_year.json with {current_year_cwe_analysis['total_unique_cwes']} unique CWEs"
                        )
                else:
                    logger.error("  ❌ Current year CWE analysis failed")
            else:
                logger.warning(f"  ⚠️  No data found for current year {self.current_year}")

        except (ImportError, json.JSONDecodeError, OSError, KeyError) as e:
            logger.error(f"  ❌ Error generating current year CWE analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Current year CWE analysis will be missing")

        # Generate Calendar analysis
        try:
            from calendar_analysis import CalendarAnalyzer

            if not self.quiet:
                logger.info("  📅 Generating comprehensive calendar analysis...")
            calendar_analyzer = CalendarAnalyzer(
                self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet, source=self.year_analyzer
            )
            calendar_analysis = calendar_analyzer.generate_calendar_analysis()

            if calendar_analysis:
                if not self.quiet:
                    logger.info(
                        f"  ✅ Generated calendar_analysis.json with {calendar_analysis['metadata']['total_days']:,} days of data"
                    )
            else:
                logger.error("  ❌ Calendar analysis failed")

        except (ImportError, json.JSONDecodeError, OSError) as e:
            logger.error(f"  ❌ Error generating calendar analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Calendar analysis will be missing")

        # Generate current year calendar analysis
        try:
            current_year_calendar_analysis = calendar_analyzer.generate_current_year_calendar_analysis()

            if current_year_calendar_analysis:
                logger.info(
                    f"  ✅ Generated calendar_analysis_current_year.json with {current_year_calendar_analysis['metadata']['total_days']:,} days"
                )
            else:
                logger.error("  ❌ Current year calendar analysis failed")

        except (ImportError, json.JSONDecodeError, OSError, KeyError) as e:
            logger.error(f"  ❌ Error generating current year calendar analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Current year calendar analysis will be missing")

        # Generate growth analysis
        try:
            from yearly_analysis import YearlyAnalyzer

            logger.info("  📈 Generating growth analysis...")
            yearly_analyzer = YearlyAnalyzer(self.base_dir, self.cache_dir, self.data_dir)
            growth_analysis = yearly_analyzer.generate_growth_analysis(all_year_data)

            if growth_analysis:
                logger.info("  ✅ Growth analysis generated")
            else:
                logger.error("  ❌ Growth analysis failed")

        except (ImportError, json.JSONDecodeError, OSError) as e:
            logger.error(f"  ❌ Error generating growth analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Growth analysis will be missing")

        # Generate scoring analysis (EPSS, KEV, Risk Matrix)
        try:
            from scoring_analysis import ScoringAnalyzer

            logger.info("  🎯 Generating scoring analysis (EPSS, KEV, Risk Matrix)...")
            scoring_analyzer = ScoringAnalyzer(self.base_dir, self.cache_dir, self.data_dir, source=self.year_analyzer)
            scoring_results = scoring_analyzer.generate_all_scoring_analysis()

            if scoring_results:
                logger.info(f"  ✅ Scoring analysis generated: {', '.join(scoring_results.keys())}")
            else:
                logger.error("  ❌ Scoring analysis failed")

        except (ImportError, json.JSONDecodeError, OSError) as e:
            logger.error(f"  ❌ Error generating scoring analysis: {e}")
            import traceback

            traceback.print_exc()
            logger.warning("  ⚠️  Scoring analysis will be missing")

        # Generate cve_all.json from year data
        self.generate_cve_all_json(all_year_data)
        self.generate_homepage_summary_json(all_year_data)
        self.generate_source_reconciliation_json(all_year_data)

        logger.info("✅ Combined analysis JSON files generated")

        return {
            "cna_analysis": "generated",
            "cpe_analysis": "generated",
            "cvss_analysis": "generated",
            "cwe_analysis": "generated",
            "calendar_analysis": "generated",
            "growth_analysis": "generated",
            "cve_all": "generated",
            "homepage_summary": "generated",
            "source_reconciliation": "generated",
        }

    def _read_json_file(self, file_name: str, default: Any) -> Any:
        """Read a JSON file from the output data directory with graceful fallback."""
        file_path = self.data_dir / file_name
        if not file_path.exists():
            logger.warning(f"  ⚠️  Missing {file_name}, using defaults")
            return default

        try:
            with open(file_path, encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"  ⚠️  Could not read {file_name} ({e}), using defaults")
            return default

    def generate_source_reconciliation_json(self, all_year_data: list[dict[str, Any]]) -> None:
        """Publish the per-year disagreement between the NVD and V5 pipelines.

        The site shows counts from both: yearly figures come from the NVD mirror,
        publisher attribution from cvelistV5. They are different record sets, so a
        year can carry two slightly different totals. Rather than hide that, the
        delta is measured here and surfaced on the data quality page.
        """
        logger.info("  🔍 Generating source_reconciliation.json...")

        nvd_years = {
            int(y["year"]): int(y.get("total_cves", 0)) for y in all_year_data if isinstance(y.get("year"), int)
        }

        cna_raw = self._read_json_file("cna_analysis.json", {})
        v5_years: dict[int, int] = defaultdict(int)
        for cna in cna_raw.get("cna_list", []):
            for year, count in (cna.get("cves_by_year") or {}).items():
                try:
                    v5_years[int(year)] += int(count)
                except (TypeError, ValueError):
                    continue

        drifts = reconcile_yearly_sources(nvd_years, dict(v5_years))
        flagged = [d for d in drifts if not d.ok]

        payload = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "sources": {
                "nvd": {
                    "label": "NVD mirror",
                    "used_for": "yearly and daily counts, CVSS, CWE, CPE",
                    "file": "yearly_summary.json",
                },
                "v5": {
                    "label": "CVE Program cvelistV5",
                    "used_for": "publisher attribution",
                    "file": "cna_analysis.json",
                    "head_commit_time": self.v5_head_commit_time(),
                },
            },
            "thresholds": {
                "modern_year_floor": MODERN_YEAR_FLOOR,
                "max_abs": MAX_YEAR_DRIFT_ABS,
                "max_pct": MAX_YEAR_DRIFT_PCT,
            },
            "totals": {
                "nvd": sum(nvd_years.values()),
                "v5": sum(v5_years.values()),
                "delta": sum(v5_years.values()) - sum(nvd_years.values()),
            },
            "years": [
                {
                    "year": d.year,
                    "nvd": d.nvd,
                    "v5": d.v5,
                    "delta": d.delta,
                    "pct": round(d.pct, 3),
                    "modern": d.modern,
                    "within_threshold": d.ok,
                }
                for d in drifts
            ],
            "flagged_years": [d.year for d in flagged],
        }

        output_file = self.data_dir / "source_reconciliation.json"
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

        if flagged:
            logger.warning(
                f"  ⚠️  {len(flagged)} year(s) drift beyond threshold between sources: "
                + ", ".join(str(d.year) for d in flagged)
            )
        else:
            logger.info("  ✅ Generated source_reconciliation.json (all modern years within threshold)")

    def generate_homepage_summary_json(self, all_year_data: list[dict[str, Any]]) -> None:
        """Generate a compact aggregate payload for homepage charts and stat cards."""
        logger.info("  🏠 Generating homepage_summary.json...")

        # Build compact yearly totals directly from generated year data.
        yearly_summary_years: dict[str, dict[str, Any]] = {}
        for year_data in sorted(all_year_data, key=lambda x: x.get("year", 0)):
            year = year_data.get("year")
            if not isinstance(year, int):
                continue
            yearly_summary_years[str(year)] = {
                "year": year,
                "total_cves": year_data.get("total_cves", 0),
            }

        growth_analysis_raw = self._read_json_file("growth_analysis.json", {})
        cvss_analysis_raw = self._read_json_file("cvss_analysis.json", {})
        epss_analysis_raw = self._read_json_file("epss_analysis.json", {})
        kev_analysis_raw = self._read_json_file("kev_analysis.json", {})
        cwe_analysis_raw = self._read_json_file("cwe_analysis.json", {})
        cna_analysis_raw = self._read_json_file("cna_analysis.json", {})
        cpe_analysis_raw = self._read_json_file("cpe_analysis.json", {})
        calendar_current_year_raw = self._read_json_file("calendar_analysis_current_year.json", {})
        cna_current_year_raw = self._read_json_file("cna_analysis_current_year.json", {})

        homepage_summary = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            **self.source_provenance(),
            "current_year": self.current_year,
            "yearly_summary": {
                "years": yearly_summary_years,
            },
            "growth_analysis": {
                "growth_data": growth_analysis_raw.get("growth_data", []),
            },
            "cvss_analysis": {
                "score_distribution": cvss_analysis_raw.get("score_distribution", {}),
                "kev_global_count": cvss_analysis_raw.get("kev_global_count", 0),
                # Sum across CVSS versions, so a CVE scored under both v3.1 and v4.0
                # counts twice. This is a count of scores, not of distinct CVEs.
                "total_scores_all_versions": cvss_analysis_raw.get("total_cves_with_cvss", 0),
            },
            "epss_analysis": {
                "statistics": epss_analysis_raw.get("statistics", {}),
                "total_cves_with_epss": epss_analysis_raw.get("total_cves_with_epss", 0),
                # EPSS rows matched to a CVE this site counts, by publication date.
                # This is the figure comparable with the yearly totals.
                "total_cves_with_epss_matched": epss_analysis_raw.get("total_cves_with_epss_matched", 0),
                "epss_without_published_record": epss_analysis_raw.get("epss_without_published_record", 0),
            },
            "kev_analysis": {
                "statistics": kev_analysis_raw.get("statistics", {}),
                "by_year_added": kev_analysis_raw.get("by_year_added", {}),
                "by_year_published": kev_analysis_raw.get("by_year_published", {}),
            },
            "cwe_analysis": {
                "top_cwes": cwe_analysis_raw.get("top_cwes", [])[:10],
                "total_cves_with_cwe": cwe_analysis_raw.get("total_cves_with_cwe", 0),
                "total_unique_cwes": cwe_analysis_raw.get("total_unique_cwes", 0),
            },
            "cna_analysis": {
                "cna_list": cna_analysis_raw.get("cna_list", [])[:25],
                "total_cnas": cna_analysis_raw.get("total_cnas", 0),
                "active_cnas": cna_analysis_raw.get("active_cnas", 0),
            },
            # Ranked by this year's count. Ranking the all-time top 25 by this
            # year's count instead would hide a publisher that is new or growing
            # fast but not (yet) an all-time leader.
            "cna_analysis_current_year": {
                "year": cna_current_year_raw.get("year", self.current_year),
                "total_cnas": cna_current_year_raw.get("total_cnas", 0),
                "cna_list": [
                    {"name": c.get("name"), "display_name": c.get("display_name"), "count": c.get("count", 0)}
                    for c in sorted(
                        cna_current_year_raw.get("cna_list", []), key=lambda c: c.get("count", 0), reverse=True
                    )[:25]
                ],
            },
            "cpe_analysis": {
                "top_cpes": cpe_analysis_raw.get("top_cpes", [])[:25],
                # Aggregated by product and by vendor. top_cpes is a list of CPE
                # strings, so it holds several rows per product (version, edition,
                # architecture) and must not be shown as a product ranking.
                "top_products": cpe_analysis_raw.get("top_products", [])[:25],
                "top_vendors": cpe_analysis_raw.get("top_vendors", [])[:25],
                "total_cpe_entries": cpe_analysis_raw.get("total_cpe_entries", 0),
                "total_cves_with_cpes": cpe_analysis_raw.get("total_cves_with_cpes", 0),
            },
            "calendar_analysis_current_year": {
                "daily_data": calendar_current_year_raw.get("daily_data", []),
            },
        }

        output_file = self.data_dir / "homepage_summary.json"
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(homepage_summary, f, indent=2)

        logger.info("  ✅ Generated homepage_summary.json")

    def generate_cna_analysis_fallback(self, all_year_data: list[dict[str, Any]]) -> None:
        """Fill in whichever CNA file CVE V5 could not produce, using the NVD feed.

        Only the missing file is written. The V5 all-time analysis is the better
        source, and an earlier version replaced it whenever the current-year file
        alone was missing, which is exactly what happens in the first hours of
        a new year.
        """
        comprehensive_file = self.data_dir / "cna_analysis.json"
        current_file = self.data_dir / "cna_analysis_current_year.json"
        try:
            from cna_analysis import CNAAnalyzer

            cna_analyzer = CNAAnalyzer(self.base_dir, self.cache_dir, self.data_dir, quiet=self.quiet)

            if not comprehensive_file.exists():
                logger.warning("  ⚠️  Falling back to NVD-based all-time CNA analysis")
                comprehensive = cna_analyzer.generate_comprehensive_cna_analysis(all_year_data)
                fallback_total = sum(cna.get("count", 0) for cna in comprehensive.get("cna_list", []))
                comprehensive["repository_stats"] = {"total_cves": fallback_total, "source": "nvd_fallback"}
                with open(comprehensive_file, "w", encoding="utf-8") as f:
                    json.dump(comprehensive, f, indent=2)

            if not current_file.exists():
                logger.warning("  ⚠️  Falling back to NVD-based current-year CNA analysis")
                current_year_data = next((d for d in all_year_data if d.get("year") == self.current_year), {})
                cna_analyzer.generate_current_year_cna_analysis(current_year_data)
        except (ImportError, json.JSONDecodeError, OSError, KeyError, TypeError) as e:
            logger.error(f"  ❌ Fallback CNA analysis failed: {e}")

    def _write_fallback_data_quality_json(self, reason: str) -> None:
        """Write a minimal data_quality.json payload when detailed analysis cannot be generated."""
        fallback_data = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            **self.source_provenance(),
            "status": "fallback",
            "reason": reason,
            "stats": {
                "total_cnas_in_analysis": 0,
                "exact_matches": 0,
                "case_mismatches": 0,
                "org_name_matches": 0,
                "normalized_matches": 0,
                "partial_matches": 0,
                "unmatched": 0,
                "case_mismatch_cves": 0,
                "org_name_match_cves": 0,
                "normalized_match_cves": 0,
                "partial_match_cves": 0,
                "unmatched_cves": 0,
            },
            "case_mismatches": [],
            "org_name_matches": [],
            "normalized_matches": [],
            "partial_matches": [],
            "unmatched": [],
        }

        output_file = self.data_dir / "data_quality.json"
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(fallback_data, f, indent=2)

        logger.warning(f"  ⚠️  Wrote fallback data_quality.json ({reason})")

    def generate_cve_all_json(self, all_year_data: list[dict[str, Any]]) -> None:
        """Generate overall CVE statistics across all years"""
        logger.info("  📊 Generating cve_all.json...")

        if not all_year_data:
            logger.warning("  ⚠️  No year data available")
            return

        # Calculate totals
        total_cves = sum(year_data.get("total_cves", 0) for year_data in all_year_data)
        years_with_data = len(all_year_data)

        # Find peak year
        peak_year_data = max(all_year_data, key=lambda x: x.get("total_cves", 0))
        peak_year = peak_year_data.get("year", self.current_year)
        peak_count = peak_year_data.get("total_cves", 0)

        current_year_data = next((d for d in all_year_data if d.get("year") == self.current_year), None)

        # Year-over-year growth comes from growth_analysis.json, which compares
        # the same span of both years. Computing it here as well once published
        # two different "YoY" figures for the same year (51% vs 105%).
        ytd = self._read_json_file("growth_analysis.json", {}).get("current_year_ytd") or {}
        yoy_growth = ytd.get("ytd_vs_prev_ytd")

        # Create yearly trend data using list comprehension
        yearly_data = [
            {"year": year_data.get("year"), "count": year_data.get("total_cves", 0)}
            for year_data in sorted(all_year_data, key=lambda x: x.get("year", 0))
        ]

        cve_all_data = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            **self.source_provenance(),
            "total_cves": total_cves,
            "years_covered": years_with_data,
            "current_year": self.current_year,
            "current_year_cves": current_year_data.get("total_cves", 0) if current_year_data else 0,
            "peak_year": peak_year,
            "peak_count": peak_count,
            # Same-span comparison; null on 1 January, when no full day exists yet.
            "yoy_growth_rate": yoy_growth,
            "yoy_through": ytd.get("ytd_through"),
            # Records this file deliberately omits, so downstream consumers can
            # reconcile against V5-sourced totals without a magic number.
            "excluded_pre_1999": self.excluded_pre_1999,
            "yearly_trend": yearly_data,
        }

        # Save to file
        output_file = self.data_dir / "cve_all.json"
        with open(output_file, "w") as f:
            json.dump(cve_all_data, f, indent=2)

        logger.info(f"  ✅ Generated cve_all.json with {total_cves:,} total CVEs")

        # Also generate yearly_summary.json for efficient loading
        self.generate_yearly_summary_json(all_year_data)

    def generate_yearly_summary_json(self, all_year_data: list[dict[str, Any]]) -> None:
        """Generate consolidated yearly summary for efficient single-file loading.

        This file contains all the data needed by years.html in one request,
        avoiding 27 separate HTTP requests for individual year files.
        """
        logger.info("  📊 Generating yearly_summary.json...")

        if not all_year_data:
            logger.warning("  ⚠️  No year data available for summary")
            return

        # Build summary structure with everything years.html needs
        summary = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            **self.source_provenance(),
            "years": {},
        }

        for year_data in sorted(all_year_data, key=lambda x: x.get("year", 0)):
            year = year_data.get("year")
            if not year:
                continue

            # Extract just the aggregates needed for charts (skip daily_counts)
            year_summary = {
                "year": year,
                "total_cves": year_data.get("total_cves", 0),
                "date_data": {
                    "monthly_distribution": year_data.get("date_data", {}).get("monthly_distribution", {}),
                    "daily_analysis": {
                        "total_days": year_data.get("date_data", {}).get("daily_analysis", {}).get("total_days", 0),
                        "avg_per_day": year_data.get("date_data", {}).get("daily_analysis", {}).get("avg_per_day", 0),
                        "avg_per_active_day": year_data.get("date_data", {})
                        .get("daily_analysis", {})
                        .get("avg_per_active_day", 0),
                        "highest_day": year_data.get("date_data", {}).get("daily_analysis", {}).get("highest_day", {}),
                        "lowest_day": year_data.get("date_data", {}).get("daily_analysis", {}).get("lowest_day", {}),
                        # Note: daily_counts omitted to save ~300KB
                    },
                },
                "cvss": year_data.get("cvss", {}),
                "kev": year_data.get("kev", {}),
                "vendors": year_data.get("vendors", {}),
                "cwe": year_data.get("cwe", {}),
                "metadata": year_data.get("metadata", {}),
            }

            summary["years"][year] = year_summary

        output_file = self.data_dir / "yearly_summary.json"
        with open(output_file, "w") as f:
            json.dump(summary, f)  # No indent for smaller file size

        # Calculate file size
        file_size = output_file.stat().st_size / 1024
        logger.info(f"  ✅ Generated yearly_summary.json ({file_size:.1f}KB, {len(summary['years'])} years)")

    def generate_current_year_analysis_json(self, all_year_data: list[dict[str, Any]]) -> dict[str, str]:
        """Generate current year specific analysis files"""
        logger.debug(f"🗓️  Current year ({self.current_year}) analysis already handled in combined analysis")

        # Current year analysis is now handled in generate_combined_analysis_json
        # This method is kept for compatibility but doesn't need to do anything

        return {"cna_current": "handled_in_combined_analysis"}

    def generate_data_quality_json(self) -> None:
        """Generate data quality analysis JSON using CNAScorecard-style name matching"""
        logger.info("🔍 Generating data quality analysis...")

        output_env_key = "CVE_OUTPUT_DATA_DIR"
        previous_output_env = os.environ.get(output_env_key)
        os.environ[output_env_key] = str(self.data_dir)

        try:
            # Import and run the rebuild_data_quality script
            import sys

            script_dir = self.base_dir / "data" / "scripts"
            if str(script_dir) not in sys.path:
                sys.path.insert(0, str(script_dir))

            # Import the module
            import importlib.util

            spec = importlib.util.spec_from_file_location(
                "rebuild_data_quality", script_dir / "rebuild_data_quality.py"
            )
            if spec is None or spec.loader is None:
                raise ImportError("Could not load rebuild_data_quality module")
            rebuild_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(rebuild_module)

            # Run the main function (it handles its own output)
            rebuild_module.main()

            output_file = self.data_dir / "data_quality.json"
            if output_file.exists():
                logger.info("  ✅ Data quality analysis generated")
            else:
                self._write_fallback_data_quality_json("rebuild script completed without output")

        except FileNotFoundError:
            logger.warning("  ⚠️  rebuild_data_quality.py not found, skipping data quality analysis")
            self._write_fallback_data_quality_json("rebuild_data_quality.py not found")
        except SystemExit as e:
            logger.warning(f"  ⚠️  Data quality script exited early ({e}), skipping data quality analysis")
            self._write_fallback_data_quality_json(f"data quality script exited early ({e})")
        except (ImportError, OSError) as e:
            logger.warning(f"  ⚠️  Error generating data quality: {e}")
            self._write_fallback_data_quality_json(f"data quality generation error: {e}")
        finally:
            if previous_output_env is None:
                os.environ.pop(output_env_key, None)
            else:
                os.environ[output_env_key] = previous_output_env

    def _static_asset_version(self) -> str:
        """Short hash of the CSS and JS, so the query string changes only when they do."""
        h = hashlib.sha256()
        for rel in ("css/style.css", "js/app.js"):
            f = self.source_static_dir / rel
            if f.exists():
                h.update(f.read_bytes())
        return h.hexdigest()[:8]

    def generate_html_pages(self) -> None:
        """Generate HTML pages from templates"""
        self.print_verbose("📄 Generating HTML pages...")

        # Define pages to generate
        pages = [
            {"template": "index.html", "output": "index.html", "title": "CVE Intelligence Dashboard"},
            {"template": "years.html", "output": "years.html", "title": "Yearly Analysis"},
            {"template": "cna-hub.html", "output": "cna-hub.html", "title": "CNA Intelligence Hub"},
            {"template": "cna.html", "output": "cna.html", "title": "CNA Intelligence Dashboard"},
            {"template": "cpe.html", "output": "cpe.html", "title": "CPE Analysis"},
            {"template": "cvss.html", "output": "cvss.html", "title": "CVSS Analysis"},
            {"template": "cwe.html", "output": "cwe.html", "title": "CWE Analysis"},
            {"template": "calendar.html", "output": "calendar.html", "title": "Calendar View"},
            {"template": "growth.html", "output": "growth.html", "title": "Growth Analysis"},
            {"template": "scoring.html", "output": "scoring.html", "title": "Scoring Hub"},
            {"template": "epss.html", "output": "epss.html", "title": "EPSS Analysis"},
            {"template": "kev.html", "output": "kev.html", "title": "KEV Analysis"},
            {"template": "data-quality.html", "output": "data-quality.html", "title": "CNA Name Matching"},
            {"template": "about.html", "output": "about.html", "title": "About CVE.ICU"},
        ]

        # Cache-buster for static assets. The site rebuilds hourly, so without this
        # a browser keeps serving the previous CSS/JS against the new markup.
        asset_version = self._static_asset_version()

        failures: list[str] = []
        for page in pages:
            try:
                template = self.jinja_env.get_template(page["template"])

                context = {
                    "title": f"{page['title']} - CVE.ICU",
                    "current_year": self.current_year,
                    "available_years": self.available_years,
                    "asset_version": asset_version,
                    "canonical_url": "https://cve.icu/" + ("" if page["output"] == "index.html" else page["output"]),
                }

                html_content = template.render(**context)

                with open(self.web_dir / page["output"], "w", encoding="utf-8") as f:
                    f.write(html_content)

                self.print_verbose(f"  📄 Generated {page['output']}")

            except (jinja2.TemplateError, OSError) as e:
                self.print_always(f"  ❌ Error generating {page['output']}: {e}")
                failures.append(f"{page['output']}: {e}")

        if failures:
            # A broken template used to be logged and then reported as success.
            raise RuntimeError("Template rendering failed: " + "; ".join(failures))
        self.print_always(f"✅ Generated {len(pages)} HTML pages")

    def build_site(
        self,
        refresh_data: bool = False,
        force_refresh: bool = False,
        accept_baseline: bool = False,
        strict: bool = False,
    ) -> bool:
        """Main build function - orchestrates the entire build process

        Args:
            refresh_data: If True, refresh CVE data before building
            force_refresh: If True, force re-download even if cache is valid
            accept_baseline: If True, skip the manifest regression check
            strict: If True, treat data guards as fatal even outside CI
        """
        self.print_always("\n🏗️  Starting CVE.ICU site build...")
        if not self.quiet:
            logger.info("=" * 50)

        staged_web_dir = Path(tempfile.mkdtemp(prefix=".web_build_", dir=self.base_dir))
        self._set_output_dirs(staged_web_dir)

        try:
            # Step 0: Optionally refresh data from upstream sources
            self.accept_baseline = accept_baseline
            if strict:
                self.strict_data_guards = True

            if refresh_data and not self.refresh_data(force=force_refresh, accept_baseline=accept_baseline):
                logger.error("❌ Data refresh failed, cannot continue build")
                return False

            # Step 1: Clean build directory
            self.clean_build()

            # Step 2: Ensure static assets are in place
            self.ensure_static_assets()

            # Step 3: Generate JSON data files
            all_year_data = self.generate_year_data_json()

            if not all_year_data:
                logger.error("❌ No year data generated, cannot continue build")
                return False

            # Step 3.4: Republish the accepted source manifest with the site so
            # the next build can use it as its regression baseline. Keeping the
            # baseline on the live site (rather than in the repo) is what lets
            # the scheduled workflow stop committing web/ back to main.
            self.publish_source_manifest()

            # Step 3.5: Guard against truncated/incomplete upstream feeds.
            # A complete historical year that comes back with zero CVEs means the
            # source feed was partial when downloaded. Fail loudly here so bad
            # data is never published or committed.
            self.verify_historical_year_coverage(all_year_data)

            # Step 3.6: Refuse to publish data older than the freshness limit,
            # and refuse counts that fall below what is already live. These are
            # independent of the producer-side manifest checks: they catch our
            # own analysis regressions, which the producer cannot see.
            self.verify_data_freshness()
            self.verify_threat_feed_freshness()
            self.verify_no_regression(all_year_data)

            # Step 4: Generate combined analysis JSON files
            combined_analysis = self.generate_combined_analysis_json(all_year_data)
            self.verify_v5_freshness()

            # Step 5: Generate current year analysis files
            current_year_analysis = self.generate_current_year_analysis_json(all_year_data)

            # Step 6: Generate data quality analysis
            self.generate_data_quality_json()

            # Step 7: Generate HTML pages
            self.generate_html_pages()

            # Step 8: Validate generated artifacts before publishing
            self.validate_build_outputs()

            # Step 9: Atomically publish staged output
            self.publish_staged_site(staged_web_dir)
            self._set_output_dirs(self.output_root_dir)

            if not self.quiet:
                logger.info("\n" + "=" * 50)
            self.print_always("✅ Build completed successfully!")
            if not self.quiet:
                logger.info(f"📁 Site generated in: {self.web_dir}")
                logger.info("🌐 Ready for deployment")
                logger.info(f"📊 Coverage: {len(self.available_years)} years (1999-{self.current_year})")
                logger.info(f"📊 Year data files: {len(all_year_data)} years processed")
                logger.debug(f"🏢 CNA Analysis: {combined_analysis.get('cna_analysis', 'processed')}")
                logger.debug(f"📈 CVE All data: {combined_analysis.get('cve_all', 'processed')}")
                logger.debug(f"🗓️  Current year analysis: {current_year_analysis.get('cna_current', 'processed')}")

            return True

        except (ImportError, json.JSONDecodeError, OSError, RuntimeError, jinja2.TemplateError) as e:
            logger.error(f"\n❌ Build failed: {e}")
            if not self.quiet:
                import traceback

                traceback.print_exc()
            return False
        finally:
            self._set_output_dirs(self.output_root_dir)
            if staged_web_dir.exists():
                shutil.rmtree(staged_web_dir, ignore_errors=True)

    def publish_source_manifest(self) -> None:
        """Copy the accepted source manifest into the site output.

        Published at /data/source_manifest.json, which is where the downloader
        looks for its regression baseline on the next run. Absent manifest is
        not fatal: the producer may not have published one, in which case the
        next run simply has no baseline to compare against.
        """
        manifest_src = self.cache_dir / "source_manifest.json"
        cache_info_src = self.cache_dir / "cache_info.json"
        if not manifest_src.exists():
            self.print_verbose("  ⚠️  No accepted source manifest to publish")
            return

        # Only publish a manifest that describes the snapshot we actually built
        # from. The cached manifest survives across runs, so republishing it
        # blindly could advertise a baseline for data this build never used,
        # which would then wrongly gate every future run.
        try:
            with open(manifest_src) as f:
                manifest = json.load(f)
            with open(cache_info_src) as f:
                cache_info = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            logger.warning(f"  ⚠️  Could not verify manifest against cache info: {e}")
            return

        manifest_run = manifest.get("last_run_iso")
        cached_run = cache_info.get("source_last_run")
        if manifest_run != cached_run:
            logger.warning(
                f"  ⚠️  Not publishing source manifest: it describes run "
                f"{manifest_run}, but the cached snapshot came from {cached_run}"
            )
            return

        destination = self.data_dir / "source_manifest.json"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest_src, destination)
        self.print_verbose(f"  ✅ Published source_manifest.json (run {manifest_run})")

    def enforce_data_guard(self, summary: str, detail: str, remedy: str) -> None:
        """Fail the build in CI, warn locally.

        Args:
            summary: one-line statement of what is wrong.
            detail: the specific numbers, shown in both modes.
            remedy: what the developer should do about it.
        """
        if self.strict_data_guards:
            raise RuntimeError(f"{summary}\n{detail}\n{remedy}")

        logger.warning(f"  ⚠️  {summary}")
        for line in detail.splitlines():
            logger.warning(f"  ⚠️  {line}")
        logger.warning(f"  ⚠️  {remedy}")
        logger.warning("  ⚠️  Not fatal outside CI. Use --strict to make it fatal here.")

    def fetch_published_totals(self) -> dict[str, Any] | None:
        """Fetch the currently published cve_all.json to use as a baseline.

        Read from the live site rather than the repo so the check survives the
        scheduled workflow no longer committing web/ back to main.
        """
        try:
            response = requests.get(self.published_totals_url, timeout=30)
            if response.status_code == 404:
                logger.info("  📊 No published totals yet (first run)")
                return None
            response.raise_for_status()
            published = response.json()
        except (requests.RequestException, ValueError, json.JSONDecodeError) as e:
            logger.warning(f"  ⚠️  Could not fetch published totals: {e}")
            return None

        if not isinstance(published, dict) or "total_cves" not in published:
            logger.warning("  ⚠️  Published totals are malformed; ignoring")
            return None
        return published

    def verify_no_regression(self, all_year_data: list[dict[str, Any]]) -> None:
        """Fail the build if our own counts fall below what is already published.

        This is deliberately independent of the source-manifest check in the
        downloader. That one catches a bad snapshot from the producer; this one
        catches a bug in our own analysis code, which the producer cannot see.

        Keying: both sides here are OUR outputs, bucketed by publication date.
        Never compare these to the manifest's year_counts, which are keyed by
        CVE-ID year and are a different partition of the same data.

        Thresholds are tight on purpose. Sweeping the 400 builds published
        between 2026-06-26 and 2026-08-17 showed no legitimate run ever reduced
        the site-wide total by more than 10, because the handful of genuine CVE
        withdrawals in any window are outweighed by same-window additions. A
        10-CVE allowance caught 15 of the 17 known bad builds with no false
        positives; a 0.1% band, which is the intuitive choice, caught only 7.

        Raises:
            RuntimeError: on a material regression in the total or any closed year.
        """
        if self.accept_baseline:
            logger.warning("  ⚠️  --accept-baseline: skipping published-totals regression check")
            return

        published = self.fetch_published_totals()
        if published is None:
            logger.info("  📊 No baseline available; skipping regression check")
            return

        problems: list[str] = []

        prev_total = published.get("total_cves", 0)
        new_total = sum(d.get("total_cves", 0) for d in all_year_data)
        if new_total < prev_total - self.regression_allowance:
            problems.append(
                f"total {prev_total:,} -> {new_total:,} ({new_total - prev_total:,}, "
                f"allowance {self.regression_allowance})"
            )

        new_years = {int(d["year"]): d.get("total_cves", 0) for d in all_year_data if "year" in d}
        for entry in published.get("yearly_trend", []):
            year = int(entry.get("year", 0))
            # The current year is still accumulating, so only closed years are
            # expected to hold steady.
            if year >= self.current_year:
                continue
            prev_count = entry.get("count", 0)
            new_count = new_years.get(year, 0)
            if new_count < prev_count - self.regression_allowance:
                problems.append(f"year {year} {prev_count:,} -> {new_count:,} ({new_count - prev_count:,})")

        if problems:
            self.enforce_data_guard(
                "Counts regressed against the published site.",
                "  " + "\n  ".join(problems),
                "This usually means a bad upstream snapshot, an analysis regression, "
                "or a stale local cache. Refresh with 'python build.py --refresh-data --force-refresh'. "
                "or re-run with --accept-baseline if the decrease is confirmed as real.",
            )
            return

        logger.info(f"    ✅ No regression against published totals ({prev_total:,} -> {new_total:,})")

    def verify_data_freshness(self) -> None:
        """Warn when the snapshot behind this build is old.

        generated_at records when the build ran, which says nothing about how
        old the underlying data is. This surfaces the difference rather than
        letting a stale cache be published under a fresh timestamp.

        Age is measured from the producer's last run, not from our download.
        data_age_hours is only the gap between downloading and building - in CI
        about seven minutes - so a month-old snapshot fetched just now still
        reports ~0. Gating on that could never fire, which is how this guard
        originally shipped.
        """
        info = self.source_provenance()
        age_hours = info.get("source_age_hours")
        if age_hours is None:
            # cache_info files written before source_last_run existed, or when
            # the producer's manifest was unavailable, carry no timestamp for it.
            # There is nothing to measure, so say so rather than guessing.
            logger.warning("  ⚠️  Could not determine source age from cache info")
            return

        if age_hours > self.max_source_age_hours:
            self.enforce_data_guard(
                f"Source snapshot is {age_hours:.1f}h old, over the {self.max_source_age_hours}h limit.",
                f"  produced {info.get('source_last_run')}, downloaded {info.get('data_as_of')}",
                "Stale data must not be published under a fresh timestamp. "
                "Refresh with 'python build.py --refresh-data --force-refresh'.",
            )
            return
        logger.info(f"    ✅ Source snapshot is {age_hours:.1f}h old")

    def threat_feed_dates(self) -> dict[str, str | None]:
        """Release dates recorded inside the KEV catalog and the EPSS score file."""
        dates: dict[str, str | None] = {"kev": None, "epss": None}
        try:
            with open(self.cache_dir / "known_exploited_vulnerabilities.json", encoding="utf-8") as f:
                dates["kev"] = json.load(f).get("dateReleased")
        except (OSError, json.JSONDecodeError, AttributeError):
            pass
        try:
            with gzip.open(self.cache_dir / "epss_scores-current.csv.gz", "rt", encoding="utf-8") as f:
                header = f.readline()
            # e.g. "#model_version:v2025.03.14,score_date:2026-01-08T12:55:00Z"
            for part in header.lstrip("#").strip().split(","):
                key, _, value = part.partition(":")
                if key == "score_date":
                    dates["epss"] = value
        except (OSError, EOFError, UnicodeDecodeError):
            pass
        return dates

    def verify_threat_feed_freshness(self) -> None:
        """Refuse KEV and EPSS figures from stale feeds.

        Judged by the release dates inside the files. File times are no guide:
        the downloader skips a file whose mtime is recent, and a git checkout
        or copy makes any file look recent.
        """
        limits = {"kev": self.max_kev_age_days, "epss": self.max_epss_age_days}
        names = {"kev": "CISA KEV catalog", "epss": "EPSS scores"}
        for feed, value in self.threat_feed_dates().items():
            stamp = self._parse_cache_timestamp(value.replace("Z", "+00:00"), feed) if value else None
            if stamp is None:
                logger.warning(f"  ⚠️  Could not determine the {names[feed]} release date")
                continue
            age_days = (datetime.now(UTC) - stamp).total_seconds() / 86400
            if age_days > limits[feed]:
                self.enforce_data_guard(
                    f"{names[feed]} is {age_days:.0f} days old, over the {limits[feed]:.0f}-day limit.",
                    f"  released {value}",
                    "Refresh with 'python build.py --refresh-data --force-refresh'.",
                )
            else:
                logger.info(f"    ✅ {names[feed]} released {age_days:.1f} days ago")

    def v5_head_commit_time(self) -> str | None:
        """Commit time of the cvelistV5 checkout behind cna_analysis.json, if recorded."""
        stats = self._read_json_file("cna_analysis.json", {}).get("repository_stats") or {}
        value = stats.get("head_commit_time")
        return value if isinstance(value, str) else None

    def verify_v5_freshness(self) -> None:
        """Refuse publisher attribution built from a stale cvelistV5 checkout."""
        stamp_text = self.v5_head_commit_time()
        stamp = self._parse_cache_timestamp(stamp_text, "head_commit_time") if stamp_text else None
        if stamp is None:
            logger.warning("  ⚠️  Could not determine cvelistV5 checkout age")
            return
        age_hours = (datetime.now(UTC) - stamp).total_seconds() / 3600
        if age_hours > self.max_v5_age_hours:
            self.enforce_data_guard(
                f"cvelistV5 checkout is {age_hours:.1f}h old, over the {self.max_v5_age_hours}h limit.",
                f"  HEAD committed {stamp_text}",
                "Publisher counts would lag the rest of the site. Delete data/cache/cvelistV5 to force a fresh clone.",
            )
            return
        logger.info(f"    ✅ cvelistV5 checkout is {age_hours:.1f}h old")

    @cache  # noqa: B019 - per-build instance, process is short-lived
    def source_provenance(self) -> dict[str, Any]:
        """Provenance of the snapshot this build is using.

        Separate from generated_at, which is build time. Embedded in every
        output so the site can show how old the data actually is.
        """
        cache_info_file = self.cache_dir / "cache_info.json"
        provenance: dict[str, Any] = {
            "data_as_of": None,
            # Build latency: how long between fetching the snapshot and
            # building from it. Near zero on a normal run. NOT data age - see
            # source_age_hours, which is what verify_data_freshness() gates on.
            "data_age_hours": None,
            "source_last_run": None,
            # True data age: how long since the producer last refreshed the
            # feed. Independent of when we happened to download it.
            "source_age_hours": None,
            "source_cve_count": None,
        }
        try:
            with open(cache_info_file) as f:
                info = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            logger.warning(f"  ⚠️  Could not read cache info: {e}")
            return provenance

        provenance["source_last_run"] = info.get("source_last_run")
        provenance["source_cve_count"] = info.get("source_cve_count")

        download_time = info.get("download_time")
        if download_time:
            stamp = self._parse_cache_timestamp(download_time, "download_time")
            if stamp is not None:
                provenance["data_as_of"] = stamp.isoformat().replace("+00:00", "Z")
                provenance["data_age_hours"] = round((datetime.now(UTC) - stamp).total_seconds() / 3600, 1)

        source_last_run = info.get("source_last_run")
        if source_last_run:
            stamp = self._parse_cache_timestamp(source_last_run, "source_last_run")
            if stamp is not None:
                provenance["source_age_hours"] = round((datetime.now(UTC) - stamp).total_seconds() / 3600, 1)

        return provenance

    @staticmethod
    def _parse_cache_timestamp(value: str, field: str) -> datetime | None:
        """Parse an ISO timestamp from cache_info, or warn and return None."""
        try:
            stamp = datetime.fromisoformat(value)
        except ValueError as e:
            logger.warning(f"  ⚠️  Could not parse {field} {value!r}: {e}")
            return None
        # Older cache_info files carry a naive local timestamp.
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=UTC)
        return stamp

    def verify_historical_year_coverage(self, all_year_data: list[dict[str, Any]]) -> None:
        """Fail the build if any complete historical year has zero CVEs.

        A truncated or partially-served upstream feed can silently drop an
        entire year to zero records (this happened to 1999 on 2026-07-08).
        Complete historical years never legitimately have zero CVEs, so treat
        that as a fatal error rather than publishing a summary with a missing
        year. The current year is excluded since it is still accumulating data.
        """
        counts = {int(d["year"]): d.get("total_cves", 0) for d in all_year_data if "year" in d}
        earliest_year = self.available_years[0]
        empty_years = [year for year in range(earliest_year, self.current_year) if counts.get(year, 0) <= 0]
        if empty_years:
            raise RuntimeError(
                f"Historical year(s) with zero CVEs detected: {', '.join(map(str, empty_years))}. "
                "This usually means the upstream CVE feed was truncated or incomplete when "
                "downloaded. Aborting build to avoid publishing or committing partial data."
            )
        logger.info(
            f"    ✅ Historical year coverage verified ({earliest_year}-{self.current_year - 1}, all years non-empty)"
        )


def main() -> None:
    """Main entry point - delegates to Typer CLI"""
    app()


@app.command()
def build(
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Minimal output mode - reduces verbosity for CI/CD environments")
    ] = False,
    refresh_data: Annotated[
        bool, typer.Option("--refresh-data", "-r", help="Download fresh CVE data from all sources before building")
    ] = False,
    force_refresh: Annotated[
        bool,
        typer.Option(
            "--force-refresh", "-f", help="Force re-download even if cache is valid (requires --refresh-data)"
        ),
    ] = False,
    validate: Annotated[
        bool, typer.Option("--validate", help="Validate data counting consistency after build")
    ] = False,
    accept_baseline: Annotated[
        bool,
        typer.Option(
            "--accept-baseline",
            help="Skip the source-manifest regression check. Use only when the producer "
            "has legitimately published a smaller snapshot and it has been confirmed.",
        ),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Treat data freshness and regression guards as fatal outside CI (they are always fatal in CI).",
        ),
    ] = False,
    log_level: Annotated[str, typer.Option("--log-level", help="Logging level")] = "INFO",
) -> None:
    """Build the CVE.ICU static site.

    This is the main build command that generates all HTML pages
    and JSON data files for the CVE.ICU vulnerability intelligence site.

    Examples:
        python build.py build              # Normal verbose output
        python build.py build --quiet      # Minimal output for CI/CD
        python build.py build --refresh-data  # Download fresh data before build
        python build.py build --refresh-data --force-refresh  # Force re-download
        python build.py build --validate   # Validate data consistency
    """
    # Validate log level
    valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR"]
    if log_level.upper() not in valid_levels:
        console.print(f"[red]Invalid log level: {log_level}. Must be one of {valid_levels}[/red]")
        raise typer.Exit(1)

    # Setup logging based on args
    if quiet:
        setup_logging(level="WARNING")
    else:
        setup_logging(level=_validated_log_level(log_level))

    builder = CVESiteBuilder(quiet=quiet)
    success = builder.build_site(
        refresh_data=refresh_data,
        force_refresh=force_refresh,
        accept_baseline=accept_baseline,
        strict=strict,
    )

    if success and validate:
        logger.info("\n🔍 Running data validation...")
        if not validate_data_counts(builder):
            console.print("[red]❌ Validation failed[/red]")
            raise typer.Exit(1)
        console.print("[green]✅ Validation passed[/green]")

    if not success:
        raise typer.Exit(1)


@app.command()
def refresh(
    force: Annotated[bool, typer.Option("--force", "-f", help="Force re-download even if cache is valid")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Minimal output mode")] = False,
) -> None:
    """Download fresh CVE data from all sources.

    Downloads data from 5 sources in parallel (~3x faster than sequential):
    - NVD CVE database
    - CNA organization list
    - CNA name mappings
    - EPSS exploit prediction scores
    - KEV (Known Exploited Vulnerabilities)
    """
    if quiet:
        setup_logging(level="WARNING")
    else:
        setup_logging(level="INFO")

    builder = CVESiteBuilder(quiet=quiet)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        progress.add_task(description="Downloading CVE data...", total=None)
        success = builder.refresh_data(force=force)

    if success:
        console.print("[green]✅ Data refresh completed successfully[/green]")
    else:
        console.print("[red]❌ Data refresh failed[/red]")
        raise typer.Exit(1)


@app.command()
def validate(
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Minimal output mode")] = False,
) -> None:
    """Validate data counting consistency.

    Checks that:
    - Sum of year files equals cve_all.json total
    - CNA analysis totals are consistent
    - Yearly trend data matches totals
    """
    if quiet:
        setup_logging(level="WARNING")
    else:
        setup_logging(level="INFO")

    builder = CVESiteBuilder(quiet=quiet)

    console.print("\n🔍 Running data validation...")
    if validate_data_counts(builder):
        console.print("[green]✅ All validation checks passed[/green]")
    else:
        console.print("[red]❌ Validation failed[/red]")
        raise typer.Exit(1)


@app.command()
def info() -> None:
    """Show build system information and paths."""
    builder = CVESiteBuilder(quiet=True)

    console.print("\n[bold cyan]CVE.ICU Build System Info[/bold cyan]\n")
    console.print(f"  📅 Current Year: [green]{builder.current_year}[/green]")
    console.print(
        f"  📊 Year Coverage: [green]1999-{builder.current_year}[/green] ({len(builder.available_years)} years)"
    )
    console.print(f"  🌐 Web Output: [blue]{builder.web_dir}[/blue]")
    console.print(f"  📁 Templates: [blue]{builder.templates_dir}[/blue]")
    console.print(f"  💾 Cache Dir: [blue]{builder.cache_dir}[/blue]")
    console.print(f"  📂 Data Dir: [blue]{builder.data_dir}[/blue]")

    # Check cache status
    cache_info = builder.cache_dir / "cache_info.json"
    if cache_info.exists():
        import json

        with open(cache_info) as f:
            info = json.load(f)
        console.print("\n  [bold]Cache Status:[/bold]")
        console.print(f"    Last download: [yellow]{info.get('download_time', 'unknown')}[/yellow]")
    else:
        console.print("\n  [yellow]⚠️  No cache info found - run 'build --refresh-data'[/yellow]")


# --- CNA vs cve_all reconciliation -------------------------------------------
#
# cve_all.json is assembled from the 1999+ year files (NVD-sourced);
# cna_analysis.json counts every non-rejected cvelistV5 record. The gap between
# them is two independent terms, and only one of them can indicate a problem:
#
#   1. Pre-1999 publications - legacy CVEs backdated to their original 1988-1998
#      disclosure date. Frozen history: it does not grow with the corpus. The
#      exact count is measured during the build and published as
#      cve_all.json:excluded_pre_1999.
#   2. NVD ingestion lag - cvelistV5 has a CVE the moment the CNA publishes it;
#      NVD ingests behind. This scales with DAILY publication volume, not corpus
#      size - one Oracle CPU day alone lands 1,100-1,400 CVEs.
#
# Bounding (2) is the only useful check here, but it used to be measured as
# abs((1) + (2)) against a flat 1,000. The fixed 679-record offset ate two thirds
# of that budget, leaving ~321 CVEs of lag headroom, and the first busy
# publication day tipped it over (2026-08-25: diff 1,196, deploy failed).
# Subtracting (1) explicitly restores the full budget to the term that varies.

# Used only when cve_all.json predates the excluded_pre_1999 field. Measured
# 2026-08-26 against the NVD feed; it moves only if NVD re-dates legacy records.
PRE_1999_FALLBACK = 679

# Largest single publication day observed through 2026-08 is 1,474 (2026-07-21,
# Oracle CPU). Two consecutive days of that with no ingestion is a stalled NVD
# feed worth failing the deploy over; less than that is NVD catching up normally.
MAX_INGESTION_LAG = 3000

# V5 leads NVD, always. NVD pulling ahead by more than a rounding margin means a
# feed is wrong - a real bug the previous abs() comparison could not see.
MAX_NVD_LEAD = 100


@dataclass(frozen=True)
class ReconciliationResult:
    """Outcome of comparing the V5-sourced CNA total against NVD-sourced cve_all."""

    ok: bool
    lag: int
    pre_1999: int
    message: str


# Per-year reconciliation between the two sources.
#
# yearly_summary.json counts from the NVD mirror; cna_analysis.json counts from
# the CVE Program's cvelistV5 repository. Both bucket by publication year, so a
# year's totals should agree closely - but they are different record sets, and
# NVD normalised historical publication dates differently. Years before the CNA
# programme widened are therefore allowed to differ freely; modern years are not.
MODERN_YEAR_FLOOR = 2016
MAX_YEAR_DRIFT_ABS = 250
MAX_YEAR_DRIFT_PCT = 0.5


@dataclass(frozen=True)
class YearDrift:
    """One year's disagreement between the NVD-sourced and V5-sourced counts."""

    year: int
    nvd: int
    v5: int
    modern: bool

    @property
    def delta(self) -> int:
        return self.v5 - self.nvd

    @property
    def pct(self) -> float:
        return (self.delta / self.nvd * 100) if self.nvd else 0.0

    @property
    def ok(self) -> bool:
        if not self.modern:
            return True
        if abs(self.delta) <= MAX_YEAR_DRIFT_ABS:
            return True
        # With no NVD baseline the percentage is undefined, and .pct reports 0.0
        # to stay JSON-safe - so it must never be the thing that approves a year.
        if not self.nvd:
            return False
        return abs(self.pct) <= MAX_YEAR_DRIFT_PCT


def reconcile_yearly_sources(
    nvd_years: dict[int, int],
    v5_years: dict[int, int],
) -> list[YearDrift]:
    """Compare per-year CVE counts from the NVD and V5 pipelines.

    Returns one YearDrift per year present in either source, oldest first.
    Callers decide what to do with the ones whose .ok is False.
    """
    drifts: list[YearDrift] = []
    for year in sorted({*nvd_years, *v5_years}):
        drifts.append(
            YearDrift(
                year=year,
                nvd=nvd_years.get(year, 0),
                v5=v5_years.get(year, 0),
                modern=year >= MODERN_YEAR_FLOOR,
            )
        )
    return drifts


def reconcile_cna_vs_year_totals(
    repo_total: int,
    cve_all_total: int,
    excluded_pre_1999: int | None = None,
) -> ReconciliationResult:
    """Reconcile the CNA (V5) total against the cve_all (NVD, 1999+) total.

    Subtracts the known pre-1999 offset, then bounds what remains - NVD
    ingestion lag - in both directions. See the module comment above and
    docs/COUNTING.md for where the thresholds come from.
    """
    pre_1999 = PRE_1999_FALLBACK if excluded_pre_1999 is None else excluded_pre_1999
    lag = repo_total - cve_all_total - pre_1999

    if lag < -MAX_NVD_LEAD:
        return ReconciliationResult(
            ok=False,
            lag=lag,
            pre_1999=pre_1999,
            message=(
                f"cve_all ({cve_all_total:,}) leads CNA data by {-lag:,} after the "
                f"{pre_1999:,} pre-1999 offset - NVD should never be ahead of cvelistV5"
            ),
        )

    if lag > MAX_INGESTION_LAG:
        return ReconciliationResult(
            ok=False,
            lag=lag,
            pre_1999=pre_1999,
            message=(
                f"NVD ingestion lag ({lag:,}) exceeds {MAX_INGESTION_LAG:,} - cvelistV5 "
                f"has CVEs the NVD feed has not picked up (CNA {repo_total:,} vs "
                f"cve_all {cve_all_total:,}, pre-1999 offset {pre_1999:,})"
            ),
        )

    return ReconciliationResult(
        ok=True,
        lag=lag,
        pre_1999=pre_1999,
        message=(
            f"CNA total ({repo_total:,}) reconciles with cve_all ({cve_all_total:,}) "
            f"[pre-1999: {pre_1999:,}, NVD lag: {lag:,}]"
        ),
    )


def validate_data_counts(builder: CVESiteBuilder) -> bool:
    """Validate that data counting is consistent across output files.

    See COUNTING.md for detailed documentation of expected behavior.
    """
    import json

    data_dir = builder.data_dir
    errors: list[str] = []
    warnings: list[str] = []

    logger.info("  📊 Checking year file totals...")

    # 1. Sum of year files should equal cve_all.json total
    year_sum = 0
    for year in range(1999, builder.current_year + 1):
        year_file = data_dir / f"cve_{year}.json"
        if year_file.exists():
            with open(year_file) as f:
                data = json.load(f)
            year_sum += data.get("total_cves", 0)

    cve_all_file = data_dir / "cve_all.json"
    if cve_all_file.exists():
        with open(cve_all_file) as f:
            cve_all = json.load(f)
        cve_all_total = cve_all.get("total_cves", 0)

        if year_sum != cve_all_total:
            errors.append(f"Year files sum ({year_sum:,}) != cve_all.json total ({cve_all_total:,})")
        else:
            logger.info(f"    ✅ Year files sum matches cve_all.json: {year_sum:,}")
    else:
        errors.append("cve_all.json not found")

    # 2. CNA analysis should have repository_stats.total_cves matching CNA list sum
    logger.info("  🏢 Checking CNA analysis totals...")
    cna_file = data_dir / "cna_analysis.json"
    if cna_file.exists():
        with open(cna_file) as f:
            cna_data = json.load(f)

        repo_total = cna_data.get("repository_stats", {}).get("total_cves", 0)
        cna_list = cna_data.get("cna_list", [])
        cna_sum = sum(cna.get("count", 0) for cna in cna_list)

        if repo_total != cna_sum:
            errors.append(f"CNA repo_stats ({repo_total:,}) != sum of CNA counts ({cna_sum:,})")
        else:
            logger.info(f"    ✅ CNA counts consistent: {cna_sum:,}")

        # Both sides exclude REJECTED, so the remaining gap is the pre-1999
        # offset plus NVD ingestion lag. Subtract the former, bound the latter.
        if cve_all_file.exists():
            excluded_pre_1999 = cve_all.get("excluded_pre_1999")
            if excluded_pre_1999 is None:
                warnings.append(
                    f"cve_all.json has no excluded_pre_1999 field; reconciling against the "
                    f"{PRE_1999_FALLBACK:,} fallback. Rebuild to measure it."
                )

            reconciliation = reconcile_cna_vs_year_totals(repo_total, cve_all_total, excluded_pre_1999)
            if reconciliation.ok:
                logger.info(f"    ✅ {reconciliation.message}")
            else:
                errors.append(reconciliation.message)
    else:
        warnings.append("cna_analysis.json not found")

    # 2b. Per-year agreement between the NVD-sourced and V5-sourced counts
    logger.info("  🔍 Checking per-year agreement between sources...")
    recon_file = data_dir / "source_reconciliation.json"
    if recon_file.exists():
        with open(recon_file, encoding="utf-8") as f:
            recon = json.load(f)
        flagged = recon.get("flagged_years", [])
        if flagged:
            detail = ", ".join(
                f"{y['year']} (NVD {y['nvd']:,} vs V5 {y['v5']:,}, {y['delta']:+,})"
                for y in recon.get("years", [])
                if y["year"] in flagged
            )
            warnings.append(f"Sources disagree beyond threshold for: {detail}")
        else:
            worst = max(
                (y for y in recon.get("years", []) if y["modern"]),
                key=lambda y: abs(y["delta"]),
                default=None,
            )
            if worst:
                logger.info(
                    f"    ✅ Modern years agree within threshold (largest gap {worst['year']}: {worst['delta']:+,})"
                )

    # 3. Yearly trend in cve_all.json should match year files
    logger.info("  📈 Checking yearly trend consistency...")
    if cve_all_file.exists():
        yearly_trend = cve_all.get("yearly_trend", [])
        trend_sum = sum(y.get("count", 0) for y in yearly_trend)
        if trend_sum != cve_all_total:
            errors.append(f"yearly_trend sum ({trend_sum:,}) != total_cves ({cve_all_total:,})")
        else:
            logger.info(f"    ✅ Yearly trend sum matches total: {trend_sum:,}")

    # Report results
    if errors:
        logger.error("\n  ❌ Validation errors:")
        for error in errors:
            logger.error(f"     - {error}")

    if warnings:
        logger.warning("\n  ⚠️  Validation warnings:")
        for warning in warnings:
            logger.warning(f"     - {warning}")

    return len(errors) == 0


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Growth Analysis Rebuild Script

Regenerates web/data/growth_analysis.json from the year files already in
web/data (run a full build first if they are missing).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts.utils import load_all_year_data, print_header, setup_paths
from yearly_analysis import YearlyAnalyzer


# Logging setup
try:
    from data.logging_config import get_logger
except ImportError:  # pragma: no cover - depends on how the module is imported
    from logging_config import get_logger  # type: ignore[no-redef]

logger = get_logger(__name__)


def main() -> bool:
    """Rebuild growth analysis from existing year files."""
    print_header("Growth Analysis Rebuild", "🚀")

    project_root, cache_dir, data_dir = setup_paths()
    all_year_data = load_all_year_data(data_dir)
    if not all_year_data:
        logger.error(f"No cve_YYYY.json files in {data_dir}; run 'python build.py' first")
        return False

    try:
        analyzer = YearlyAnalyzer(project_root, cache_dir, data_dir)
        growth = analyzer.generate_growth_analysis(all_year_data)
    except (OSError, json.JSONDecodeError, KeyError) as e:
        logger.error(f"Growth analysis failed: {e}")
        return False

    current = growth.get("current_year_ytd") or {}
    logger.info(f"Average annual growth: {growth.get('avg_annual_growth')}%")
    if current:
        logger.info(
            f"{current['year']} through {current.get('ytd_through')}: "
            f"{current.get('ytd_vs_prev_ytd')}% vs the same span last year"
        )
    logger.info(f"Wrote {data_dir / 'growth_analysis.json'}")
    return True


if __name__ == "__main__":
    sys.exit(0 if main() else 1)

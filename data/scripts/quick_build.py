#!/usr/bin/env python3
"""
CVE.ICU Quick Template Builder

Re-renders the HTML pages into web/ using whatever is already in web/data.
Uses the real builder's page list and context (asset versioning included), so
a quick build renders exactly what a full build would.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "data"))

from build import CVESiteBuilder  # noqa: E402 - needs the paths above


def main() -> int:
    start = time.perf_counter()
    builder = CVESiteBuilder(quiet=False)
    try:
        builder.generate_html_pages()
    except RuntimeError as e:
        print(f"❌ {e}")
        return 1
    print(f"⚡ Templates rendered into {builder.web_dir} in {time.perf_counter() - start:.1f}s (data unchanged)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

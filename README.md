# CVE.ICU

> **How many CVEs, and from where.** Counts, trends and breakdowns for every published CVE since 1999.

CVE.ICU is a static site rebuilt from fresh data every hour. A Python pipeline downloads the NVD feed, the CVE Program's cvelistV5 repository, FIRST EPSS scores and the CISA KEV catalog, analyses them, and renders a set of plain HTML pages with inline SVG charts. There is no server and no third-party JavaScript.

**Live site:** [https://cve.icu](https://cve.icu)

[![Build and Deploy](https://github.com/RogoLabs/cve.icu/actions/workflows/deploy.yml/badge.svg)](https://github.com/RogoLabs/cve.icu/actions/workflows/deploy.yml)
[![Tests](https://github.com/RogoLabs/cve.icu/actions/workflows/ci.yml/badge.svg)](https://github.com/RogoLabs/cve.icu/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## What is on the site

| Page | What it shows |
|------|---------------|
| `index.html` | This year so far: total, pace, daily average, growth against the same span last year |
| `years.html` | Every year since 1999, by month, severity, weakness and publisher |
| `growth.html` | Year-over-year change, with the partial year compared fairly |
| `calendar.html` | One square per day, with the busiest days |
| `cna-hub.html`, `cna.html` | Who publishes CVEs (CVE Numbering Authorities) |
| `cvss.html` | Severity score distributions, CVSS v2 to v4.0 |
| `cwe.html` | Weakness types |
| `cpe.html` | Affected vendors and products |
| `scoring.html`, `epss.html`, `kev.html` | Exploit prediction, known exploitation, and the CVSS x EPSS risk matrix |
| `data-quality.html` | Where the two upstream sources disagree, and by how much |
| `about.html` | Sources and methodology |

Every chart can be exported as PNG, CSV or JSON.

## How the numbers are kept honest

The site counts one population everywhere: CVE- identifiers, not rejected, published from 1999 to today. The NVD feed is parsed once per build and every analysis reads that same record set, so no page can count a different set of CVEs from the yearly totals. See [docs/COUNTING.md](docs/COUNTING.md).

Before anything is published, the build refuses to continue (in CI) when:

- the upstream producer reports a degraded run, or its snapshot shrinks against the last one accepted;
- the NVD snapshot is more than 24 hours old, or the cvelistV5 checkout is more than 48 hours old;
- the CISA KEV catalog was released more than 14 days ago, or the EPSS scores more than 3 days ago (judged by the dates inside the files, not file times);
- any completed year comes back with zero CVEs;
- the site-wide total, or any completed year, drops more than 10 CVEs below what is live.

The current year is always partial, so growth for it is measured through the last complete UTC day against the same span of the previous year.

## Quick start

Requires Python 3.12 or later and Git.

```bash
git clone https://github.com/RogoLabs/cve.icu.git
cd cve.icu
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python build.py --refresh-data
```

The first build downloads about 1.8 GB of NVD data and clones cvelistV5. Then serve the output:

```bash
make serve
```

### Build commands

| Command | Does |
|---------|------|
| `python build.py` | Build the site from the cached data |
| `python build.py --refresh-data` | Download fresh data first |
| `python build.py --validate` | Check counting consistency after the build |
| `python build.py --strict` | Make the data guards fatal locally, as they are in CI |
| `python build.py refresh` | Download data without building |
| `python build.py validate` | Validate an existing build |
| `python build.py info` | Show paths and settings |
| `make quick` | Re-render templates only, using the data already in `web/data` |

## Development

```bash
make test        # pytest
make lint        # ruff check and ruff format --check
make typecheck   # mypy
```

Downloaded data lives in `data/cache/` and is never committed: a checkout gives files fresh modification times, which made old snapshots look current.

`web/data` is committed as a snapshot so the invariant tests in `tests/test_number_invariants.py` have real data to check. Deploys build fresh data and never commit it back.

## Project layout

```
build.py                   Build orchestrator and data guards
data/
  download_cve_data.py     Downloads and verifies the NVD snapshot
  nvd_stream.py            Streams the feed; holds the fields analyses read, compressed
  cve_years.py             Reads the feed once; per-year data and the shared record set
  record_source.py         The record population every analysis reads
  *_analysis.py            Calendar, CNA, CPE, CVSS, CWE, growth and scoring analyses
  cve_v5_processor.py      Publisher attribution from cvelistV5
  scripts/                 Standalone rebuild scripts for single analyses
templates/                 Jinja2 page templates
web/static/                CSS, the shared JavaScript runtime, images
tests/                     pytest suite
docs/                      Architecture, schemas and counting methodology
```

## Data sources

| Source | Used for | Refreshed |
|--------|----------|-----------|
| [NVD](https://nvd.nist.gov/), mirrored by [nvd-scrapper](https://github.com/jgamblin/nvd-scrapper) | Counts, dates, CVSS, CWE, CPE | Hourly |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Publisher (CNA) attribution | Every few minutes |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit prediction scores | Daily |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploited vulnerabilities | As published |

## Deployment

GitHub Actions builds and deploys to GitHub Pages:

- when nvd-scrapper publishes a new snapshot (a `repository_dispatch` of type `nvd-published`);
- hourly at :25 UTC as a backup;
- on every push to `main`.

## Contributing

1. Create a branch.
2. Run `make test lint typecheck`.
3. Open a pull request.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Acknowledgments

- [NIST NVD](https://nvd.nist.gov/) for vulnerability data
- [CVE Program](https://www.cve.org/) for CVE records and publisher data
- [FIRST](https://www.first.org/) for EPSS
- [CISA](https://www.cisa.gov/) for the KEV catalog

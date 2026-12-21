"""cvelistV5 checkout: updates must really move to upstream, and staleness must be caught."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from cve_v5_processor import CVEV5Processor

from build import CVESiteBuilder


pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def upstream(tmp_path):
    repo = tmp_path / "upstream"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.txt").write_text("1")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "one")
    return repo


def test_update_moves_shallow_checkout_to_new_tip(tmp_path, upstream):
    cache = tmp_path / "cache"
    cache.mkdir()
    subprocess.run(
        ["git", "clone", "-q", "--depth=1", f"file://{upstream}", str(cache / "cvelistV5")],
        check=True,
        capture_output=True,
    )

    (upstream / "a.txt").write_text("2")
    git(upstream, "commit", "-q", "-am", "two")

    proc = CVEV5Processor(tmp_path, cache, tmp_path, quiet=True)
    assert proc.clone_or_update_cve_v5_repo()
    assert (cache / "cvelistV5" / "a.txt").read_text() == "2"
    assert proc.head_commit_time() is not None


def test_failed_fetch_keeps_checkout(tmp_path, upstream):
    cache = tmp_path / "cache"
    cache.mkdir()
    subprocess.run(
        ["git", "clone", "-q", "--depth=1", f"file://{upstream}", str(cache / "cvelistV5")],
        check=True,
        capture_output=True,
    )
    shutil.rmtree(upstream)  # origin unreachable

    proc = CVEV5Processor(tmp_path, cache, tmp_path, quiet=True)
    assert proc.clone_or_update_cve_v5_repo()
    assert (cache / "cvelistV5" / "a.txt").read_text() == "1"


class TestV5Guard:
    @pytest.fixture
    def builder(self, tmp_path):
        b = CVESiteBuilder(quiet=True)
        b._set_output_dirs(tmp_path)
        b.strict_data_guards = True
        return b

    def write_stats(self, builder, when):
        (builder.data_dir).mkdir(parents=True, exist_ok=True)
        payload = {"repository_stats": {"head_commit_time": when.isoformat()}}
        (builder.data_dir / "cna_analysis.json").write_text(json.dumps(payload))

    def test_fresh_checkout_passes(self, builder):
        self.write_stats(builder, datetime.now(UTC) - timedelta(hours=1))
        builder.verify_v5_freshness()

    def test_stale_checkout_fails_in_ci(self, builder):
        self.write_stats(builder, datetime.now(UTC) - timedelta(days=5))
        with pytest.raises(RuntimeError, match="cvelistV5"):
            builder.verify_v5_freshness()

    def test_missing_stats_does_not_fail(self, builder):
        builder.verify_v5_freshness()


class TestThreatFeedGuard:
    @pytest.fixture
    def builder(self, tmp_path):
        b = CVESiteBuilder(quiet=True)
        b.cache_dir = tmp_path
        b.strict_data_guards = True
        return b

    def write_feeds(self, cache, kev_when, epss_when):
        import gzip

        (cache / "known_exploited_vulnerabilities.json").write_text(
            json.dumps({"dateReleased": kev_when.strftime("%Y-%m-%dT%H:%M:%S.0000Z"), "vulnerabilities": []})
        )
        with gzip.open(cache / "epss_scores-current.csv.gz", "wt") as f:
            f.write(f"#model_version:v2025.03.14,score_date:{epss_when.strftime('%Y-%m-%dT%H:%M:%SZ')}\n")
            f.write("cve,epss,percentile\n")

    def test_fresh_feeds_pass(self, builder, tmp_path):
        now = datetime.now(UTC)
        self.write_feeds(tmp_path, now - timedelta(days=2), now - timedelta(hours=10))
        builder.verify_threat_feed_freshness()
        assert all(builder.threat_feed_dates().values())

    def test_stale_kev_fails(self, builder, tmp_path):
        """A January catalog in a December build: what the committed cache caused."""
        now = datetime.now(UTC)
        self.write_feeds(tmp_path, now - timedelta(days=300), now)
        with pytest.raises(RuntimeError, match="KEV"):
            builder.verify_threat_feed_freshness()

    def test_stale_epss_fails(self, builder, tmp_path):
        now = datetime.now(UTC)
        self.write_feeds(tmp_path, now, now - timedelta(days=10))
        with pytest.raises(RuntimeError, match="EPSS"):
            builder.verify_threat_feed_freshness()

    def test_missing_feeds_warn_only(self, builder):
        builder.verify_threat_feed_freshness()

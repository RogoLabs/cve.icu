"""Tests for the data refresh path.

A refresh that downloads nothing must never report success. Before the
sequential fallback existed, a missing httpx made `build.py refresh --force`
print a success message and exit 0 in about a second, having fetched nothing.
"""

from __future__ import annotations

import hashlib
import json
import time
from unittest.mock import MagicMock, patch

import httpx
import pytest
from download_cve_data import CVEDataDownloader

from build import CVESiteBuilder
from tests.fakes import FakeHttpClient


@pytest.fixture
def builder(tmp_path):
    b = CVESiteBuilder(quiet=True)
    b.cache_dir = tmp_path
    return b


class TestAsyncUnavailableFallback:
    def test_missing_httpx_falls_back_instead_of_claiming_success(self, builder):
        """The regression this file exists for."""
        with (
            patch.object(CVESiteBuilder, "verify_source_manifest", return_value=None),
            patch("build.AsyncCVEDownloader", side_effect=ImportError("httpx is required")),
            patch.object(CVESiteBuilder, "refresh_data_sync", return_value=True) as fallback,
        ):
            assert builder.refresh_data(force=True) is True
            fallback.assert_called_once()
            assert fallback.call_args.kwargs["force"] is True

    def test_fallback_failure_is_reported(self, builder):
        with (
            patch.object(CVESiteBuilder, "verify_source_manifest", return_value=None),
            patch("build.AsyncCVEDownloader", side_effect=ImportError("httpx is required")),
            patch.object(CVESiteBuilder, "refresh_data_sync", return_value=False),
        ):
            assert builder.refresh_data(force=True) is False


class TestRefreshDataSync:
    def _downloader(self, resolves_to=...):
        d = MagicMock()
        d.download_epss_data.return_value = "epss.gz"
        d.download_kev_data.return_value = "kev.json"

        # The real download_data records which snapshot the bytes turned out to
        # be, which is a newer one when it raced a publish. refresh_data_sync
        # persists that, not the manifest it asked for.
        def record(force=False, manifest=None):
            d.accepted_manifest = manifest if resolves_to is ... else resolves_to

        d.download_data.side_effect = record
        d.accepted_manifest = None
        return d

    def test_downloads_every_source(self, builder):
        d = self._downloader()
        with patch("download_cve_data.CVEDataDownloader", return_value=d):
            assert builder.refresh_data_sync(force=True) is True

        d.download_data.assert_called_once()
        d.download_cna_mapping_files.assert_called_once()
        d.download_epss_data.assert_called_once_with(force=True)
        d.parse_epss_csv.assert_called_once()
        d.download_kev_data.assert_called_once_with(force=True)
        d.parse_kev_json.assert_called_once()

    def test_passes_manifest_through_for_verification(self, builder):
        d = self._downloader()
        manifest = {"cve_count": 1, "last_run_iso": "x"}
        with patch("download_cve_data.CVEDataDownloader", return_value=d):
            builder.refresh_data_sync(force=False, manifest=manifest)

        assert d.download_data.call_args.kwargs["manifest"] == manifest
        d.persist_accepted_manifest.assert_called_once_with(manifest)

    def test_persists_the_snapshot_actually_downloaded(self, builder):
        """A publish landing mid-download must not be recorded as the old one."""
        raced = {"cve_count": 2, "last_run_iso": "y"}
        d = self._downloader(resolves_to=raced)
        with patch("download_cve_data.CVEDataDownloader", return_value=d):
            builder.refresh_data_sync(force=False, manifest={"cve_count": 1, "last_run_iso": "x"})

        d.persist_accepted_manifest.assert_called_once_with(raced)

    def test_manifest_not_persisted_when_absent(self, builder):
        d = self._downloader()
        with patch("download_cve_data.CVEDataDownloader", return_value=d):
            builder.refresh_data_sync(force=False, manifest=None)
        d.persist_accepted_manifest.assert_not_called()

    def test_download_failure_returns_false(self, builder):
        """A failed download must not be reported as a successful refresh."""
        d = self._downloader()
        d.download_data.side_effect = OSError("Truncated download")
        with patch("download_cve_data.CVEDataDownloader", return_value=d):
            assert builder.refresh_data_sync(force=True) is False

    def test_skips_parsing_when_supplemental_download_fails(self, builder):
        """EPSS and KEV are non-critical, but a failed fetch must not be parsed."""
        d = self._downloader()
        d.download_epss_data.return_value = None
        with patch("download_cve_data.CVEDataDownloader", return_value=d):
            assert builder.refresh_data_sync(force=True) is True
        d.parse_epss_csv.assert_not_called()
        d.parse_kev_json.assert_called_once()


NVD_URL = "https://nvd.handsonhacking.org/nvd.json"
MANIFEST_URL = "https://nvd.handsonhacking.org/metadata.json"
BODY = b'[{"cve": {"id": "CVE-2026-0001"}}]'


@pytest.fixture
def us_central(monkeypatch):
    """Run in a time zone behind UTC, where a local timestamp reads as hours old."""
    monkeypatch.setenv("TZ", "America/Chicago")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def manifest_for(body: bytes, run: str = "2026-12-24T17:00:00+00:00") -> dict:
    return {
        "last_run_iso": run,
        "cve_count": 1,
        "completeness_ratio": 1.0,
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }


class TestAsyncRefresh:
    """The parallel refresh, with every source faked at the HTTP layer."""

    def refresh(self, builder, manifest, body=BODY, latest_manifest=None):
        client = FakeHttpClient()
        client.add_response(NVD_URL, content=body)
        client.add_response(MANIFEST_URL, json_data=latest_manifest or manifest)
        real_client = httpx.AsyncClient
        others = httpx.MockTransport(lambda _request: httpx.Response(200, content=b"{}"))
        with (
            patch.object(CVESiteBuilder, "verify_source_manifest", return_value=manifest),
            patch("download_cve_data.RequestsHttpClient", return_value=client),
            patch("data.async_downloader.httpx.AsyncClient", lambda **_kw: real_client(transport=others)),
        ):
            return builder.refresh_data(force=True)

    def test_the_build_reuses_a_refreshed_feed(self, builder, us_central):
        assert self.refresh(builder, manifest_for(BODY)) is True

        assert CVEDataDownloader(cache_dir=builder.cache_dir, quiet=True).is_cache_valid()

    def test_records_when_the_feed_was_produced(self, builder):
        manifest = manifest_for(BODY)
        assert self.refresh(builder, manifest) is True

        assert builder.source_provenance()["source_last_run"] == manifest["last_run_iso"]
        assert json.loads((builder.cache_dir / "source_manifest.json").read_text()) == manifest

    def test_rejects_a_feed_that_does_not_match_the_manifest(self, builder):
        assert self.refresh(builder, manifest_for(b"something else")) is False

        assert not (builder.cache_dir / "nvd.json").exists()
        assert not (builder.cache_dir / "source_manifest.json").exists()

    def test_records_the_newer_manifest_when_a_publish_lands_mid_download(self, builder):
        newer = manifest_for(BODY, run="2026-12-24T18:00:00+00:00")
        assert self.refresh(builder, manifest_for(b"older feed"), latest_manifest=newer) is True

        assert json.loads((builder.cache_dir / "source_manifest.json").read_text()) == newer

"""Read the NVD feed one record at a time, keeping only what the site counts.

nvd.json is a single JSON array, about 2 GB on one line. Loading it whole
built every record in memory at once (a 7.7 GB peak) when the analyses read
only a handful of fields. ``stream_records`` parses one record at a time from
a fixed-size buffer, and ``slim_record`` drops everything no analysis reads
(descriptions in every language, reference URLs, CPE version ranges, vectors)
while keeping the record's shape, so code that reads records is unchanged.
``PackedRecords`` then holds the slim records compressed between passes.

If an analysis starts reading a new field, add it here: a field slim_record
drops reads as missing, never as an error. tests/test_nvd_stream.py pins the
fields kept.
"""

from __future__ import annotations

import json
import pickle
import zlib
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any


# Fields under record["cve"] kept as they are.
CVE_FIELDS_KEPT = frozenset(
    {
        "id",
        "sourceIdentifier",
        "published",
        "publishedDate",
        "publishDate",
        "lastModified",
        "vulnStatus",
        "cveTags",
        "weaknesses",
        # Legacy and V5-style attribution, read by extract_vendor_info.
        "assigner",
        "assignerShortName",
        "cnaContainer",
        "CVE_data_meta",
    }
)

# Fields of one CVSS metric entry, and of its cvssData, that are read.
METRIC_FIELDS_KEPT = ("source", "type", "baseSeverity")
CVSS_DATA_FIELDS_KEPT = ("version", "baseScore", "baseSeverity")

_WHITESPACE_AND_COMMA = frozenset(" \t\r\n,")


def stream_records(path: Path | str, chunk_size: int = 8 << 20) -> Iterator[dict[str, Any]]:
    """Yield each element of a top-level JSON array without loading the file.

    Memory is bounded by ``chunk_size`` plus the largest single record.

    Raises:
        ValueError: the file is not a JSON array, or ends mid-record.
    """
    decoder = json.JSONDecoder()
    with open(path, encoding="utf-8") as f:
        buf = f.read(chunk_size)
        start = buf.lstrip()
        if not start.startswith("["):
            raise ValueError(f"{path} is not a JSON array")
        pos = len(buf) - len(start) + 1
        at_eof = False
        while True:
            while pos < len(buf) and buf[pos] in _WHITESPACE_AND_COMMA:
                pos += 1
            if pos < len(buf) and buf[pos] == "]":
                return
            if pos >= len(buf) and at_eof:
                raise ValueError(f"{path} ended before the closing ']'")
            try:
                record, end = decoder.raw_decode(buf, pos)
            except json.JSONDecodeError as e:
                # Usually a record cut by the chunk boundary: read more and retry.
                if at_eof:
                    raise ValueError(f"{path}: invalid JSON at offset {e.pos}: {e.msg}") from e
                more = f.read(chunk_size)
                at_eof = not more
                buf = buf[pos:] + more
                pos = 0
                continue
            yield record
            pos = end


def _slim_metric(entry: dict[str, Any]) -> dict[str, Any]:
    item = {k: entry[k] for k in METRIC_FIELDS_KEPT if k in entry}
    data = entry.get("cvssData")
    if isinstance(data, dict):
        item["cvssData"] = {k: data[k] for k in CVSS_DATA_FIELDS_KEPT if k in data}
    return item


def _slim_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    return {
        key: [_slim_metric(e) for e in entries if isinstance(e, dict)]
        for key, entries in metrics.items()
        if isinstance(entries, list)
    }


def _slim_configurations(configurations: list[Any]) -> list[dict[str, Any]]:
    """Keep each CPE match's criteria string and vulnerable flag."""
    return [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "criteria": match.get("criteria") or match.get("cpe23Uri") or "",
                            "vulnerable": match.get("vulnerable", False),
                        }
                        for match in node.get("cpeMatch", []) or []
                        if isinstance(match, dict)
                    ]
                }
                for node in config.get("nodes", []) or []
                if isinstance(node, dict)
            ]
        }
        for config in configurations
        if isinstance(config, dict)
    ]


def _slim_weaknesses(weaknesses: list[Any]) -> list[dict[str, Any]]:
    """Keep each weakness's English CWE values; source and type are not read."""
    slim = []
    for weakness in weaknesses:
        if not isinstance(weakness, dict):
            continue
        english = [
            {"lang": "en", "value": d.get("value")}
            for d in weakness.get("description", []) or []
            if isinstance(d, dict) and d.get("lang") == "en"
        ]
        if english:
            slim.append({"description": english})
    return slim


def slim_record(record: dict[str, Any]) -> dict[str, Any]:
    """The record with only the fields the analyses read, in the same shape."""
    cve = record.get("cve")
    if not isinstance(cve, dict):
        return record
    slim_cve = {k: v for k, v in cve.items() if k in CVE_FIELDS_KEPT}
    if isinstance(cve.get("weaknesses"), list):
        slim_cve["weaknesses"] = _slim_weaknesses(cve["weaknesses"])
    if isinstance(cve.get("metrics"), dict):
        slim_cve["metrics"] = _slim_metrics(cve["metrics"])
    if isinstance(cve.get("configurations"), list):
        slim_cve["configurations"] = _slim_configurations(cve["configurations"])
    if isinstance(cve.get("references"), list):
        # Only reference tags are counted; URLs are most of a reference's size.
        slim_cve["references"] = [
            {"tags": ref["tags"]}
            for ref in cve["references"]
            if isinstance(ref, dict) and isinstance(ref.get("tags"), list) and ref["tags"]
        ]
    slimmed = {k: v for k, v in record.items() if k != "cve"}
    slimmed["cve"] = slim_cve
    return slimmed


class PackedRecords:
    """An append-only sequence of (record, publication date), held compressed.

    As Python objects the slimmed feed takes about 1.3 GB; as compressed batches
    it takes about 40 MB. Iterating unpacks one batch at a time, so an analysis
    holds a few hundred records however many it reads. A pass over every record
    costs about a second, and a build makes only a handful of passes.

    Each pass yields fresh copies: changing a record does not change the store.
    """

    BATCH_SIZE = 500

    def __init__(self) -> None:
        self._batches: list[bytes] = []
        self._pending: list[tuple[dict[str, Any], datetime]] = []
        self._count = 0

    def append(self, row: tuple[dict[str, Any], datetime]) -> None:
        self._pending.append(row)
        self._count += 1
        if len(self._pending) >= self.BATCH_SIZE:
            self.flush()

    def flush(self) -> None:
        """Compress the rows not yet packed. Reading works with or without it."""
        if self._pending:
            self._batches.append(zlib.compress(pickle.dumps(self._pending, pickle.HIGHEST_PROTOCOL), 1))
            self._pending = []

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[tuple[dict[str, Any], datetime]]:
        for batch in self._batches:
            # Only ever bytes this process pickled itself, never downloaded data.
            yield from pickle.loads(zlib.decompress(batch))
        yield from self._pending

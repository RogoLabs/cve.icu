"""Read the NVD feed one record at a time, keeping only what the site counts.

nvd.json is a single JSON array, about 2 GB on one line. Loading it whole
built every record in memory at once (a 7.7 GB peak) when the analyses read
only a handful of fields. ``stream_records`` parses one record at a time from
a fixed-size buffer, and ``slim_record`` drops everything no analysis reads
(descriptions in every language, reference URLs, CPE version ranges, vectors)
while keeping the record's shape, so code that reads records is unchanged.

If an analysis starts reading a new field, add it here: a field slim_record
drops reads as missing, never as an error. tests/test_nvd_stream.py pins the
fields kept.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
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


def _intern(value: Any) -> Any:
    """One shared copy of a repeated string. The JSON parser makes a new string
    for every occurrence, and values like "HIGH", "Primary" or a CPE string
    recur hundreds of thousands of times."""
    return sys.intern(value) if isinstance(value, str) else value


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


# Identical pieces of records are built once and shared. A CPE match, a CVSS
# entry or a set of reference tags recurs across thousands of CVEs, and the
# parser builds a fresh dict for each copy. Records are read-only after
# loading, so sharing is invisible to the analyses (nothing may mutate them).
_SHARED: dict[tuple[Any, ...], Any] = {}


def _shared(key: tuple[Any, ...], build: Any) -> Any:
    found = _SHARED.get(key)
    if found is None:
        found = _SHARED[key] = build()
    return found


def clear_shared() -> None:
    """Drop the shared pieces (they stay alive while any record uses them)."""
    _SHARED.clear()


def _slim_metric(entry: dict[str, Any]) -> dict[str, Any]:
    data = entry.get("cvssData")
    shared_data = None
    if isinstance(data, dict):
        values = tuple(_intern(data.get(k)) for k in CVSS_DATA_FIELDS_KEPT)
        shared_data = _shared(
            ("cvssData", values),
            lambda: {k: v for k, v in zip(CVSS_DATA_FIELDS_KEPT, values, strict=True) if k in data},
        )
    values = tuple(_intern(entry.get(k)) for k in METRIC_FIELDS_KEPT)

    def build() -> dict[str, Any]:
        item = {k: v for k, v in zip(METRIC_FIELDS_KEPT, values, strict=True) if k in entry}
        if shared_data is not None:
            item["cvssData"] = shared_data
        return item

    return _shared(("metric", values, id(shared_data), shared_data is None), build)  # type: ignore[no-any-return]


def _slim_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    return {
        key: [_slim_metric(e) for e in entries if isinstance(e, dict)]
        for key, entries in metrics.items()
        if isinstance(entries, list)
    }


def _slim_configurations(configurations: list[Any]) -> list[dict[str, Any]]:
    """Keep each CPE match's criteria string and vulnerable flag."""
    slim = []
    for config in configurations:
        if not isinstance(config, dict):
            continue
        nodes = []
        for node in config.get("nodes", []) or []:
            if not isinstance(node, dict):
                continue
            matches = []
            for match in node.get("cpeMatch", []) or []:
                if not isinstance(match, dict):
                    continue
                criteria = _intern(match.get("criteria") or match.get("cpe23Uri") or "")
                vulnerable = match.get("vulnerable", False)
                matches.append(
                    _shared(
                        ("cpe", criteria, vulnerable), lambda c=criteria, v=vulnerable: {"criteria": c, "vulnerable": v}
                    )
                )
            nodes.append(_shared(("node", *map(id, matches)), lambda m=matches: {"cpeMatch": m}))
        slim.append(_shared(("config", *map(id, nodes)), lambda n=nodes: {"nodes": n}))
    return slim


def _slim_weaknesses(weaknesses: list[Any]) -> list[dict[str, Any]]:
    """Keep each weakness's English CWE values; source and type are not read."""
    slim = []
    for weakness in weaknesses:
        if not isinstance(weakness, dict):
            continue
        values = tuple(
            _intern(d.get("value"))
            for d in weakness.get("description", []) or []
            if isinstance(d, dict) and d.get("lang") == "en"
        )
        if values:
            slim.append(
                _shared(
                    ("weakness", values),
                    lambda vs=values: {"description": [{"lang": "en", "value": v} for v in vs]},
                )
            )
    return slim


def _slim_reference(tags: list[Any]) -> dict[str, Any]:
    key = tuple(_intern(t) for t in tags)
    return _shared(("ref", key), lambda: {"tags": list(key)})  # type: ignore[no-any-return]


def slim_record(record: dict[str, Any]) -> dict[str, Any]:
    """The record with only the fields the analyses read, in the same shape."""
    cve = record.get("cve")
    if not isinstance(cve, dict):
        return record
    slim_cve = {k: v for k, v in cve.items() if k in CVE_FIELDS_KEPT and k != "weaknesses"}
    for key in ("sourceIdentifier", "vulnStatus", "assigner", "assignerShortName"):
        if key in slim_cve:
            slim_cve[key] = _intern(slim_cve[key])
    if isinstance(cve.get("cveTags"), list):
        slim_cve["cveTags"] = [_intern(t) if isinstance(t, str) else t for t in cve["cveTags"]]
    if isinstance(cve.get("weaknesses"), list):
        slim_cve["weaknesses"] = _slim_weaknesses(cve["weaknesses"])
    if isinstance(cve.get("metrics"), dict):
        slim_cve["metrics"] = _slim_metrics(cve["metrics"])
    if isinstance(cve.get("configurations"), list):
        slim_cve["configurations"] = _slim_configurations(cve["configurations"])
    if isinstance(cve.get("references"), list):
        # Only reference tags are counted; URLs are most of a reference's size.
        slim_cve["references"] = [
            _slim_reference(ref["tags"])
            for ref in cve["references"]
            if isinstance(ref, dict) and isinstance(ref.get("tags"), list) and ref["tags"]
        ]
    slimmed = {k: v for k, v in record.items() if k != "cve"}
    slimmed["cve"] = slim_cve
    return slimmed

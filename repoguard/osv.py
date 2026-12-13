"""Minimal client for the OSV.dev vulnerability database (https://osv.dev).

Uses only the standard library. The transport is injectable so tests never hit
the network.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from . import __version__

API = "https://api.osv.dev/v1"
BATCH_SIZE = 1000  # OSV querybatch limit

Transport = Callable[[str, str, dict | None], dict]


def urllib_transport(method: str, url: str, body: dict | None, timeout: float = 30) -> dict:
    if not url.startswith("https://"):
        raise ValueError("refusing non-HTTPS URL")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(  # noqa: S310 - scheme checked above
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "User-Agent": f"repoguard/{__version__}"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return json.load(response)


class OSVClient:
    def __init__(self, transport: Transport | None = None, workers: int = 8):
        self._transport = transport or urllib_transport
        self._workers = workers
        self._vulns: dict[str, dict] = {}

    def query(self, packages: Sequence[tuple[str, str, str]]) -> list[list[str]]:
        """For each (ecosystem, name, version), return the IDs of vulnerabilities affecting it."""
        out: list[list[str]] = []
        for start in range(0, len(packages), BATCH_SIZE):
            batch = packages[start : start + BATCH_SIZE]
            body = {
                "queries": [
                    {"package": {"ecosystem": eco, "name": name}, "version": version}
                    for eco, name, version in batch
                ]
            }
            results = self._transport("POST", f"{API}/querybatch", body).get("results", [])
            if len(results) != len(batch):
                raise RuntimeError("OSV returned an unexpected number of results")
            out.extend([v["id"] for v in r.get("vulns", [])] for r in results)
        return out

    def vulns(self, ids: Sequence[str]) -> dict[str, dict]:
        """Fetch full advisories (concurrently, cached)."""
        missing = [i for i in dict.fromkeys(ids) if i not in self._vulns]
        if missing:
            with ThreadPoolExecutor(max_workers=self._workers) as pool:
                for vid, data in zip(missing, pool.map(self._fetch, missing), strict=True):
                    self._vulns[vid] = data
        return {i: self._vulns[i] for i in ids}

    def _fetch(self, vid: str) -> dict:
        return self._transport("GET", f"{API}/vulns/{quote(vid, safe='')}", None)

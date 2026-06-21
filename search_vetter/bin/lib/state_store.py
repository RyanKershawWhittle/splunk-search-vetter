"""KV Store wrapper for the `vetting_state` collection.

The collection is defined in default/collections.conf. We use REST directly
rather than splunklib's wrappers to keep dependencies minimal and avoid
subtle Cloud-vs-OnPrem differences.
"""
from __future__ import annotations

import json
import ssl
import time
import urllib.parse
import urllib.request
from typing import Iterator, Optional


COLLECTION = "vetting_state"
APP = "search_vetter"


class StateStore:
    def __init__(self, base_url: str, session_key: str, *, timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.session_key = session_key
        self.timeout = timeout
        self._ssl_ctx = ssl._create_unverified_context()
        self._path = f"/servicesNS/nobody/{APP}/storage/collections/data/{COLLECTION}"

    # -- helpers ------------------------------------------------------------

    def _headers(self, content_type: Optional[str] = None) -> dict:
        h = {"Authorization": f"Splunk {self.session_key}"}
        if content_type:
            h["Content-Type"] = content_type
        return h

    def _request(self, method: str, path: str, *, body: Optional[bytes] = None,
                 content_type: Optional[str] = None, params: Optional[dict] = None,
                 _retries: int = 3, _retry_delay: float = 5.0) -> bytes:
        url = f"{self.base_url}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, method=method, data=body)
        for k, v in self._headers(content_type).items():
            req.add_header(k, v)
        for attempt in range(_retries):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl_ctx) as resp:
                    return resp.read()
            except urllib.request.HTTPError as ex:
                if ex.code == 503 and attempt < _retries - 1:
                    time.sleep(_retry_delay)
                    continue
                raise

    # -- public surface ------------------------------------------------------

    def all(self) -> Iterator[dict]:
        """Yield every row in the collection."""
        raw = self._request("GET", self._path, params={"output_mode": "json"})
        if not raw:
            return iter(())
        # KV Store /data returns a JSON array, not the standard {entry: [...]} envelope.
        rows = json.loads(raw.decode("utf-8"))
        return iter(rows)

    def is_empty(self) -> bool:
        for _ in self.all():
            return False
        return True

    def get(self, key: str) -> Optional[dict]:
        try:
            raw = self._request("GET", f"{self._path}/{urllib.parse.quote(key, safe='')}")
        except urllib.request.HTTPError as ex:
            if ex.code == 404:
                return None
            raise
        return json.loads(raw.decode("utf-8")) if raw else None

    def upsert(self, key: str, row: dict) -> None:
        """Insert or update a row."""
        body = json.dumps({**row, "_key": key}).encode("utf-8")
        existing = self.get(key)
        if existing:
            path = f"{self._path}/{urllib.parse.quote(key, safe='')}"
        else:
            path = self._path
        self._request("POST", path, body=body, content_type="application/json")

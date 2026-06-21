"""Thin Splunk REST client using the session_key splunkd passes to modular inputs.

We deliberately avoid `splunklib` here — only urllib from the stdlib — so this
runs identically inside Splunk's bundled Python and in a plain venv during
unit testing. splunklib is still used in vet_searches.py for the modular
input scheme glue.
"""
from __future__ import annotations

import json
import ssl
import urllib.parse
import urllib.request
from typing import Iterator, Optional


class SplunkRestClient:
    def __init__(self, base_url: str, session_key: str, *, verify_tls: bool = False, timeout: int = 30):
        # base_url for a local splunkd: https://127.0.0.1:8089
        self.base_url = base_url.rstrip("/")
        self.session_key = session_key
        self.timeout = timeout
        if verify_tls:
            self._ssl_ctx = ssl.create_default_context()
        else:
            # Splunkd's mgmt port uses a self-signed cert by default. Verifying
            # is not meaningful for localhost-only calls from inside splunkd.
            self._ssl_ctx = ssl._create_unverified_context()

    # -- core ---------------------------------------------------------------

    def _request(self, method: str, path: str, params: Optional[dict] = None) -> dict:
        url = f"{self.base_url}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, method=method)
        req.add_header("Authorization", f"Splunk {self.session_key}")
        req.add_header("Accept", "application/json")
        with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl_ctx) as resp:
            body = resp.read().decode("utf-8")
        return json.loads(body) if body else {}

    def _paginate(self, path: str, params: Optional[dict] = None, page_size: int = 100) -> Iterator[dict]:
        offset = 0
        params = dict(params or {})
        params.setdefault("output_mode", "json")
        params["count"] = page_size
        while True:
            params["offset"] = offset
            payload = self._request("GET", path, params)
            entries = payload.get("entry", []) or []
            for e in entries:
                yield e
            if len(entries) < page_size:
                return
            offset += page_size

    # -- public surface ------------------------------------------------------

    def list_saved_searches(self) -> Iterator[dict]:
        """All saved searches across users and apps."""
        yield from self._paginate("/servicesNS/-/-/saved/searches")

    def list_dashboards(self) -> Iterator[dict]:
        """All dashboards (Simple XML and Dashboard Studio) across users and apps.

        Filters to UI views that are dashboards (isDashboard=1) so we skip
        search/form/HTML views.
        """
        yield from self._paginate(
            "/servicesNS/-/-/data/ui/views",
            params={"search": "isDashboard=1"},
        )

    def get_password(self, realm: str, username: str) -> Optional[str]:
        """Read a credential from storage/passwords (returns plaintext)."""
        if not username:
            return None
        params = {
            "output_mode": "json",
            "search": f'realm="{realm}" name="{username}"',
        }
        payload = self._request("GET", "/services/storage/passwords", params)
        entries = payload.get("entry", []) or []
        for e in entries:
            content = e.get("content", {}) or {}
            if content.get("realm") == realm and content.get("username") == username:
                return content.get("clear_password")
        return None

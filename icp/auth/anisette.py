"""Anisette client - fetches the "machine validation data" (X-Apple-I-MD / X-Apple-I-MD-M) that
GrandSlam auth requires from an external anisette server run locally."""

import os
import time

import requests

from ..const import DEFAULT_ANISETTE_URL
from ..errors import AppleError


class AnisetteError(AppleError):
    pass


class Anisette:
    # Header keys an anisette server may return; we forward exactly these.
    _KEYS = (
        "X-Apple-I-MD",
        "X-Apple-I-MD-M",
        "X-Apple-I-MD-RINFO",
        "X-Apple-I-MD-LU",
        "X-Apple-I-SRL-NO",
        "X-Mme-Device-Id",
        "X-Apple-I-Client-Time",
        "X-Apple-I-TimeZone",
        "X-Apple-Locale",
    )

    # Reuse one machine-validation fetch for a few seconds: the X-Apple-I-MD
    # must stay stable across the GSA session and the loginDelegates exchange
    # that spends the PET it minted (upstream PR #30).
    _REUSE_SECONDS = 20.0

    def __init__(self, url: str | None = None):
        self.url = (url or os.environ.get("ICP_ANISETTE_URL") or DEFAULT_ANISETTE_URL).rstrip("/")
        self._identity: tuple[str, str] | None = None
        self._cached_headers: tuple[float, dict] | None = None

    def headers(self) -> dict:
        if self._cached_headers is not None:
            fetched_at, cached = self._cached_headers
            if time.monotonic() - fetched_at < self._REUSE_SECONDS:
                return dict(cached)
        try:
            resp = requests.get(self.url, timeout=5)
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as e:
            raise AnisetteError(
                f"Could not reach anisette server at {self.url}: {e}\n"
                "Start one, e.g.: docker run -d -p 6969:6969 "
                "--name anisette ghcr.io/fdkevin0/anisette-server-rs:latest --backend macos\n"
                "or set ICP_ANISETTE_URL to a running instance."
            ) from e

        out = {k: data[k] for k in self._KEYS if k in data}
        if "X-Apple-I-MD" not in out or "X-Apple-I-MD-M" not in out:
            raise AnisetteError(
                f"Anisette server at {self.url} did not return machine data "
                "(X-Apple-I-MD / X-Apple-I-MD-M). Is it a real anisette server?"
            )
        self._cached_headers = (time.monotonic(), dict(out))
        return out

    def identity(self) -> tuple[str, str] | None:
        """(client_info, user_agent) advertised by the anisette server, or None.

        Prefer the server's own identity so the claimed platform matches the
        ADI library that generated the one-time password (Apple compares them
        since Oct 2026). Returns None if the server has no /v3/client_info;
        callers fall back to the built-in constants."""
        if self._identity is not None:
            return self._identity
        try:
            resp = requests.get(f"{self.url}/v3/client_info", timeout=5)
            resp.raise_for_status()
            data = resp.json()
            client_info, user_agent = data["client_info"], data["user_agent"]
            if isinstance(client_info, str) and isinstance(user_agent, str) and client_info and user_agent:
                self._identity = (client_info, user_agent)
        except Exception:
            pass
        return self._identity

    @property
    def platform(self) -> str | None:
        """The platform claim from the server's client_info, e.g.
        '<PC> <Windows;6.2(0,0);9200>' or '<MacBookPro16,2> <Mac OS X;26.7.1;25G241>'.
        None if the server has no usable client_info."""
        identity = self.identity()
        if not identity:
            return None
        platform, marker, _ = identity[0].partition(" <com.apple.")
        return platform or None

#!/usr/bin/env python3
"""
pia-web -- Zero-dependency Python 3 web UI for controlling PIA VPN via piactl.

Requires only Python 3.9+ standard library -- no npm, no pip.

Usage:
    ./pia-web.py                        Start server on 127.0.0.1:8042
    ./pia-web.py --host 0.0.0.0         Listen on all interfaces (use with auth)
    ./pia-web.py --port 9090            Custom port
    ./pia-web.py --piactl /path/piactl  Custom path to piactl binary
    ./pia-web.py --help
"""

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import dataclasses
import hashlib
import hmac
import html
import http.cookies
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Literal
from urllib.parse import parse_qs, urlparse

# ── Constants & Defaults ─────────────────────────────────────────────────────

APP_NAME = "pia-web"
DEFAULT_PIACTL = "piactl"
DEFAULT_PORT = 8042
DEFAULT_HOST = "127.0.0.1"
DEFAULT_COMMAND_TIMEOUT = 10.0
DEFAULT_REQUEST_TIMEOUT = 10.0
DEFAULT_REGIONS_CACHE_TTL = 300.0
MAX_BODY_BYTES = 4096
MAX_CONCURRENT_REQUESTS = 32
STATUS_EXECUTOR_WORKERS = 6

ALLOWED_PROTOCOLS: frozenset[str] = frozenset({"openvpn", "wireguard"})
REGION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

SESSION_COOKIE_NAME = "pia_sid"
FLASH_COOKIE_NAME = "pia_flash"
FLASH_MAX_AGE_SECONDS = 60
FLASH_MAX_TEXT_LEN = 300

LOG = logging.getLogger(APP_NAME)

STATE_DOT_CLASSES: dict[str, str] = {
    "Connected": "dot-success",
    "Connecting": "dot-warning",
    "Reconnecting": "dot-warning",
    "DisconnectingToReconnect": "dot-warning",
    "Interrupted": "dot-orange",
    "Disconnecting": "dot-muted",
    "Disconnected": "dot-danger",
}

PF_DOT_CLASSES: dict[str, str] = {
    "Attempting": "dot-warning",
    "Failed": "dot-danger",
    "Unavailable": "dot-muted",
    "Inactive": "dot-muted",
}

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=(), microphone=(), camera=()"),
    (
        "Content-Security-Policy",
        "default-src 'none'; "
        "style-src 'self'; "
        "script-src 'self'; "
        "img-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'",
    ),
)

# ── Static Assets (Served In-Memory for Strict CSP & Zero Disk Files) ────────

APP_CSS = """*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg:       #0f1117;
  --surface:  #1a1d27;
  --surface2: #212533;
  --border:   #2a2d3a;
  --text:     #e2e4ed;
  --muted:    #9ca3af;
  --accent:   #6d28d9;
  --success:  #22c55e;
  --warning:  #f59e0b;
  --orange:   #f97316;
  --danger:   #ef4444;
  --neutral:  #6b7280;
  --radius:   0.5rem;
}
body {
  font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  min-height: 100dvh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 1.5rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 2rem;
  width: 100%;
  max-width: 520px;
  box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4);
}
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  margin-bottom: 1.5rem;
}
.logo {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}
.logo h1 {
  font-size: 1.25rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}
.alert {
  border-radius: var(--radius);
  padding: 0.65rem 0.85rem;
  margin-bottom: 1.25rem;
  font-size: 0.85rem;
  line-height: 1.4;
  word-break: break-word;
}
.alert-success {
  background: rgba(34, 197, 94, 0.12);
  border: 1px solid rgba(34, 197, 94, 0.4);
  color: #86efac;
}
.alert-error {
  background: rgba(239, 68, 68, 0.12);
  border: 1px solid rgba(239, 68, 68, 0.45);
  color: #fca5a5;
}
.badge-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-bottom: 1.25rem;
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid var(--border);
  border-radius: 2rem;
  padding: 0.35rem 0.8rem;
  font-size: 0.8rem;
  font-weight: 500;
}
.dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}
.dot-success { background: var(--success); box-shadow: 0 0 5px var(--success); }
.dot-warning { background: var(--warning); box-shadow: 0 0 5px var(--warning); }
.dot-orange  { background: var(--orange);  box-shadow: 0 0 5px var(--orange); }
.dot-danger  { background: var(--danger);  box-shadow: 0 0 5px var(--danger); }
.dot-muted   { background: var(--neutral); box-shadow: 0 0 5px var(--neutral); }
.info-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.5rem;
  margin-bottom: 1.25rem;
}
.info-cell {
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 0.6rem 0.75rem;
}
.info-cell .label {
  font-size: 0.7rem;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  margin-bottom: 0.2rem;
}
.info-cell .value {
  font-size: 0.85rem;
  font-weight: 500;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  word-break: break-all;
}
.section-label {
  font-size: 0.75rem;
  font-weight: 600;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.07em;
  margin-bottom: 0.6rem;
}
label {
  display: block;
  font-size: 0.8rem;
  color: var(--muted);
  margin-bottom: 0.35rem;
}
select {
  width: 100%;
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 0.55rem 0.75rem;
  font-size: 0.9rem;
  cursor: pointer;
}
select:focus {
  outline: 2px solid var(--accent);
  border-color: transparent;
}
.row-form {
  display: flex;
  gap: 0.5rem;
  align-items: flex-end;
  margin-bottom: 1rem;
}
.row-form select {
  margin-bottom: 0;
  flex: 1;
}
.row-form .btn {
  width: auto;
  padding: 0.55rem 1.1rem;
  flex-shrink: 0;
}
.btn {
  display: inline-block;
  width: 100%;
  padding: 0.6rem 1rem;
  border: none;
  border-radius: var(--radius);
  font-size: 0.9rem;
  font-weight: 600;
  cursor: pointer;
  text-align: center;
  text-decoration: none;
  transition: opacity 0.15s;
}
.btn:hover { opacity: 0.84; }
.btn:active { opacity: 0.68; }
.btn:disabled { opacity: 0.45; cursor: not-allowed; }
.btn-sm {
  width: auto;
  padding: 0.35rem 0.75rem;
  font-size: 0.8rem;
}
.btn-success { background: var(--success); color: #052e16; }
.btn-danger  { background: var(--danger);  color: #fff; }
.btn-primary { background: var(--accent);  color: #fff; }
.btn-ghost {
  background: transparent;
  color: var(--muted);
  border: 1px solid var(--border);
}
.btn-ghost:hover { color: var(--text); border-color: var(--text); opacity: 1; }
.btn-toggle-on {
  background: rgba(34, 197, 94, 0.15);
  color: var(--success);
  border: 1px solid var(--success);
}
.btn-toggle-off {
  background: rgba(107, 114, 128, 0.12);
  color: var(--muted);
  border: 1px solid var(--border);
}
.toggle-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.5rem;
  margin-bottom: 0.75rem;
}
.bg-controls {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.5rem;
  margin-top: 0.5rem;
}
.divider {
  border: none;
  border-top: 1px solid var(--border);
  margin: 1.25rem 0;
}
.btn-reset {
  background: transparent;
  color: var(--danger);
  border: 1px solid var(--danger);
  margin-top: 0.25rem;
  font-size: 0.85rem;
  padding: 0.5rem;
}
.spinner {
  display: none;
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.6);
  align-items: center;
  justify-content: center;
  z-index: 99;
}
.spinner.active { display: flex; }
.spin {
  width: 44px;
  height: 44px;
  border: 4px solid var(--border);
  border-top-color: var(--accent);
  border-radius: 50%;
  animation: spin 0.8s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
"""

APP_JS = """(function () {
  "use strict";

  var inFlight = false;

  function setBusy(busy) {
    inFlight = busy;
    var spinner = document.getElementById("spinner");
    if (spinner) {
      spinner.classList.toggle("active", busy);
    }
    var buttons = document.querySelectorAll("button[type='submit'], button:not([type])");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].disabled = busy;
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var forms = document.querySelectorAll("form[data-spin]");
    for (var i = 0; i < forms.length; i++) {
      forms[i].addEventListener("submit", function (event) {
        if (inFlight) {
          event.preventDefault();
          return;
        }
        var confirmMsg = this.getAttribute("data-confirm");
        if (confirmMsg && !window.confirm(confirmMsg)) {
          event.preventDefault();
          return;
        }
        setBusy(true);
      });
    }
  });

  window.addEventListener("pageshow", function () {
    setBusy(false);
  });
})();
"""

APP_CSS_BYTES = APP_CSS.encode("utf-8")
APP_JS_BYTES = APP_JS.encode("utf-8")
APP_CSS_ETAG = f'"{hashlib.sha256(APP_CSS_BYTES).hexdigest()[:16]}"'
APP_JS_ETAG = f'"{hashlib.sha256(APP_JS_BYTES).hexdigest()[:16]}"'


# ── Exceptions ───────────────────────────────────────────────────────────────


class PIAError(Exception):
    """Base exception for all PIA client failures."""


class PIANotFoundError(PIAError):
    """Raised when the piactl binary cannot be located or executed."""


class PIATimeoutError(PIAError):
    """Raised when a piactl invocation exceeds the configured timeout."""


class PIACommandError(PIAError):
    """Raised when piactl exits with a non-zero status or OS error."""

    def __init__(self, message: str, returncode: int | None = None, stderr: str = "") -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class HTTPRequestError(Exception):
    """Typed HTTP client error with status code and safe error message."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


# ── Configuration & Domain Models ────────────────────────────────────────────


@dataclasses.dataclass(frozen=True)
class ServerConfig:
    """Immutable runtime configuration for the pia-web server."""

    piactl: str = DEFAULT_PIACTL
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    command_timeout: float = DEFAULT_COMMAND_TIMEOUT
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT
    regions_cache_ttl: float = DEFAULT_REGIONS_CACHE_TTL
    max_body_bytes: int = MAX_BODY_BYTES
    max_concurrent_requests: int = MAX_CONCURRENT_REQUESTS
    auth_user: str | None = None
    auth_password: str | None = None
    secure_cookies: bool = False

    def __post_init__(self) -> None:
        if not self.piactl or not self.piactl.strip():
            raise ValueError("piactl path must not be empty")
        if not (1 <= self.port <= 65535):
            raise ValueError(f"port must be between 1 and 65535, got {self.port}")
        if self.command_timeout <= 0:
            raise ValueError("command_timeout must be positive")
        if self.request_timeout <= 0:
            raise ValueError("request_timeout must be positive")
        if self.regions_cache_ttl < 0:
            raise ValueError("regions_cache_ttl must be non-negative")
        if self.max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        if self.max_concurrent_requests <= 0:
            raise ValueError("max_concurrent_requests must be positive")
        if bool(self.auth_user) != bool(self.auth_password):
            raise ValueError("Both auth_user and auth_password must be set to enable authentication")

    @property
    def auth_enabled(self) -> bool:
        return bool(self.auth_user and self.auth_password)


@dataclasses.dataclass(frozen=True)
class PIAStatus:
    """Point-in-time snapshot of PIA daemon status and settings."""

    connection_state: str = "Unknown"
    pub_ip: str = "—"
    vpn_ip: str = "—"
    port_forward_status: str = "Unknown"
    region: str = ""
    regions: tuple[str, ...] = ()
    protocol: str = ""
    request_port_forward: bool = False
    allow_lan: bool = False
    debug_logging: bool = False
    error: str | None = None

    @property
    def connected(self) -> bool:
        return self.connection_state == "Connected"


@dataclasses.dataclass(frozen=True)
class FlashMessage:
    """Single-use user notification transferred via signed cookie across PRG redirect."""

    level: Literal["success", "error"]
    text: str


# ── PIA Client Service ───────────────────────────────────────────────────────


class PIAClient:
    """Thread-safe, timeout-bounded wrapper around the piactl CLI."""

    def __init__(
        self,
        command: str = DEFAULT_PIACTL,
        *,
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
        regions_cache_ttl: float = DEFAULT_REGIONS_CACHE_TTL,
        max_workers: int = STATUS_EXECUTOR_WORKERS,
    ) -> None:
        self.command = command
        self.timeout = timeout
        self.regions_cache_ttl = regions_cache_ttl
        self._mutation_lock = threading.Lock()
        self._regions_lock = threading.Lock()
        self._regions_cache: tuple[float, tuple[str, ...]] | None = None
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="piactl",
        )
        self._closed = False

    def __enter__(self) -> PIAClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Release internal worker pool threads cleanly."""
        if not self._closed:
            self._closed = True
            self._executor.shutdown(wait=True, cancel_futures=True)

    def _run(self, *args: str) -> str:
        cmd = [self.command, *args]
        try:
            # Arguments are strictly validated constants or allowlisted values; shell=False prevents injection.
            result = subprocess.run(  # noqa: S603
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=self.timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            LOG.error("piactl executable not found: %s", self.command)
            raise PIANotFoundError(f"piactl executable not found: {self.command}") from exc
        except subprocess.TimeoutExpired as exc:
            LOG.error("piactl command timed out after %.1fs: %s", self.timeout, " ".join(args))
            raise PIATimeoutError(
                f"piactl timed out after {self.timeout:.1f}s running: {' '.join(args)}"
            ) from exc
        except OSError as exc:
            LOG.error("OS error executing piactl (%s): %s", " ".join(args), exc)
            raise PIACommandError(f"Failed to execute piactl: {exc}") from exc

        stdout = result.stdout.strip()
        stderr = result.stderr.strip()
        if result.returncode != 0:
            detail = stderr or stdout or f"exit status {result.returncode}"
            LOG.warning(
                "piactl %s failed (rc=%d): %s",
                " ".join(args),
                result.returncode,
                detail,
            )
            raise PIACommandError(
                f"piactl {' '.join(args)} failed: {detail}",
                returncode=result.returncode,
                stderr=stderr,
            )
        return stdout

    def invalidate_regions_cache(self) -> None:
        """Clear cached region list so the next read fetches fresh values."""
        with self._regions_lock:
            self._regions_cache = None

    def get_regions(self, *, force_refresh: bool = False) -> tuple[str, ...]:
        """Return available VPN regions using a thread-safe TTL cache."""
        with self._regions_lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._regions_cache is not None
                and (now - self._regions_cache[0]) < self.regions_cache_ttl
            ):
                return self._regions_cache[1]

            raw = self._run("get", "regions")
            regions = tuple(line.strip() for line in raw.splitlines() if line.strip())
            if self.regions_cache_ttl > 0:
                self._regions_cache = (time.monotonic(), regions)
            return regions

    def get_status(self) -> PIAStatus:
        """Fetch full VPN status in parallel without duplicate piactl invocations."""
        queries: dict[str, Callable[[], Any]] = {
            "connection_state": lambda: self._run("get", "connectionstate") or "Unknown",
            "pub_ip": lambda: self._run("get", "pubip") or "—",
            "vpn_ip": lambda: self._run("get", "vpnip") or "—",
            "port_forward_status": lambda: self._run("get", "portforward") or "Unknown",
            "region": lambda: self._run("get", "region"),
            "regions": self.get_regions,
            "protocol": lambda: self._run("get", "protocol"),
            "request_port_forward": lambda: self._run("get", "requestportforward").lower() == "true",
            "allow_lan": lambda: self._run("get", "allowlan").lower() == "true",
            "debug_logging": lambda: self._run("get", "debuglogging").lower() == "true",
        }

        futures = {key: self._executor.submit(fn) for key, fn in queries.items()}
        results: dict[str, Any] = {}
        errors: list[str] = []

        for key, fut in futures.items():
            try:
                results[key] = fut.result()
            except PIAError as exc:
                errors.append(str(exc))
            except Exception as exc:  # pragma: no cover - defensive guard
                LOG.exception("Unexpected error fetching PIA field %s", key)
                errors.append(f"Unexpected error reading {key}: {exc}")

        error_summary: str | None = None
        if errors:
            # Deduplicate identical errors (e.g. daemon offline for every query)
            unique_errors = list(dict.fromkeys(errors))
            error_summary = "; ".join(unique_errors[:2])
            if len(unique_errors) > 2:
                error_summary += f" (+{len(unique_errors) - 2} more)"

        return PIAStatus(
            connection_state=results.get("connection_state", "Unknown"),
            pub_ip=results.get("pub_ip", "—"),
            vpn_ip=results.get("vpn_ip", "—"),
            port_forward_status=results.get("port_forward_status", "Unknown"),
            region=results.get("region", ""),
            regions=results.get("regions", ()),
            protocol=results.get("protocol", ""),
            request_port_forward=bool(results.get("request_port_forward", False)),
            allow_lan=bool(results.get("allow_lan", False)),
            debug_logging=bool(results.get("debug_logging", False)),
            error=error_summary,
        )

    def set_region(self, region: str) -> None:
        """Validate region against format rules and live allowlist, then set it."""
        cleaned = region.strip()
        if not cleaned or not REGION_NAME_RE.fullmatch(cleaned):
            raise ValueError("Invalid region format")

        with self._mutation_lock:
            valid_regions = self.get_regions()
            if cleaned not in valid_regions:
                # Re-fetch once in case PIA added a region since cache population
                valid_regions = self.get_regions(force_refresh=True)
            if cleaned not in valid_regions:
                raise ValueError(f"Unknown VPN region: {cleaned}")
            self._run("set", "region", cleaned)

    def set_protocol(self, protocol: str) -> None:
        """Validate protocol against allowlist, then set it."""
        cleaned = protocol.strip().lower()
        if cleaned not in ALLOWED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol: {protocol!r}")
        with self._mutation_lock:
            self._run("set", "protocol", cleaned)

    def set_request_port_forward(self, enabled: bool) -> None:
        with self._mutation_lock:
            self._run("set", "requestportforward", "true" if enabled else "false")

    def set_allow_lan(self, enabled: bool) -> None:
        with self._mutation_lock:
            self._run("set", "allowlan", "true" if enabled else "false")

    def set_debug_logging(self, enabled: bool) -> None:
        with self._mutation_lock:
            self._run("set", "debuglogging", "true" if enabled else "false")

    def connect(self) -> None:
        with self._mutation_lock:
            self._run("connect")

    def disconnect(self) -> None:
        with self._mutation_lock:
            self._run("disconnect")

    def set_background(self, enabled: bool) -> None:
        with self._mutation_lock:
            self._run("background", "enable" if enabled else "disable")

    def reset_settings(self) -> None:
        with self._mutation_lock:
            self._run("resetsettings")
            self.invalidate_regions_cache()


# ── Security Manager (Auth, CSRF, Signed Flash Cookies) ──────────────────────


def _constant_time_equal(a: str, b: str) -> bool:
    """Compare two strings in constant time without leaking length."""
    digest_a = hashlib.sha256(a.encode("utf-8")).digest()
    digest_b = hashlib.sha256(b.encode("utf-8")).digest()
    return hmac.compare_digest(digest_a, digest_b)


class SecurityManager:
    """Stateless HMAC-based CSRF, optional Basic Auth, and signed flash cookies."""

    def __init__(
        self,
        *,
        secret_key: bytes | None = None,
        auth_user: str | None = None,
        auth_password: str | None = None,
        secure_cookies: bool = False,
    ) -> None:
        self._secret_key = secret_key if secret_key is not None else secrets.token_bytes(32)
        if len(self._secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes")
        self._auth_user = auth_user
        self._auth_password = auth_password
        self.secure_cookies = secure_cookies

    @property
    def auth_enabled(self) -> bool:
        return bool(self._auth_user and self._auth_password)

    def verify_basic_auth(self, authorization_header: str | None) -> bool:
        """Verify HTTP Basic Auth credentials using constant-time comparison."""
        if self._auth_user is None or self._auth_password is None:
            return True

        if not authorization_header:
            return False
        parts = authorization_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return False

        try:
            decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return False

        if ":" not in decoded:
            return False
        username, password = decoded.split(":", 1)

        user_ok = _constant_time_equal(username, self._auth_user)
        pass_ok = _constant_time_equal(password, self._auth_password)
        return user_ok and pass_ok

    def new_session_id(self) -> str:
        return secrets.token_urlsafe(32)

    def is_valid_session_id(self, session_id: str | None) -> bool:
        return bool(session_id and SESSION_ID_RE.fullmatch(session_id))

    def csrf_token_for(self, session_id: str) -> str:
        return hmac.new(
            self._secret_key,
            f"csrf:{session_id}".encode(),
            hashlib.sha256,
        ).hexdigest()

    def verify_csrf(self, session_id: str | None, provided_token: str | None) -> bool:
        if session_id is None or not self.is_valid_session_id(session_id) or not provided_token:
            return False
        expected = self.csrf_token_for(session_id)
        return hmac.compare_digest(expected, provided_token)

    def verify_same_origin(
        self,
        *,
        host_header: str | None,
        origin_header: str | None,
        sec_fetch_site: str | None,
    ) -> bool:
        """Defense-in-depth origin verification for state-mutating requests."""
        if sec_fetch_site is not None:
            normalized_sfs = sec_fetch_site.strip().lower()
            if normalized_sfs not in {"same-origin", "none"}:
                return False

        if origin_header is not None:
            origin = origin_header.strip()
            if not origin or origin.lower() == "null":
                return False
            parsed = urlparse(origin)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                return False
            if not host_header:
                return False
            if parsed.netloc.lower() != host_header.strip().lower():
                return False

        return True

    def encode_flash(self, flash: FlashMessage) -> str:
        payload = json.dumps(
            {"l": flash.level, "t": flash.text[:FLASH_MAX_TEXT_LEN]},
            separators=(",", ":"),
        ).encode("utf-8")
        encoded = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        sig = hmac.new(
            self._secret_key,
            f"flash:{encoded}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        return f"{encoded}.{sig}"

    def decode_flash(self, raw_cookie: str | None) -> FlashMessage | None:
        if not raw_cookie or "." not in raw_cookie:
            return None
        encoded, sig = raw_cookie.rsplit(".", 1)
        expected = hmac.new(
            self._secret_key,
            f"flash:{encoded}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return None

        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return None

        if not isinstance(data, dict):
            return None
        level = data.get("l")
        text = data.get("t")
        if level not in ("success", "error") or not isinstance(text, str):
            return None
        return FlashMessage(level=level, text=text[:FLASH_MAX_TEXT_LEN])

    def build_cookie(
        self,
        name: str,
        value: str,
        *,
        max_age: int | None = None,
    ) -> str:
        cookie: http.cookies.SimpleCookie = http.cookies.SimpleCookie()
        cookie[name] = value
        morsel = cookie[name]
        morsel["path"] = "/"
        morsel["httponly"] = True
        morsel["samesite"] = "Strict"
        if self.secure_cookies:
            morsel["secure"] = True
        if max_age is not None:
            morsel["max-age"] = str(max_age)
        return morsel.OutputString()


# ── Presentation Layer (Pure HTML Renderer) ──────────────────────────────────


def state_dot_class(state: str) -> str:
    return STATE_DOT_CLASSES.get(state, "dot-muted")


def pf_dot_class(status: str) -> str:
    if status.isdigit():
        return "dot-success"
    return PF_DOT_CLASSES.get(status, "dot-muted")


def _esc(value: str) -> str:
    return html.escape(value, quote=True)


def _csrf_input(csrf_token: str) -> str:
    return f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'


def render_toggle_button(
    *,
    label_on: str,
    label_off: str,
    state: bool,
    action_on: str,
    action_off: str,
    csrf_token: str,
) -> str:
    action = action_off if state else action_on
    label = label_on if state else label_off
    cls = "btn-toggle-on" if state else "btn-toggle-off"
    pressed = "true" if state else "false"
    return (
        f'<form method="POST" action="{_esc(action)}" data-spin="true">'
        f"{_csrf_input(csrf_token)}"
        f'<button type="submit" class="btn {cls}" aria-pressed="{pressed}">{_esc(label)}</button>'
        "</form>"
    )


def render_page(
    status: PIAStatus,
    *,
    csrf_token: str,
    flash: FlashMessage | None = None,
) -> str:
    """Render the complete HTML document from an immutable PIAStatus snapshot."""
    sc = state_dot_class(status.connection_state)
    pc = pf_dot_class(status.port_forward_status)

    action_path = "/dis" if status.connected else "/con"
    action_label = "Disconnect" if status.connected else "Connect"
    action_cls = "btn-danger" if status.connected else "btn-success"

    if status.port_forward_status.isdigit():
        pf_display = f"Port Forward Port: {status.port_forward_status}"
    else:
        pf_display = f"Port Forward: {status.port_forward_status or 'Unknown'}"

    region_list = list(status.regions)
    if status.region and status.region not in region_list:
        region_list.insert(0, status.region)

    if region_list:
        options_html = "\n".join(
            f'<option value="{_esc(r)}"{" selected" if r == status.region else ""}>{_esc(r)}</option>'
            for r in region_list
        )
        region_disabled = ""
    else:
        options_html = '<option value="" disabled selected>No regions available</option>'
        region_disabled = " disabled"

    proto_options = "\n".join(
        f'<option value="{_esc(p)}"{" selected" if p == status.protocol else ""}>{_esc(p)}</option>'
        for p in ("openvpn", "wireguard")
    )

    alerts: list[str] = []
    if flash is not None:
        alert_cls = "alert-success" if flash.level == "success" else "alert-error"
        alerts.append(f'<div class="alert {alert_cls}" role="status">{_esc(flash.text)}</div>')
    if status.error:
        alerts.append(
            f'<div class="alert alert-error" role="alert">'
            f"PIA daemon issue: {_esc(status.error)}</div>"
        )
    alerts_html = "\n  ".join(alerts)

    csrf_field = _csrf_input(csrf_token)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PIA Remote Web</title>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
<div class="spinner" id="spinner" aria-hidden="true"><div class="spin"></div></div>
<main class="card">
  <div class="header">
    <div class="logo">
      <svg width="32" height="32" viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <rect width="32" height="32" rx="8" fill="#6d28d9"/>
        <path d="M9 10h6a5 5 0 0 1 0 10H9V10z" fill="white" opacity="0.9"/>
        <rect x="9" y="22" width="4" height="4" rx="1" fill="white" opacity="0.9"/>
        <circle cx="23" cy="22" r="4" stroke="white" stroke-width="2" fill="none" opacity="0.9"/>
        <path d="M23 20v2l1.5 1.5" stroke="white" stroke-width="1.5" stroke-linecap="round" opacity="0.9"/>
      </svg>
      <h1>PIA Remote Web</h1>
    </div>
    <a href="/" class="btn btn-ghost btn-sm" aria-label="Refresh status">Refresh</a>
  </div>

  {alerts_html}

  <div class="badge-row">
    <span class="badge"><span class="dot {sc}" aria-hidden="true"></span>{_esc(status.connection_state)}</span>
    <span class="badge"><span class="dot {pc}" aria-hidden="true"></span>{_esc(pf_display)}</span>
  </div>

  <div class="info-grid">
    <div class="info-cell"><div class="label">Public IP</div><div class="value">{_esc(status.pub_ip)}</div></div>
    <div class="info-cell"><div class="label">VPN IP</div><div class="value">{_esc(status.vpn_ip)}</div></div>
  </div>

  <form method="POST" action="/reg" data-spin="true">
    {csrf_field}
    <label for="regions">VPN Region</label>
    <div class="row-form">
      <select id="regions" name="region"{region_disabled}>{options_html}</select>
      <button type="submit" class="btn btn-primary"{region_disabled}>Set</button>
    </div>
  </form>

  <form method="POST" action="/proto" data-spin="true">
    {csrf_field}
    <label for="proto">Protocol</label>
    <div class="row-form">
      <select id="proto" name="protocol">{proto_options}</select>
      <button type="submit" class="btn btn-primary">Set</button>
    </div>
  </form>

  <hr class="divider">

  <div class="section-label">VPN Connection</div>
  <form method="POST" action="{action_path}" data-spin="true">
    {csrf_field}
    <button type="submit" class="btn {action_cls}">{action_label}</button>
  </form>

  <hr class="divider">

  <div class="section-label">Settings</div>
  <div class="toggle-grid">
    {render_toggle_button(label_on="Port Forward ✓", label_off="Port Forward", state=status.request_port_forward, action_on="/rpf/on", action_off="/rpf/off", csrf_token=csrf_token)}
    {render_toggle_button(label_on="Allow LAN ✓", label_off="Allow LAN", state=status.allow_lan, action_on="/lan/on", action_off="/lan/off", csrf_token=csrf_token)}
    {render_toggle_button(label_on="Debug Log ✓", label_off="Debug Log", state=status.debug_logging, action_on="/dbg/on", action_off="/dbg/off", csrf_token=csrf_token)}
  </div>

  <div class="section-label">Background Mode</div>
  <div class="bg-controls">
    <form method="POST" action="/bg/on" data-spin="true">
      {csrf_field}
      <button type="submit" class="btn btn-ghost">Enable Background</button>
    </form>
    <form method="POST" action="/bg/off" data-spin="true">
      {csrf_field}
      <button type="submit" class="btn btn-ghost">Disable Background</button>
    </form>
  </div>

  <hr class="divider">

  <div class="section-label">Danger Zone</div>
  <form method="POST" action="/reset" data-spin="true" data-confirm="Reset all PIA daemon settings to defaults?">
    {csrf_field}
    <button type="submit" class="btn btn-reset">Reset Settings</button>
  </form>
</main>
<script src="/static/app.js" defer></script>
</body>
</html>"""


# ── HTTP Server & Request Handler ────────────────────────────────────────────


class PIAHTTPServer(ThreadingHTTPServer):
    """Multi-threaded HTTP server with bounded concurrency and shared dependencies."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

    def __init__(
        self,
        config: ServerConfig,
        pia: PIAClient,
        security: SecurityManager,
    ) -> None:
        self.config = config
        self.pia = pia
        self.security = security
        self._request_semaphore = threading.BoundedSemaphore(config.max_concurrent_requests)
        try:
            if ipaddress.ip_address(config.host).version == 6:
                self.address_family = socket.AF_INET6
        except ValueError:
            pass
        super().__init__((config.host, config.port), PIARequestHandler)

    def handle_error(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        _, exc_value, _ = sys.exc_info()
        if isinstance(exc_value, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            LOG.debug("Client connection closed (%s) from %s", type(exc_value).__name__, client_address)
            return
        LOG.exception("Unhandled error while serving request from %s", client_address)

    def process_request(self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any) -> None:
        """Enforce a hard concurrency ceiling to prevent thread-exhaustion DoS."""
        if not self._request_semaphore.acquire(blocking=False):
            LOG.warning("Rejecting connection from %s: server at concurrency limit", client_address)
            if isinstance(request, socket.socket):
                try:
                    request.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Type: text/plain; charset=utf-8\r\n"
                        b"Content-Length: 20\r\n"
                        b"Connection: close\r\n\r\n"
                        b"Service Unavailable\n"
                    )
                except OSError:
                    pass
                finally:
                    self.shutdown_request(request)
            return

        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_semaphore.release()
            raise

    def process_request_thread(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_semaphore.release()


PostHandler = Callable[[PIAClient, dict[str, list[str]]], str]


def _handle_region(pia: PIAClient, params: dict[str, list[str]]) -> str:
    region = params.get("region", [""])[0]
    pia.set_region(region)
    return f"Region set to {region.strip()}"


def _handle_protocol(pia: PIAClient, params: dict[str, list[str]]) -> str:
    protocol = params.get("protocol", [""])[0]
    pia.set_protocol(protocol)
    return f"Protocol set to {protocol.strip().lower()}"


def _simple_action(fn: Callable[[PIAClient], None], message: str) -> PostHandler:
    def _handler(pia: PIAClient, _params: dict[str, list[str]]) -> str:
        fn(pia)
        return message

    return _handler


POST_ROUTES: dict[str, PostHandler] = {
    "/con": _simple_action(lambda pia: pia.connect(), "VPN connect requested"),
    "/dis": _simple_action(lambda pia: pia.disconnect(), "VPN disconnect requested"),
    "/reg": _handle_region,
    "/proto": _handle_protocol,
    "/rpf/on": _simple_action(lambda pia: pia.set_request_port_forward(True), "Port forwarding enabled"),
    "/rpf/off": _simple_action(lambda pia: pia.set_request_port_forward(False), "Port forwarding disabled"),
    "/lan/on": _simple_action(lambda pia: pia.set_allow_lan(True), "Allow LAN enabled"),
    "/lan/off": _simple_action(lambda pia: pia.set_allow_lan(False), "Allow LAN disabled"),
    "/bg/on": _simple_action(lambda pia: pia.set_background(True), "Background mode enabled"),
    "/bg/off": _simple_action(lambda pia: pia.set_background(False), "Background mode disabled"),
    "/dbg/on": _simple_action(lambda pia: pia.set_debug_logging(True), "Debug logging enabled"),
    "/dbg/off": _simple_action(lambda pia: pia.set_debug_logging(False), "Debug logging disabled"),
    "/reset": _simple_action(lambda pia: pia.reset_settings(), "Daemon settings reset to defaults"),
}

STATIC_ROUTES: dict[str, tuple[bytes, str, str]] = {
    "/static/app.css": (APP_CSS_BYTES, "text/css; charset=utf-8", APP_CSS_ETAG),
    "/static/app.js": (APP_JS_BYTES, "application/javascript; charset=utf-8", APP_JS_ETAG),
}

GET_ROUTES: frozenset[str] = frozenset({"/", "/healthz", *STATIC_ROUTES.keys()})


class PIARequestHandler(BaseHTTPRequestHandler):
    """Hardened HTTP/1.1 request handler for pia-web."""

    server: PIAHTTPServer
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.server.config.request_timeout)

    def version_string(self) -> str:
        return APP_NAME

    def log_message(self, format: str, *args: object) -> None:
        LOG.info("%s %s", self.address_string(), format % args)

    def _parse_cookies(self) -> dict[str, str]:
        raw = self.headers.get("Cookie")
        if not raw:
            return {}
        jar: http.cookies.SimpleCookie = http.cookies.SimpleCookie()
        try:
            jar.load(raw)
        except http.cookies.CookieError:
            return {}
        return {k: v.value for k, v in jar.items()}

    def _write_security_headers(self, *, cache_control: str = "no-store") -> None:
        for header, value in SECURITY_HEADERS:
            self.send_header(header, value)
        self.send_header("Cache-Control", cache_control)

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        *,
        content_type: str,
        cache_control: str = "no-store",
        extra_headers: list[tuple[str, str]] | None = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self._write_security_headers(cache_control=cache_control)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra_headers:
            for key, value in extra_headers:
                self.send_header(key, value)
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def _send_plain(
        self,
        status: HTTPStatus,
        message: str,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
        head_only: bool = False,
    ) -> None:
        self._send_bytes(
            status,
            f"{message}\n".encode(),
            content_type="text/plain; charset=utf-8",
            extra_headers=extra_headers,
            head_only=head_only,
        )

    def _send_redirect(
        self,
        location: str = "/",
        *,
        cookies: list[str] | None = None,
    ) -> None:
        headers: list[tuple[str, str]] = [("Location", location)]
        if cookies:
            headers.extend(("Set-Cookie", c) for c in cookies)
        self._send_bytes(
            HTTPStatus.SEE_OTHER,
            b"",
            content_type="text/plain; charset=utf-8",
            extra_headers=headers,
        )

    def _require_auth(self, *, head_only: bool = False) -> bool:
        if self.server.security.verify_basic_auth(self.headers.get("Authorization")):
            return True
        self._send_plain(
            HTTPStatus.UNAUTHORIZED,
            "Authentication required",
            extra_headers=[("WWW-Authenticate", 'Basic realm="PIA Remote Web", charset="UTF-8"')],
            head_only=head_only,
        )
        return False

    def _read_post_params(self) -> dict[str, list[str]]:
        if self.headers.get("Transfer-Encoding") is not None:
            raise HTTPRequestError(
                HTTPStatus.LENGTH_REQUIRED,
                "Transfer-Encoding is not supported; provide Content-Length",
            )

        content_lengths = self.headers.get_all("Content-Length") or []
        if len(content_lengths) > 1:
            raise HTTPRequestError(HTTPStatus.BAD_REQUEST, "Multiple Content-Length headers")
        if not content_lengths:
            return {}

        try:
            length = int(content_lengths[0].strip())
        except ValueError as exc:
            raise HTTPRequestError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header") from exc

        if length < 0:
            raise HTTPRequestError(HTTPStatus.BAD_REQUEST, "Negative Content-Length header")
        if length > self.server.config.max_body_bytes:
            raise HTTPRequestError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {self.server.config.max_body_bytes} bytes",
            )
        if length == 0:
            return {}

        raw_body = self.rfile.read(length)
        if len(raw_body) != length:
            raise HTTPRequestError(HTTPStatus.BAD_REQUEST, "Incomplete request body")

        try:
            decoded = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPRequestError(HTTPStatus.BAD_REQUEST, "Request body must be valid UTF-8") from exc

        return parse_qs(decoded, keep_blank_values=True, max_num_fields=32)

    def _handle_get_or_head(self, *, head_only: bool) -> None:
        path = urlparse(self.path).path

        if path == "/healthz":
            payload = b'{"status":"ok"}\n'
            self._send_bytes(
                HTTPStatus.OK,
                payload,
                content_type="application/json; charset=utf-8",
                head_only=head_only,
            )
            return

        if not self._require_auth(head_only=head_only):
            return

        if path in STATIC_ROUTES:
            data, content_type, etag = STATIC_ROUTES[path]
            if self.headers.get("If-None-Match") == etag:
                self._send_bytes(
                    HTTPStatus.NOT_MODIFIED,
                    b"",
                    content_type=content_type,
                    cache_control="public, max-age=3600",
                    extra_headers=[("ETag", etag)],
                    head_only=True,
                )
                return
            self._send_bytes(
                HTTPStatus.OK,
                data,
                content_type=content_type,
                cache_control="public, max-age=3600",
                extra_headers=[("ETag", etag)],
                head_only=head_only,
            )
            return

        if path == "/":
            cookies = self._parse_cookies()
            extra_headers: list[tuple[str, str]] = []

            sid = cookies.get(SESSION_COOKIE_NAME)
            if sid is None or not self.server.security.is_valid_session_id(sid):
                sid = self.server.security.new_session_id()
                extra_headers.append(
                    ("Set-Cookie", self.server.security.build_cookie(SESSION_COOKIE_NAME, sid))
                )

            flash: FlashMessage | None = None
            raw_flash = cookies.get(FLASH_COOKIE_NAME)
            if raw_flash is not None:
                flash = self.server.security.decode_flash(raw_flash)
                if not head_only:
                    extra_headers.append(
                        (
                            "Set-Cookie",
                            self.server.security.build_cookie(FLASH_COOKIE_NAME, "", max_age=0),
                        )
                    )

            status = self.server.pia.get_status()
            csrf_token = self.server.security.csrf_token_for(sid)
            body = render_page(status, csrf_token=csrf_token, flash=flash).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                body,
                content_type="text/html; charset=utf-8",
                extra_headers=extra_headers,
                head_only=head_only,
            )
            return

        if path in POST_ROUTES:
            self._send_plain(
                HTTPStatus.METHOD_NOT_ALLOWED,
                "Method Not Allowed",
                extra_headers=[("Allow", "POST")],
                head_only=head_only,
            )
            return

        self._send_plain(HTTPStatus.NOT_FOUND, "Not Found", head_only=head_only)

    def do_GET(self) -> None:
        self._handle_get_or_head(head_only=False)

    def do_HEAD(self) -> None:
        self._handle_get_or_head(head_only=True)

    def do_POST(self) -> None:
        if not self._require_auth():
            return

        path = urlparse(self.path).path
        handler = POST_ROUTES.get(path)
        if handler is None:
            if path in GET_ROUTES:
                self._send_plain(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "Method Not Allowed",
                    extra_headers=[("Allow", "GET, HEAD")],
                )
                return
            self._send_plain(HTTPStatus.NOT_FOUND, "Not Found")
            return

        if not self.server.security.verify_same_origin(
            host_header=self.headers.get("Host"),
            origin_header=self.headers.get("Origin"),
            sec_fetch_site=self.headers.get("Sec-Fetch-Site"),
        ):
            LOG.warning("Blocked cross-origin POST to %s from %s", path, self.address_string())
            self._send_plain(HTTPStatus.FORBIDDEN, "Cross-origin request forbidden")
            return

        try:
            params = self._read_post_params()
        except HTTPRequestError as exc:
            self._send_plain(exc.status, exc.message)
            return

        cookies = self._parse_cookies()
        sid = cookies.get(SESSION_COOKIE_NAME)
        csrf_token = params.get("csrf_token", [""])[0]
        if not self.server.security.verify_csrf(sid, csrf_token):
            LOG.warning("Rejected POST to %s from %s: invalid CSRF token", path, self.address_string())
            self._send_plain(HTTPStatus.FORBIDDEN, "Invalid or missing CSRF token")
            return

        try:
            success_msg = handler(self.server.pia, params)
            flash = FlashMessage(level="success", text=success_msg)
        except ValueError as exc:
            LOG.warning("Validation error on %s: %s", path, exc)
            flash = FlashMessage(level="error", text=str(exc))
        except PIAError as exc:
            LOG.error("PIA command error on %s: %s", path, exc)
            flash = FlashMessage(level="error", text=str(exc))
        except Exception:  # pragma: no cover - defensive guard
            LOG.exception("Unexpected error handling POST %s", path)
            flash = FlashMessage(level="error", text="Internal server error executing command")

        flash_cookie = self.server.security.build_cookie(
            FLASH_COOKIE_NAME,
            self.server.security.encode_flash(flash),
            max_age=FLASH_MAX_AGE_SECONDS,
        )
        self._send_redirect("/", cookies=[flash_cookie])


# ── CLI & Entry Point ────────────────────────────────────────────────────────


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _positive_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid number: {raw}") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError(f"Must be greater than 0, got {raw}")
    return value


def _non_negative_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid number: {raw}") from exc
    if value < 0:
        raise argparse.ArgumentTypeError(f"Must be >= 0, got {raw}")
    return value


def _valid_port(raw: str) -> int:
    try:
        port = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid port: {raw}") from exc
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"Port must be between 1 and 65535, got {port}")
    return port


def _read_password_file(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            password = fh.read().strip()
    except OSError as exc:
        raise ValueError(f"Cannot read auth password file {path!r}: {exc}") from exc
    if not password:
        raise ValueError(f"Auth password file {path!r} is empty")
    return password


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="PIA Remote Web -- zero-dependency Python 3 web UI for piactl",
    )
    parser.add_argument(
        "--piactl",
        default=os.environ.get("PIA_WEB_PIACTL", DEFAULT_PIACTL),
        help=f"Path to piactl binary (default: {DEFAULT_PIACTL})",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("PIA_WEB_HOST", DEFAULT_HOST),
        help=f"Host address to bind to (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=_valid_port,
        default=os.environ.get("PIA_WEB_PORT", str(DEFAULT_PORT)),
        help=f"TCP port to listen on (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=DEFAULT_COMMAND_TIMEOUT,
        help=f"Timeout in seconds for piactl calls (default: {DEFAULT_COMMAND_TIMEOUT})",
    )
    parser.add_argument(
        "--request-timeout",
        type=_positive_float,
        default=DEFAULT_REQUEST_TIMEOUT,
        help=f"Socket timeout in seconds for HTTP clients (default: {DEFAULT_REQUEST_TIMEOUT})",
    )
    parser.add_argument(
        "--regions-cache-ttl",
        type=_non_negative_float,
        default=DEFAULT_REGIONS_CACHE_TTL,
        help=f"Cache TTL in seconds for region list (default: {DEFAULT_REGIONS_CACHE_TTL})",
    )
    parser.add_argument(
        "--auth-user",
        default=os.environ.get("PIA_WEB_USER"),
        help="HTTP Basic Auth username (or set PIA_WEB_USER env var)",
    )
    parser.add_argument(
        "--auth-password-file",
        default=None,
        help="Path to file containing HTTP Basic Auth password (or set PIA_WEB_PASSWORD env var)",
    )
    parser.add_argument(
        "--secure-cookies",
        action="store_true",
        default=os.environ.get("PIA_WEB_SECURE_COOKIES", "").lower() in {"1", "true", "yes"},
        help="Set the Secure flag on cookies (enable when serving behind HTTPS)",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default=os.environ.get("PIA_WEB_LOG_LEVEL", "INFO").upper(),
        help="Logging verbosity (default: INFO)",
    )
    return parser


VALID_LOG_LEVELS: frozenset[str] = frozenset({"DEBUG", "INFO", "WARNING", "ERROR"})


def load_config(argv: list[str] | None = None) -> tuple[ServerConfig, str]:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    log_level = str(args.log_level).upper()
    if log_level not in VALID_LOG_LEVELS:
        raise ValueError(
            f"Invalid log level {log_level!r}; expected one of {', '.join(sorted(VALID_LOG_LEVELS))}"
        )

    auth_password: str | None = os.environ.get("PIA_WEB_PASSWORD") or None
    if args.auth_password_file:
        auth_password = _read_password_file(args.auth_password_file)

    auth_user: str | None = args.auth_user or None

    config = ServerConfig(
        piactl=args.piactl,
        host=args.host,
        port=args.port,
        command_timeout=args.timeout,
        request_timeout=args.request_timeout,
        regions_cache_ttl=args.regions_cache_ttl,
        auth_user=auth_user,
        auth_password=auth_password,
        secure_cookies=bool(args.secure_cookies),
    )
    return config, log_level


def configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
        force=True,
    )


def main(argv: list[str] | None = None) -> int:
    try:
        config, log_level = load_config(argv)
    except ValueError as exc:
        print(f"[{APP_NAME}] Configuration error: {exc}", file=sys.stderr)
        return 2

    configure_logging(log_level)

    if shutil.which(config.piactl) is None and not os.path.isfile(config.piactl):
        LOG.warning(
            "piactl binary %r was not found on PATH; requests will report errors until available",
            config.piactl,
        )

    if not _is_loopback_host(config.host) and not config.auth_enabled:
        LOG.warning(
            "Listening on non-loopback address %s WITHOUT authentication. "
            "Set PIA_WEB_USER and PIA_WEB_PASSWORD (or --auth-user / --auth-password-file) "
            "to protect VPN controls.",
            config.host,
        )

    pia = PIAClient(
        config.piactl,
        timeout=config.command_timeout,
        regions_cache_ttl=config.regions_cache_ttl,
    )
    security = SecurityManager(
        auth_user=config.auth_user,
        auth_password=config.auth_password,
        secure_cookies=config.secure_cookies,
    )

    try:
        server = PIAHTTPServer(config, pia, security)
    except OSError as exc:
        LOG.error("Failed to bind %s:%d: %s", config.host, config.port, exc)
        pia.close()
        return 1

    shutdown_started = threading.Event()

    def _trigger_shutdown(signum: int, _frame: Any) -> None:
        if shutdown_started.is_set():
            return
        shutdown_started.set()
        sig_name = signal.Signals(signum).name
        LOG.info("Received %s, shutting down gracefully...", sig_name)
        threading.Thread(target=server.shutdown, name="shutdown", daemon=True).start()

    signal.signal(signal.SIGINT, _trigger_shutdown)
    signal.signal(signal.SIGTERM, _trigger_shutdown)

    LOG.info(
        "Starting on http://%s:%d (piactl=%s, auth=%s)",
        config.host,
        config.port,
        config.piactl,
        "enabled" if config.auth_enabled else "disabled",
    )

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        pia.close()
        LOG.info("Stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

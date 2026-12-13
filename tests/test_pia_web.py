"""Comprehensive stdlib test suite for pia-web.py and install.sh."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import os
import pathlib
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from types import ModuleType
from urllib.parse import urlencode

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "pia-web.py"
INSTALL_SCRIPT_PATH = REPO_ROOT / "install.sh"


def _load_pia_web_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pia_web", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["pia_web"] = module
    spec.loader.exec_module(module)
    return module


pia_web = _load_pia_web_module()


FAKE_PIACTL_SCRIPT = """#!/usr/bin/env python3
import json
import os
import sys
import time

state_file = os.environ["FAKE_PIA_STATE"]
log_file = os.environ["FAKE_PIA_LOG"]

with open(log_file, "a", encoding="utf-8") as lf:
    lf.write(json.dumps(sys.argv[1:]) + "\\n")

with open(state_file, "r", encoding="utf-8") as sf:
    state = json.load(sf)

delay = float(state.get("_delay", 0))
if delay > 0:
    time.sleep(delay)

if state.get("_fail_all"):
    sys.stderr.write("PIA daemon is not running\\n")
    sys.exit(1)

args = sys.argv[1:]
if len(args) == 2 and args[0] == "get":
    key = args[1]
    if key == "regions":
        print("\\n".join(state["regions"]))
    else:
        print(state.get(key, ""))
elif len(args) == 3 and args[0] == "set":
    key, val = args[1], args[2]
    state[key] = val
    with open(state_file, "w", encoding="utf-8") as sf:
        json.dump(state, sf)
elif args == ["connect"]:
    state["connectionstate"] = "Connected"
    state["vpnip"] = "10.8.0.42"
    with open(state_file, "w", encoding="utf-8") as sf:
        json.dump(state, sf)
elif args == ["disconnect"]:
    state["connectionstate"] = "Disconnected"
    state["vpnip"] = "Unknown"
    with open(state_file, "w", encoding="utf-8") as sf:
        json.dump(state, sf)
elif len(args) == 2 and args[0] == "background":
    state["background"] = args[1]
    with open(state_file, "w", encoding="utf-8") as sf:
        json.dump(state, sf)
elif args == ["resetsettings"]:
    state["region"] = "auto"
    state["protocol"] = "openvpn"
    state["allowlan"] = "true"
    state["requestportforward"] = "false"
    state["debuglogging"] = "false"
    with open(state_file, "w", encoding="utf-8") as sf:
        json.dump(state, sf)
else:
    sys.stderr.write(f"Unknown command: {args}\\n")
    sys.exit(2)
"""


class FakePIACTLEnv:
    """Manages an isolated executable fake piactl binary with persistent state & call log."""

    def __init__(self, initial_state: dict[str, object] | None = None) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        root = pathlib.Path(self._tmpdir.name)
        self.state_path = root / "state.json"
        self.log_path = root / "calls.jsonl"
        self.bin_path = root / "piactl"

        default_state: dict[str, object] = {
            "connectionstate": "Connected",
            "pubip": "203.0.113.10",
            "vpnip": "10.8.0.42",
            "portforward": "54321",
            "region": "us-east",
            "regions": ["auto", "us-east", "us-west", "uk-london", "de-frankfurt"],
            "protocol": "wireguard",
            "requestportforward": "true",
            "allowlan": "true",
            "debuglogging": "false",
            "background": "disabled",
        }
        if initial_state:
            default_state.update(initial_state)

        self.write_state(default_state)
        self.log_path.write_text("", encoding="utf-8")
        self.bin_path.write_text(FAKE_PIACTL_SCRIPT, encoding="utf-8")
        self.bin_path.chmod(self.bin_path.stat().st_mode | stat.S_IXUSR)

        self._orig_state_env = os.environ.get("FAKE_PIA_STATE")
        self._orig_log_env = os.environ.get("FAKE_PIA_LOG")
        os.environ["FAKE_PIA_STATE"] = str(self.state_path)
        os.environ["FAKE_PIA_LOG"] = str(self.log_path)

    def write_state(self, state: dict[str, object]) -> None:
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def read_state(self) -> dict[str, object]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]

    def read_calls(self) -> list[list[str]]:
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def clear_calls(self) -> None:
        self.log_path.write_text("", encoding="utf-8")

    def cleanup(self) -> None:
        if self._orig_state_env is None:
            os.environ.pop("FAKE_PIA_STATE", None)
        else:
            os.environ["FAKE_PIA_STATE"] = self._orig_state_env
        if self._orig_log_env is None:
            os.environ.pop("FAKE_PIA_LOG", None)
        else:
            os.environ["FAKE_PIA_LOG"] = self._orig_log_env
        self._tmpdir.cleanup()


class TestServerConfig(unittest.TestCase):
    def test_defaults_are_secure(self) -> None:
        cfg = pia_web.ServerConfig()
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertEqual(cfg.port, 8042)
        self.assertFalse(cfg.auth_enabled)

    def test_rejects_invalid_port(self) -> None:
        with self.assertRaises(ValueError):
            pia_web.ServerConfig(port=0)
        with self.assertRaises(ValueError):
            pia_web.ServerConfig(port=65536)

    def test_rejects_half_configured_auth(self) -> None:
        with self.assertRaises(ValueError):
            pia_web.ServerConfig(auth_user="admin", auth_password=None)
        with self.assertRaises(ValueError):
            pia_web.ServerConfig(auth_user=None, auth_password="secret")

    def test_load_config_password_file_and_invalid_log_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pw_file = pathlib.Path(tmp) / "pw.txt"
            pw_file.write_text("s3cr3t-pass\n", encoding="utf-8")
            cfg, level = pia_web.load_config(
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "9001",
                    "--auth-user",
                    "alice",
                    "--auth-password-file",
                    str(pw_file),
                    "--log-level",
                    "DEBUG",
                ]
            )
            self.assertEqual(cfg.port, 9001)
            self.assertEqual(cfg.auth_user, "alice")
            self.assertEqual(cfg.auth_password, "s3cr3t-pass")
            self.assertEqual(level, "DEBUG")

        old_val = os.environ.get("PIA_WEB_LOG_LEVEL")
        os.environ["PIA_WEB_LOG_LEVEL"] = "NOTALEVEL"
        try:
            with self.assertRaises(ValueError):
                pia_web.load_config([])
        finally:
            if old_val is None:
                os.environ.pop("PIA_WEB_LOG_LEVEL", None)
            else:
                os.environ["PIA_WEB_LOG_LEVEL"] = old_val


class TestSecurityManager(unittest.TestCase):
    def test_basic_auth_verification(self) -> None:
        sec = pia_web.SecurityManager(
            secret_key=b"0" * 32,
            auth_user="admin",
            auth_password="correct-horse-battery-staple",
        )
        valid_token = base64.b64encode(b"admin:correct-horse-battery-staple").decode("ascii")
        wrong_pw = base64.b64encode(b"admin:wrong").decode("ascii")
        wrong_user = base64.b64encode(b"bob:correct-horse-battery-staple").decode("ascii")

        self.assertTrue(sec.verify_basic_auth(f"Basic {valid_token}"))
        self.assertFalse(sec.verify_basic_auth(f"Basic {wrong_pw}"))
        self.assertFalse(sec.verify_basic_auth(f"Basic {wrong_user}"))
        self.assertFalse(sec.verify_basic_auth("Bearer sometoken"))
        self.assertFalse(sec.verify_basic_auth("Basic !!!not-base64!!!"))
        self.assertFalse(sec.verify_basic_auth(None))

    def test_csrf_and_same_origin(self) -> None:
        sec = pia_web.SecurityManager(secret_key=b"1" * 32)
        sid = sec.new_session_id()
        token = sec.csrf_token_for(sid)

        self.assertTrue(sec.verify_csrf(sid, token))
        self.assertFalse(sec.verify_csrf(sid, token[:-1] + ("0" if token[-1] != "0" else "1")))
        self.assertFalse(sec.verify_csrf("too-short", token))
        self.assertFalse(sec.verify_csrf(None, token))

        self.assertTrue(
            sec.verify_same_origin(
                host_header="127.0.0.1:8042",
                origin_header="http://127.0.0.1:8042",
                sec_fetch_site="same-origin",
            )
        )
        self.assertFalse(
            sec.verify_same_origin(
                host_header="127.0.0.1:8042",
                origin_header="https://evil.example",
                sec_fetch_site="same-origin",
            )
        )
        self.assertFalse(
            sec.verify_same_origin(
                host_header="127.0.0.1:8042",
                origin_header="null",
                sec_fetch_site=None,
            )
        )
        self.assertFalse(
            sec.verify_same_origin(
                host_header="127.0.0.1:8042",
                origin_header=None,
                sec_fetch_site="cross-site",
            )
        )

    def test_signed_flash_cookie(self) -> None:
        sec = pia_web.SecurityManager(secret_key=b"2" * 32)
        flash = pia_web.FlashMessage(level="error", text="Daemon offline")
        encoded = sec.encode_flash(flash)
        decoded = sec.decode_flash(encoded)
        self.assertEqual(decoded, flash)
        # Tampered signature must be rejected
        tampered = encoded[:-1] + ("a" if encoded[-1] != "a" else "b")
        self.assertIsNone(sec.decode_flash(tampered))


class TestPIAClient(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakePIACTLEnv()
        self.client = pia_web.PIAClient(
            str(self.fake.bin_path),
            timeout=5.0,
            regions_cache_ttl=60.0,
        )

    def tearDown(self) -> None:
        self.client.close()
        self.fake.cleanup()

    def test_get_status_no_duplicate_connectionstate_and_caches_regions(self) -> None:
        status = self.client.get_status()
        self.assertEqual(status.connection_state, "Connected")
        self.assertTrue(status.connected)
        self.assertEqual(status.pub_ip, "203.0.113.10")
        self.assertEqual(status.vpn_ip, "10.8.0.42")
        self.assertEqual(status.port_forward_status, "54321")
        self.assertEqual(status.region, "us-east")
        self.assertEqual(status.protocol, "wireguard")
        self.assertTrue(status.request_port_forward)
        self.assertTrue(status.allow_lan)
        self.assertFalse(status.debug_logging)
        self.assertIsNone(status.error)

        calls = self.fake.read_calls()
        conn_calls = [c for c in calls if c == ["get", "connectionstate"]]
        region_list_calls = [c for c in calls if c == ["get", "regions"]]
        self.assertEqual(len(conn_calls), 1)
        self.assertEqual(len(region_list_calls), 1)

        # Second call should reuse cached regions (0 additional `get regions` calls)
        self.fake.clear_calls()
        self.client.get_status()
        calls_2 = self.fake.read_calls()
        self.assertEqual([c for c in calls_2 if c == ["get", "regions"]], [])

        # Reset invalidates regions cache
        self.client.reset_settings()
        self.fake.clear_calls()
        self.client.get_status()
        calls_3 = self.fake.read_calls()
        self.assertEqual(len([c for c in calls_3 if c == ["get", "regions"]]), 1)

    def test_region_and_protocol_validation(self) -> None:
        with self.assertRaises(ValueError):
            self.client.set_region("--help")
        with self.assertRaises(ValueError):
            self.client.set_region("nonexistent-region")
        with self.assertRaises(ValueError):
            self.client.set_region("us-east\n--evil")
        with self.assertRaises(ValueError):
            self.client.set_protocol("pptp")

        self.client.set_region("uk-london")
        self.client.set_protocol("OpenVPN")
        state = self.fake.read_state()
        self.assertEqual(state["region"], "uk-london")
        self.assertEqual(state["protocol"], "openvpn")

    def test_missing_binary_and_timeout_and_nonzero_exit(self) -> None:
        missing = pia_web.PIAClient("/nonexistent/path/to/piactl", timeout=1.0)
        try:
            with self.assertRaises(pia_web.PIANotFoundError):
                missing.connect()
            degraded = missing.get_status()
            self.assertIsNotNone(degraded.error)
            self.assertEqual(degraded.connection_state, "Unknown")
        finally:
            missing.close()

        # Simulate daemon failure
        state = self.fake.read_state()
        state["_fail_all"] = True
        self.fake.write_state(state)
        with self.assertRaises(pia_web.PIACommandError):
            self.client.connect()

        # Simulate timeout
        state["_fail_all"] = False
        state["_delay"] = 0.5
        self.fake.write_state(state)
        fast_timeout_client = pia_web.PIAClient(str(self.fake.bin_path), timeout=0.05)
        try:
            with self.assertRaises(pia_web.PIATimeoutError):
                fast_timeout_client.connect()
        finally:
            fast_timeout_client.close()


class TestRenderPage(unittest.TestCase):
    def test_html_escaping_and_ui_elements(self) -> None:
        xss = '<script>alert("xss")</script>'
        status = pia_web.PIAStatus(
            connection_state=xss,
            pub_ip='1.2.3.4" onclick="alert(1)',
            vpn_ip="10.0.0.1",
            port_forward_status="54321",
            region=xss,
            regions=(xss, "us-east"),
            protocol="wireguard",
            request_port_forward=True,
            allow_lan=False,
            debug_logging=False,
            error=xss,
        )
        flash = pia_web.FlashMessage(level="error", text=xss)
        html_out = pia_web.render_page(status, csrf_token="tok123", flash=flash)

        # Raw script tag must never appear unescaped
        self.assertNotIn("<script>alert", html_out)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_out)
        # Strict CSP compatibility: no inline event handlers or inline style attributes
        self.assertNotIn("onsubmit=", html_out)
        self.assertNotIn("style=", html_out)
        # Preserved Port Forward Port label
        self.assertIn("Port Forward Port: 54321", html_out)
        # Both background controls are reachable
        self.assertIn('action="/bg/on"', html_out)
        self.assertIn('action="/bg/off"', html_out)
        # Every POST form embeds a CSRF token
        forms = re.findall(r'<form method="POST".*?</form>', html_out, flags=re.DOTALL)
        self.assertGreaterEqual(len(forms), 8)
        for form in forms:
            self.assertIn('name="csrf_token" value="tok123"', form)


class TestHTTPServerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakePIACTLEnv()
        self.pia = pia_web.PIAClient(str(self.fake.bin_path), timeout=5.0, regions_cache_ttl=60.0)
        self.security = pia_web.SecurityManager(secret_key=b"s" * 32)
        self.server = self._start_ephemeral_server(self.security)

    def _start_ephemeral_server(
        self,
        security: pia_web.SecurityManager,
        *,
        max_concurrent: int = 4,
    ) -> pia_web.PIAHTTPServer:
        # Find an available ephemeral port safely
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = int(probe.getsockname()[1])
        cfg = pia_web.ServerConfig(
            piactl=str(self.fake.bin_path),
            host="127.0.0.1",
            port=port,
            max_concurrent_requests=max_concurrent,
        )
        srv = pia_web.PIAHTTPServer(cfg, self.pia, security)
        self._thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return srv

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)
        self.pia.close()
        self.fake.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], list[str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            header_map = {k.lower(): v for k, v in resp.getheaders()}
            set_cookies = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
            return resp.status, header_map, set_cookies, data
        finally:
            conn.close()

    def _get_session_and_csrf(self) -> tuple[str, str]:
        status, _, set_cookies, body = self._request("GET", "/")
        self.assertEqual(status, 200)
        sid_match = re.search(r"pia_sid=([^;]+)", "; ".join(set_cookies))
        self.assertIsNotNone(sid_match)
        assert sid_match is not None
        csrf_match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', body.decode("utf-8"))
        self.assertIsNotNone(csrf_match)
        assert csrf_match is not None
        return sid_match.group(1), csrf_match.group(1)

    def test_healthz_static_etag_and_security_headers(self) -> None:
        status, headers, _, body = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body.decode("utf-8")), {"status": "ok"})
        self.assertEqual(headers["server"], "pia-web")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertIn("default-src 'none'", headers["content-security-policy"])

        # Static asset caching with ETag
        s1, h1, _, css = self._request("GET", "/static/app.css")
        self.assertEqual(s1, 200)
        self.assertIn(b".card", css)
        etag = h1["etag"]
        s2, _, _, body2 = self._request("GET", "/static/app.css", headers={"If-None-Match": etag})
        self.assertEqual(s2, 304)
        self.assertEqual(body2, b"")

        # HEAD / works cleanly
        sh, hh, _, hb = self._request("HEAD", "/")
        self.assertEqual(sh, 200)
        self.assertEqual(hb, b"")
        self.assertGreater(int(hh["content-length"]), 100)

        # Method not allowed & 404
        s405, h405, _, _ = self._request("GET", "/con")
        self.assertEqual(s405, 405)
        self.assertEqual(h405["allow"], "POST")
        s404, _, _, _ = self._request("GET", "/does-not-exist")
        self.assertEqual(s404, 404)

    def test_csrf_and_origin_enforcement(self) -> None:
        # Missing CSRF token -> 403
        s1, _, _, _ = self._request("POST", "/dis", body=b"")
        self.assertEqual(s1, 403)

        sid, csrf = self._get_session_and_csrf()
        form = urlencode({"csrf_token": csrf}).encode("utf-8")

        # Cross-site Sec-Fetch-Site -> 403
        s2, _, _, _ = self._request(
            "POST",
            "/dis",
            body=form,
            headers={
                "Cookie": f"pia_sid={sid}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Sec-Fetch-Site": "cross-site",
            },
        )
        self.assertEqual(s2, 403)

        # Mismatched Origin -> 403
        s3, _, _, _ = self._request(
            "POST",
            "/dis",
            body=form,
            headers={
                "Cookie": f"pia_sid={sid}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": "https://attacker.invalid",
            },
        )
        self.assertEqual(s3, 403)

    def test_all_mutations_and_flash_flow(self) -> None:
        sid, csrf = self._get_session_and_csrf()

        def post(path: str, extra: dict[str, str] | None = None) -> tuple[int, dict[str, str], list[str]]:
            payload = {"csrf_token": csrf}
            if extra:
                payload.update(extra)
            body = urlencode(payload).encode("utf-8")
            st, hdrs, cookies, _ = self._request(
                "POST",
                path,
                body=body,
                headers={
                    "Cookie": f"pia_sid={sid}",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            return st, hdrs, cookies

        # Disconnect & verify PRG 303 + flash cookie consumed on GET /
        st, hdrs, cookies = post("/dis")
        self.assertEqual(st, 303)
        self.assertEqual(hdrs["location"], "/")
        self.assertEqual(self.fake.read_state()["connectionstate"], "Disconnected")

        flash_match = re.search(r"pia_flash=([^;]+)", "; ".join(cookies))
        self.assertIsNotNone(flash_match)
        assert flash_match is not None
        g_st, _, g_cookies, g_body = self._request(
            "GET",
            "/",
            headers={"Cookie": f"pia_sid={sid}; pia_flash={flash_match.group(1)}"},
        )
        self.assertEqual(g_st, 200)
        self.assertIn("VPN disconnect requested", g_body.decode("utf-8"))
        self.assertTrue(any("pia_flash=" in c and "Max-Age=0" in c for c in g_cookies))

        # Test remaining endpoints including both /bg/on and /bg/off
        for path, extra, key, expected in (
            ("/con", None, "connectionstate", "Connected"),
            ("/reg", {"region": "de-frankfurt"}, "region", "de-frankfurt"),
            ("/proto", {"protocol": "openvpn"}, "protocol", "openvpn"),
            ("/rpf/off", None, "requestportforward", "false"),
            ("/rpf/on", None, "requestportforward", "true"),
            ("/lan/off", None, "allowlan", "false"),
            ("/lan/on", None, "allowlan", "true"),
            ("/bg/on", None, "background", "enable"),
            ("/bg/off", None, "background", "disable"),
            ("/dbg/on", None, "debuglogging", "true"),
            ("/dbg/off", None, "debuglogging", "false"),
            ("/reset", None, "region", "auto"),
        ):
            st, _, _ = post(path, extra)
            self.assertEqual(st, 303, f"Route {path} failed")
            self.assertEqual(self.fake.read_state()[key], expected, f"State mismatch for {path}")

        # Invalid region returns error flash without mutating state
        st, _, err_cookies = post("/reg", {"region": "--malicious"})
        self.assertEqual(st, 303)
        self.assertEqual(self.fake.read_state()["region"], "auto")
        err_flash_match = re.search(r"pia_flash=([^;]+)", "; ".join(err_cookies))
        self.assertIsNotNone(err_flash_match)
        assert err_flash_match is not None
        decoded_flash = self.security.decode_flash(err_flash_match.group(1))
        self.assertIsNotNone(decoded_flash)
        assert decoded_flash is not None
        self.assertEqual(decoded_flash.level, "error")

    def test_malformed_and_oversized_post_requests(self) -> None:
        # Oversized body -> 413
        s413, _, _, _ = self._request("POST", "/con", body=b"a" * 5000)
        self.assertEqual(s413, 413)

        # Raw socket tests for negative/invalid/duplicate Content-Length and Transfer-Encoding
        def raw_exchange(raw_req: bytes) -> str:
            with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5) as sock:
                sock.sendall(raw_req)
                return sock.recv(4096).decode("utf-8", errors="replace")

        resp_neg = raw_exchange(b"POST /con HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -5\r\n\r\n")
        self.assertIn("400 Bad Request", resp_neg)

        resp_nan = raw_exchange(b"POST /con HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\n\r\n")
        self.assertIn("400 Bad Request", resp_nan)

        resp_dup = raw_exchange(
            b"POST /con HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
        )
        self.assertIn("400 Bad Request", resp_dup)

        resp_te = raw_exchange(
            b"POST /con HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        self.assertIn("411 Length Required", resp_te)

    def test_basic_auth_protection(self) -> None:
        # Shut down unauthenticated server and spin up authenticated one
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)

        auth_sec = pia_web.SecurityManager(
            secret_key=b"a" * 32,
            auth_user="ops",
            auth_password="vault-password",
        )
        self.server = self._start_ephemeral_server(auth_sec)

        # /healthz stays accessible for liveness checks
        sh, _, _, _ = self._request("GET", "/healthz")
        self.assertEqual(sh, 200)

        # UI and static assets require auth
        s401, h401, _, _ = self._request("GET", "/")
        self.assertEqual(s401, 401)
        self.assertIn("Basic", h401["www-authenticate"])

        creds = base64.b64encode(b"ops:vault-password").decode("ascii")
        s200, _, _, _ = self._request("GET", "/", headers={"Authorization": f"Basic {creds}"})
        self.assertEqual(s200, 200)

    def test_concurrency_limit_returns_503(self) -> None:
        # Exhaust all 4 semaphore slots manually and confirm server rejects with 503
        acquired = 0
        while self.server._request_semaphore.acquire(blocking=False):
            acquired += 1
        try:
            with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5) as sock:
                sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                raw = sock.recv(4096).decode("utf-8", errors="replace")
            self.assertIn("503 Service Unavailable", raw)
        finally:
            for _ in range(acquired):
                self.server._request_semaphore.release()

        # Server recovers immediately once slots are released
        st, _, _, _ = self._request("GET", "/healthz")
        self.assertEqual(st, 200)


class TestInstallScript(unittest.TestCase):
    def test_bash_syntax_is_valid(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(INSTALL_SCRIPT_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_requires_root(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("Running as root")
        result = subprocess.run(
            ["bash", str(INSTALL_SCRIPT_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Run as root", result.stderr)


if __name__ == "__main__":
    unittest.main()

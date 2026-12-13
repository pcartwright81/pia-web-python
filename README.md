# pia-web-python

A zero-dependency Python 3 port of [flamewave000/pia-web](https://github.com/flamewave000/pia-web).

Controls the PIA VPN client via `piactl` through a hardened, responsive web UI. Requires only the Python 3 standard library — no npm, no pip, no external dependencies.

## Requirements

- Python 3.9+ (pre-installed on modern Linux distros)
- `piactl` on your `PATH` (installed with the PIA desktop client)

## Install as a systemd service (Debian / Ubuntu)

Recommended (clone and inspect locally, then install):

```bash
git clone https://github.com/pcartwright81/pia-web-python.git
cd pia-web-python
sudo bash install.sh
```

Or quick remote install (with optional SHA-256 verification via `EXPECTED_SHA256`):

```bash
curl -fsSL https://raw.githubusercontent.com/pcartwright81/pia-web-python/main/install.sh | sudo bash
```

By default, `pia-web` binds to `127.0.0.1:8042` (loopback only). To expose it on your LAN with HTTP Basic Auth stored in `/etc/pia-web/env` (mode `0640`):

```bash
sudo HOST=0.0.0.0 PORT=8042 PIA_WEB_USER=admin PIA_WEB_PASSWORD='change-me' bash install.sh
```

Manage the service:

```bash
sudo systemctl status pia-web
sudo systemctl restart pia-web
sudo systemctl stop pia-web
sudo journalctl -u pia-web -f
```

## Manual usage (no install)

```bash
chmod +x pia-web.py
./pia-web.py
```

```
Options:
  --piactl PATH              Path to piactl binary (default: piactl, env: PIA_WEB_PIACTL)
  --host HOST                Host address to bind to (default: 127.0.0.1, env: PIA_WEB_HOST)
  --port PORT                TCP port to listen on (default: 8042, env: PIA_WEB_PORT)
  --timeout SECONDS          Timeout for piactl calls (default: 10.0)
  --request-timeout SECONDS  Socket timeout for HTTP clients (default: 10.0)
  --regions-cache-ttl SECS   Cache TTL for region list (default: 300.0)
  --auth-user USER           HTTP Basic Auth username (env: PIA_WEB_USER)
  --auth-password-file FILE  File containing HTTP Basic Auth password (env: PIA_WEB_PASSWORD)
  --secure-cookies           Mark cookies Secure (enable behind HTTPS reverse proxy)
  --log-level LEVEL          DEBUG, INFO, WARNING, or ERROR (default: INFO)
```

## Security Model

- **Loopback by default:** Listens on `127.0.0.1` unless explicitly configured otherwise.
- **CSRF protection:** Every state-mutating `POST` requires a stateless HMAC-SHA256 CSRF token bound to an `HttpOnly; SameSite=Strict` session cookie, plus `Origin` and `Sec-Fetch-Site` verification.
- **Optional Basic Auth:** Constant-time credential verification via `PIA_WEB_USER` / `PIA_WEB_PASSWORD` (or `--auth-password-file`).
- **Strict CSP & Escaping:** All dynamic output is HTML-escaped; CSS/JS are served from `/static/*` with zero inline scripts or styles (`default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`).
- **Input & Resource Hardening:** Strict allowlist validation on regions and protocols, 4 KiB POST body ceiling, socket timeouts, bounded request concurrency, and `piactl` execution timeouts.

## Features

| Feature | piactl command |
|---|---|
| VPN connection state (detailed) | `get connectionstate` |
| Public IP & VPN IP display | `get pubip` / `get vpnip` |
| Region selector (TTL-cached + allowlisted) | `get/set region`, `get regions` |
| Protocol selector (OpenVPN / WireGuard) | `get/set protocol` |
| Connect / Disconnect | `connect` / `disconnect` |
| Port Forward Port display | `get portforward` |
| Request port forward toggle | `get/set requestportforward` |
| Allow LAN toggle | `get/set allowlan` |
| Background mode controls (Enable / Disable) | `background enable` / `background disable` |
| Debug logging toggle | `get/set debuglogging` |
| Reset daemon settings | `resetsettings` |
| Health check endpoint | `GET /healthz` |

## Development & Testing

Run the stdlib test suite (zero external test dependencies required):

```bash
python3 -m unittest discover -s tests -v
```

## Credits

Original Node.js version by [flamewave000](https://github.com/flamewave000/pia-web).

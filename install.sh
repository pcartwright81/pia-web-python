#!/usr/bin/env bash
# install.sh -- Securely install pia-web as a hardened systemd service on Debian/Ubuntu
set -euo pipefail
umask 022

INSTALL_DIR="/opt/pia-web"
CONFIG_DIR="/etc/pia-web"
ENV_FILE="${CONFIG_DIR}/env"
SERVICE_FILE="/etc/systemd/system/pia-web.service"
SCRIPT_URL="https://raw.githubusercontent.com/pcartwright81/pia-web-python/main/pia-web.py"

PORT="${PORT:-8042}"
HOST="${HOST:-127.0.0.1}"
PIACTL_BIN="${PIACTL_BIN:-piactl}"
SERVICE_USER="${SERVICE_USER:-${SUDO_USER:-}}"
FORCE_DOWNLOAD="${FORCE_DOWNLOAD:-0}"
EXPECTED_SHA256="${EXPECTED_SHA256:-}"
ALLOW_ROOT="${ALLOW_ROOT:-0}"

TMP_SCRIPT=""
TMP_UNIT=""
TMP_ENV=""

cleanup() {
  rm -f "${TMP_SCRIPT}" "${TMP_UNIT}" "${TMP_ENV}"
}
trap cleanup EXIT

die() {
  echo "[pia-web] ERROR: $*" >&2
  exit 1
}

if [[ "${EUID}" -ne 0 ]]; then
  die "Run as root via sudo: sudo bash install.sh"
fi

# ── Prerequisite checks ──────────────────────────────────────────────────────

PYTHON_BIN="$(command -v python3 || true)"
[[ -n "${PYTHON_BIN}" ]] || die "python3 is required but was not found on PATH"
if ! "${PYTHON_BIN}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
  die "Python 3.9+ is required (found $("${PYTHON_BIN}" --version 2>&1))"
fi

command -v systemctl >/dev/null 2>&1 || die "systemctl is required (systemd host expected)"

# ── Strict input validation (prevents systemd unit injection) ────────────────

if [[ -z "${SERVICE_USER}" ]]; then
  die "Could not determine non-root service user. Set SERVICE_USER=<username>."
fi
if [[ "${SERVICE_USER}" == "root" && "${ALLOW_ROOT}" != "1" ]]; then
  die "Refusing to run web service as root. Run via sudo as a regular user or pass SERVICE_USER=<user> (or ALLOW_ROOT=1)."
fi
if [[ ! "${SERVICE_USER}" =~ ^[a-z_][a-z0-9_-]*[\$]?$ ]]; then
  die "Invalid SERVICE_USER: ${SERVICE_USER}"
fi
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  die "User does not exist: ${SERVICE_USER}"
fi
SERVICE_GROUP="$(id -gn "${SERVICE_USER}")"

if [[ ! "${PORT}" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  die "PORT must be an integer between 1 and 65535 (got: ${PORT})"
fi

if [[ ! "${HOST}" =~ ^[A-Za-z0-9._:-]+$ ]]; then
  die "Invalid HOST value: ${HOST}"
fi

if [[ ! "${PIACTL_BIN}" =~ ^[A-Za-z0-9_./-]+$ ]]; then
  die "Invalid PIACTL_BIN value: ${PIACTL_BIN}"
fi

if ! command -v "${PIACTL_BIN}" >/dev/null 2>&1 && [[ ! -x "${PIACTL_BIN}" ]]; then
  echo "[pia-web] WARNING: '${PIACTL_BIN}' was not found on PATH. Ensure PIA CLI is installed." >&2
fi

# ── Fetch / stage pia-web.py atomically ──────────────────────────────────────

TMP_SCRIPT="$(mktemp)"
BASH_SOURCE_PATH="${BASH_SOURCE[0]:-}"
LOCAL_SCRIPT=""
if [[ -n "${BASH_SOURCE_PATH}" ]]; then
  LOCAL_SCRIPT="$(cd -- "$(dirname -- "${BASH_SOURCE_PATH}")" && pwd)/pia-web.py"
fi

if [[ "${FORCE_DOWNLOAD}" != "1" && -n "${LOCAL_SCRIPT}" && -f "${LOCAL_SCRIPT}" ]]; then
  echo "[pia-web] Installing local script from ${LOCAL_SCRIPT} ..."
  cp "${LOCAL_SCRIPT}" "${TMP_SCRIPT}"
else
  command -v curl >/dev/null 2>&1 || die "curl is required to download pia-web.py"
  echo "[pia-web] Downloading pia-web.py from ${SCRIPT_URL} ..."
  curl -fsSL --proto '=https' --tlsv1.2 "${SCRIPT_URL}" -o "${TMP_SCRIPT}"
fi

if [[ -n "${EXPECTED_SHA256}" ]]; then
  if [[ ! "${EXPECTED_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    die "EXPECTED_SHA256 must be a 64-character hex SHA-256 digest"
  fi
  echo "[pia-web] Verifying SHA-256 checksum ..."
  echo "${EXPECTED_SHA256}  ${TMP_SCRIPT}" | sha256sum -c - >/dev/null
fi

echo "[pia-web] Verifying Python syntax ..."
"${PYTHON_BIN}" -B -c '
import pathlib, sys
source = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
compile(source, sys.argv[1], "exec")
' "${TMP_SCRIPT}"

# Keep executable owned by root:root (0755) so the service user cannot overwrite its own code
install -d -o root -g root -m 0755 "${INSTALL_DIR}"
install -o root -g root -m 0755 "${TMP_SCRIPT}" "${INSTALL_DIR}/pia-web.py"

# ── Optional credentials file (/etc/pia-web/env) ─────────────────────────────

systemd_env_quote() {
  local val="$1"
  val="${val//\\/\\\\}"
  val="${val//\"/\\\"}"
  printf '"%s"' "${val}"
}

if [[ -n "${PIA_WEB_USER:-}" || -n "${PIA_WEB_PASSWORD:-}" ]]; then
  if [[ -z "${PIA_WEB_USER:-}" || -z "${PIA_WEB_PASSWORD:-}" ]]; then
    die "Both PIA_WEB_USER and PIA_WEB_PASSWORD must be set to configure authentication"
  fi
  if [[ "${PIA_WEB_USER}" == *$'\n'* || "${PIA_WEB_USER}" == *$'\r'* || "${PIA_WEB_PASSWORD}" == *$'\n'* || "${PIA_WEB_PASSWORD}" == *$'\r'* ]]; then
    die "PIA_WEB_USER and PIA_WEB_PASSWORD must not contain newline or carriage-return characters"
  fi
  echo "[pia-web] Writing authentication config to ${ENV_FILE} (mode 0640) ..."
  install -d -o root -g "${SERVICE_GROUP}" -m 0750 "${CONFIG_DIR}"
  TMP_ENV="$(mktemp)"
  chmod 0600 "${TMP_ENV}"
  {
    printf 'PIA_WEB_USER=%s\n' "$(systemd_env_quote "${PIA_WEB_USER}")"
    printf 'PIA_WEB_PASSWORD=%s\n' "$(systemd_env_quote "${PIA_WEB_PASSWORD}")"
  } > "${TMP_ENV}"
  install -o root -g "${SERVICE_GROUP}" -m 0640 "${TMP_ENV}" "${ENV_FILE}"
fi

if [[ "${HOST}" != "127.0.0.1" && "${HOST}" != "::1" && "${HOST}" != "localhost" && ! -f "${ENV_FILE}" ]]; then
  echo "[pia-web] WARNING: Binding to non-loopback host '${HOST}' without authentication configured." >&2
  echo "[pia-web]          Consider setting PIA_WEB_USER and PIA_WEB_PASSWORD in ${ENV_FILE}." >&2
fi

# ── Write hardened systemd unit atomically ───────────────────────────────────

echo "[pia-web] Writing hardened systemd unit to ${SERVICE_FILE} ..."
TMP_UNIT="$(mktemp)"
cat > "${TMP_UNIT}" << EOF
[Unit]
Description=PIA Remote Web UI
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
EnvironmentFile=-${ENV_FILE}
ExecStart=${PYTHON_BIN} ${INSTALL_DIR}/pia-web.py --host ${HOST} --port ${PORT} --piactl ${PIACTL_BIN}
Restart=on-failure
RestartSec=5
TimeoutStopSec=15

# Security hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
MemoryMax=128M
TasksMax=64

[Install]
WantedBy=multi-user.target
EOF

install -o root -g root -m 0644 "${TMP_UNIT}" "${SERVICE_FILE}"

echo "[pia-web] Enabling and starting service ..."
systemctl daemon-reload
systemctl enable pia-web
systemctl restart pia-web

DISPLAY_HOST="${HOST}"
if [[ "${HOST}" == "0.0.0.0" ]]; then
  IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  DISPLAY_HOST="${IP:-<your-server-ip>}"
elif [[ "${HOST}" == *:* ]]; then
  DISPLAY_HOST="[${HOST}]"
fi

echo ""
echo "✔ pia-web installed and running!"
echo "  Open http://${DISPLAY_HOST}:${PORT} in your browser."
echo ""
echo "  Manage with:"
echo "    sudo systemctl status pia-web"
echo "    sudo systemctl restart pia-web"
echo "    sudo systemctl stop pia-web"
echo "    sudo journalctl -u pia-web -f"
echo ""
echo "  Custom install examples:"
echo "    sudo PORT=9090 bash install.sh"
echo "    sudo HOST=0.0.0.0 PIA_WEB_USER=admin PIA_WEB_PASSWORD='strong-password' bash install.sh"

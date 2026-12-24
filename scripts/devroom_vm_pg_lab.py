"""Fixed Ubuntu PostgreSQL 14.24 ARM64 LAB oracle for devroom-vm-job-v1."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time


RECIPE_ID = 'ubuntu-qga-pg1424-lab'
EXPECTED_TASK_ID = 'AUDIT-V2-UBUNTU-PG'
RETRY_TASK_ID = 'AUDIT-V2-UBUNTU-PG-RETRY'
DEPS_TASK_ID = 'AUDIT-V2-UBUNTU-PG-DEPS'
DEPS_VERIFY_TASK_ID = 'AUDIT-V2-UBUNTU-PG-DEPS-VERIFY'
DEPS_TASK_IDS = frozenset({DEPS_TASK_ID, DEPS_VERIFY_TASK_ID})
ALLOWED_TASK_IDS = frozenset({EXPECTED_TASK_ID, RETRY_TASK_ID}) | DEPS_TASK_IDS
EXPECTED_PROJECT_ID = 'room-demo-000000000001'
EXPECTED_RUNNER_UUID = '00000001-1234-4ABC-8000-000000000001'
EXPECTED_LAB_ENVIRONMENT = 'utm-ubuntu'
EXPECTED_PLATFORM = 'ubuntu'
EXPECTED_ARCH = 'arm64'
SUMMARY_NAME = 'postgresql-lab-summary.json'
POSTGRES_VERSION = '14.24'
POSTGRES_VERSION_NUM = 140024
ARCHIVE_URL = 'https://ftp.postgresql.org/pub/source/v14.24/postgresql-14.24.tar.bz2'
ARCHIVE_SHA256 = 'a7fa7ed3d558172355f51406097a7bd4f6b473be80f311ef7cda96bf383d8897'
ARCHIVE_BYTES = 22648062
ORIGINAL_RUNNER_SCRIPT_SHA256 = (
    'ddb520262d3f59d139b6e9884c60c98aa8d8e1c1e29e3b46db9a1cab030db7a4'
)
ORIGINAL_RUNNER_SCRIPT_BYTES = 11033
ARCHIVE_NAME = 'postgresql-14.24.tar.bz2'
ARCHIVE_INPUT_PATH = 'inputs/postgresql-14.24.tar.bz2'
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
TRANSFER_CHUNK_BYTES = 1024 * 1024
TRANSFER_ATTEMPTS = 3
TRANSFER_TIMEOUT_SECONDS = 20
MAX_PROCESS_CMDLINE_BYTES = 4 * 1024 * 1024
DEPENDENCY_SOURCE = 'https://ports.ubuntu.com/ubuntu-ports'
DEPENDENCY_SUITE = 'noble'
DEPENDENCY_COMPONENT = 'main'
DEPENDENCY_ARCH = 'arm64'
DEPENDENCY_KEYRING = '/usr/share/keyrings/ubuntu-archive-keyring.gpg'
PACKAGE_VERSIONS = {
    'make': '4.3-4.1build2',
    'bzip2': '1.0.8-5.1',
    'libssl-dev': '3.0.13-0ubuntu3',
}
PACKAGE_SHA256 = {
    'make': '3bbbf5d426bc68fc232fc4e20f135aaf3eb76a514839acf82eeffa0dce9c81d4',
    'bzip2': 'beb46a881ba69d7566f76049ae51ef6ed4ce5ebfa6282e58e729d74cf8304dc9',
    'libssl-dev': '6de1d5fba4be658601fa100af502d968158409e2b256fd12cbc18e093bc69240',
}
PACKAGE_ORDER = ('make', 'bzip2', 'libssl-dev')
PACKAGE_NAMES = frozenset(PACKAGE_VERSIONS)
VM_JOB_KEYS = frozenset({'recipe', 'protocol', 'expires_at', 'outputs', 'pinned_inputs'})
PINNED_INPUT_KEYS = frozenset({'name', 'path', 'sha256'})
EXPECTED_OUTPUTS = [SUMMARY_NAME]
MAX_SUMMARY_BYTES = 8 * 1024
NOBODY_UID = 65534
NOBODY_GID = 65534
WORKSPACE_PREFIX = f'/tmp/PHONG-DEV-{EXPECTED_TASK_ID}-A'
WORKSPACE_NAME_RE = re.compile(
    rf'/tmp/PHONG-DEV-{re.escape(EXPECTED_TASK_ID)}-A[1-9][0-9]*-[0-9a-f]{{16}}\Z'
)
DEPS_WORKSPACE_PREFIX = f'/tmp/PHONG-DEV-{DEPS_TASK_ID}-A'
DEPS_WORKSPACE_NAME_RE = re.compile(
    rf'/tmp/PHONG-DEV-{re.escape(DEPS_TASK_ID)}-A[1-9][0-9]*-[0-9a-f]{{16}}\Z'
)
SUMMARY_KEYS = frozenset({
    'architecture',
    'invalid_ca_rejected',
    'invalid_host_rejected',
    'postgres_version',
    'postgres_version_num',
    'recipe',
    'restart_persistence',
    'schema_version',
    'source',
    'ssl',
    'status',
    'tls_only',
})
DEPS_SUMMARY_KEYS = SUMMARY_KEYS | {'dependencies'}
DEPENDENCY_PROVENANCE_KEYS = frozenset({'source', 'suite', 'component', 'packages'})


class PgLabError(RuntimeError):
    pass


def validate_packet(packet, *, expected_uuid, expected_env):
    """Reject every recipe input except the fixed packet contract."""
    if expected_uuid != EXPECTED_RUNNER_UUID or expected_env != EXPECTED_LAB_ENVIRONMENT:
        raise PgLabError('PG_LAB_RECIPE_ENVIRONMENT_MISMATCH')
    if not isinstance(packet, dict):
        raise PgLabError('INVALID_PG_LAB_PACKET')
    task_id = packet.get('task_id')
    if (not isinstance(task_id, str) or task_id not in ALLOWED_TASK_IDS
            or packet.get('project_id') != EXPECTED_PROJECT_ID):
        raise PgLabError('PG_LAB_SCOPE_MISMATCH')
    if packet.get('role') != 'qa':
        raise PgLabError('PG_LAB_QA_ROLE_REQUIRED')
    lab = packet.get('lab')
    if (not isinstance(lab, dict) or lab.get('runner') != expected_uuid
            or not isinstance(expected_env, str) or not expected_env):
        raise PgLabError('PG_LAB_RECIPIENT_MISMATCH')
    vm_job = packet.get('vm_job')
    if not isinstance(vm_job, dict):
        raise PgLabError('PG_LAB_VM_JOB_KEYS')
    if 'pinned_inputs' not in vm_job:
        raise PgLabError('PG_LAB_PINNED_INPUT_REQUIRED')
    if set(vm_job) != VM_JOB_KEYS:
        raise PgLabError('PG_LAB_VM_JOB_KEYS')
    if vm_job.get('recipe') != RECIPE_ID or vm_job.get('protocol') != 'devroom-vm-job-v1':
        raise PgLabError('PG_LAB_RECIPE_MISMATCH')
    if vm_job.get('outputs') != EXPECTED_OUTPUTS:
        raise PgLabError('PG_LAB_OUTPUT_MISMATCH')
    if not isinstance(vm_job.get('expires_at'), str) or not vm_job['expires_at']:
        raise PgLabError('PG_LAB_EXPIRY_REQUIRED')
    pinned = vm_job.get('pinned_inputs')
    if not isinstance(pinned, list) or len(pinned) != 1:
        raise PgLabError('PG_LAB_PINNED_INPUT_REQUIRED')
    item = pinned[0]
    if not isinstance(item, dict) or set(item) != PINNED_INPUT_KEYS:
        raise PgLabError('PG_LAB_PINNED_INPUT_SHAPE')
    if item != {
        'name': ARCHIVE_NAME,
        'path': ARCHIVE_INPUT_PATH,
        'sha256': ARCHIVE_SHA256,
    }:
        raise PgLabError('PG_LAB_PINNED_INPUT_MISMATCH')
    return True


def _workspace_path(packet):
    """Keep historical retries fixed and isolate the dependency alias."""
    task_id = DEPS_TASK_ID if packet['task_id'] in DEPS_TASK_IDS else EXPECTED_TASK_ID
    return f"/tmp/PHONG-DEV-{task_id}-A{packet['attempt']}-{secrets.token_hex(8)}"


def _runner_for_packet(packet):
    if packet['task_id'] in DEPS_TASK_IDS:
        return DEPS_RUNNER, DEPS_RUNNER_SHA256
    return GUEST_SCRIPT, GUEST_SCRIPT_SHA256


# Both registered recipes must produce byte-identical payloads to their approved versions.
_PG_TLS_AND_RESTART = r'''"$OPENSSL" genrsa -out "$STATE/ca.key" 2048 >/dev/null 2>&1 || write_error CA_KEY_GENERATION_FAILED
"$OPENSSL" req -x509 -new -sha256 -days 1 -key "$STATE/ca.key" -out "$STATE/ca.crt" \
  -subj '/CN=PHONG-DEV-PG-LAB-CA' >/dev/null 2>&1 || write_error CA_CERTIFICATE_GENERATION_FAILED
"$OPENSSL" req -new -newkey rsa:2048 -nodes -sha256 -keyout "$STATE/server.key" \
  -out "$STATE/server.csr" -subj '/CN=localhost' >/dev/null 2>&1 \
  || write_error SERVER_KEY_GENERATION_FAILED
cat >"$STATE/server-ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
"$OPENSSL" x509 -req -sha256 -days 1 -in "$STATE/server.csr" -CA "$STATE/ca.crt" \
  -CAkey "$STATE/ca.key" -CAcreateserial -extfile "$STATE/server-ext.cnf" \
  -out "$STATE/server.crt" >/dev/null 2>&1 || write_error SERVER_CERTIFICATE_GENERATION_FAILED
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -keyout "$STATE/wrong-ca.key" \
  -out "$STATE/wrong-ca.crt" -subj '/CN=PHONG-DEV-WRONG-CA' >/dev/null 2>&1 \
  || write_error WRONG_CA_GENERATION_FAILED
chmod 600 -- "$STATE/ca.key" "$STATE/server.key" "$STATE/wrong-ca.key" \
  || write_error CERTIFICATE_KEY_PERMISSIONS_FAILED

"$INITDB" -D "$DATA" -U lab --auth=trust --no-locale --encoding=UTF8 \
  >"$STATE/initdb.log" 2>&1 || write_error INITDB_FAILED
cat >>"$DATA/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1,127.0.0.2'
port = $PORT
unix_socket_directories = '$SOCKET'
ssl = on
ssl_cert_file = '$STATE/server.crt'
ssl_key_file = '$STATE/server.key'
password_encryption = 'scram-sha-256'
log_statement = 'none'
EOF
cat >"$DATA/pg_hba.conf" <<'EOF'
local all lab trust
hostssl all all 127.0.0.0/8 scram-sha-256
EOF

"$PG_CTL" -D "$DATA" -l "$STATE/postgres.log" -o "-p $PORT" -w -t 30 start \
  >/dev/null 2>&1 || write_error POSTGRESQL_FIRST_START_FAILED
PG_STARTED=1
DB_PASS='lab-fixed-synthetic-only'
PGPASSWORD="$DB_PASS" "$PSQL" -h "$SOCKET" -p "$PORT" -U lab -d postgres \
  -v ON_ERROR_STOP=1 -c "ALTER ROLE lab PASSWORD '$DB_PASS'" >/dev/null 2>&1 \
  || write_error SYNTHETIC_ROLE_SETUP_FAILED

TLS_CONN="host=localhost port=$PORT dbname=postgres user=lab sslmode=verify-full sslrootcert=$STATE/ca.crt"
TLS_ROW=$(PGPASSWORD="$DB_PASS" "$PSQL" "$TLS_CONN" -AtX -v ON_ERROR_STOP=1 \
  -c "SELECT current_setting('ssl'), current_setting('server_version'), current_setting('server_version_num')") \
  || write_error POSTGRESQL_VERIFY_FULL_FAILED
[ "$TLS_ROW" = "on|14.24|140024" ] || write_error POSTGRESQL_TLS_VERSION_MISMATCH
VERSION_ROW=$(PGPASSWORD="$DB_PASS" "$PSQL" "$TLS_CONN" -AtX -v ON_ERROR_STOP=1 -c 'SELECT version()') \
  || write_error POSTGRESQL_VERSION_QUERY_FAILED
case "$VERSION_ROW" in
    *aarch64*) ;;
    *) write_error POSTGRESQL_ARCHITECTURE_MISMATCH ;;
esac

if PGPASSWORD="$DB_PASS" "$PSQL" "host=127.0.0.2 port=$PORT dbname=postgres user=lab sslmode=verify-full sslrootcert=$STATE/ca.crt" \
   -AtX -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
    write_error INVALID_HOST_ACCEPTED
fi
if PGPASSWORD="$DB_PASS" "$PSQL" "host=localhost port=$PORT dbname=postgres user=lab sslmode=verify-full sslrootcert=$STATE/wrong-ca.crt" \
   -AtX -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
    write_error INVALID_CA_ACCEPTED
fi
if PGPASSWORD="$DB_PASS" "$PSQL" "host=localhost port=$PORT dbname=postgres user=lab sslmode=disable" \
   -AtX -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
    write_error UNENCRYPTED_CONNECTION_ACCEPTED
fi

PGPASSWORD="$DB_PASS" "$PSQL" "$TLS_CONN" -AtX -v ON_ERROR_STOP=1 \
  -c "CREATE TABLE lab_persistence(marker text); INSERT INTO lab_persistence VALUES ('pg1424-restart')" \
  >/dev/null 2>&1 || write_error SYNTHETIC_DATA_WRITE_FAILED
"$PG_CTL" -D "$DATA" -m fast -w -t 20 stop >/dev/null 2>&1 \
  || write_error POSTGRESQL_FIRST_STOP_FAILED
PG_STARTED=0
if "$PG_CTL" -D "$DATA" status >/dev/null 2>&1; then
    write_error POSTGRESQL_FIRST_STOP_NOT_VERIFIED
fi

"$PG_CTL" -D "$DATA" -l "$STATE/postgres.log" -o "-p $PORT" -w -t 30 start \
  >/dev/null 2>&1 || write_error POSTGRESQL_RESTART_FAILED
PG_STARTED=1
MARKER=$(PGPASSWORD="$DB_PASS" "$PSQL" "$TLS_CONN" -AtX -v ON_ERROR_STOP=1 \
  -c 'SELECT marker FROM lab_persistence') || write_error SYNTHETIC_DATA_READ_FAILED
[ "$MARKER" = pg1424-restart ] || write_error SYNTHETIC_DATA_RESTART_MISMATCH
POST_RESTART=$(PGPASSWORD="$DB_PASS" "$PSQL" "$TLS_CONN" -AtX -v ON_ERROR_STOP=1 \
  -c "SELECT current_setting('ssl'), current_setting('server_version'), current_setting('server_version_num')") \
  || write_error POSTGRESQL_RESTART_VERIFY_FULL_FAILED
[ "$POST_RESTART" = "on|14.24|140024" ] || write_error POSTGRESQL_RESTART_TLS_VERSION_MISMATCH

"$PG_CTL" -D "$DATA" -m fast -w -t 20 stop >/dev/null 2>&1 \
  || write_error POSTGRESQL_FINAL_STOP_FAILED
PG_STARTED=0
if "$PG_CTL" -D "$DATA" status >/dev/null 2>&1; then
    write_error POSTGRESQL_FINAL_STOP_NOT_VERIFIED
fi

write_pass || write_error SUMMARY_WRITE_FAILED
exit 0
'''


GUEST_SCRIPT = r'''#!/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
WORK=${1:-}
STAGE=${2:-entry}
unset PG_LAB_NETNS_READY PG_LAB_STAGE
STATE=
ARCHIVE=
SUMMARY=
PG_BINDIR=
DATA=
PG_CTL=
PSQL=
PG_STARTED=0
SOURCE=

write_error() {
    code=$1
    case "$code" in
        *[!A-Z0-9_]*) code=UNEXPECTED_GUEST_ERROR ;;
    esac
    if [ -n "$SUMMARY" ] && [ -d "$WORK" ] && [ ! -L "$WORK" ]; then
        tmp="$STATE/.summary-error-$$"
        (umask 077; printf '{"error":"%s","schema_version":1,"status":"ERROR"}\n' "$code" >"$tmp") || true
        mv -f -- "$tmp" "$SUMMARY" || true
    fi
    exit 1
}

write_pass() {
    tmp="$STATE/.summary-pass-$$"
    (umask 077; printf '%s\n' \
      '{"architecture":"aarch64","invalid_ca_rejected":true,"invalid_host_rejected":true,"postgres_version":"14.24","postgres_version_num":140024,"recipe":"ubuntu-qga-pg1424-lab","restart_persistence":true,"schema_version":1,"source":"'"$SOURCE"'","ssl":true,"status":"PASS","tls_only":true}' \
      >"$tmp") || return 1
    mv -f -- "$tmp" "$SUMMARY" || return 1
}

stop_postgres() {
    if [ "$PG_STARTED" = 1 ] && [ -n "$PG_CTL" ] && [ -d "$DATA" ]; then
        "$PG_CTL" -D "$DATA" -m immediate -w -t 15 stop >/dev/null 2>&1 || true
        "$PG_CTL" -D "$DATA" status >/dev/null 2>&1 && return 1
        PG_STARTED=0
    fi
    return 0
}

on_exit() {
    stop_postgres || true
}
trap on_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

case "$WORK" in
    /tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-A[1-9]*-????????????????) ;;
    *) exit 1 ;;
esac
[ -d "$WORK" ] && [ ! -L "$WORK" ] || exit 1
STATE="$WORK/state"
ARCHIVE="$WORK/postgresql-14.24.tar.bz2"
SUMMARY="$STATE/postgresql-lab-summary.json"
[ -d "$STATE" ] && [ ! -L "$STATE" ] || exit 1
[ -f "$ARCHIVE" ] && [ ! -L "$ARCHIVE" ] || write_error PINNED_ARCHIVE_MISSING
[ -f "$0" ] && [ ! -L "$0" ] || write_error RUNNER_SCRIPT_MISSING
[ "$(/usr/bin/stat -c '%u:%a' -- "$WORK" "$ARCHIVE" "$0" "$STATE")" = \
  '0:755
0:444
0:444
65534:700' ] || write_error GUEST_WORKSPACE_MISMATCH

case "$STAGE" in
    entry|netns|nobody) ;;
    *) exit 1 ;;
esac

if [ "$STAGE" = entry ]; then
    TIMEOUT=$(command -v timeout || true)
    UNSHARE=$(command -v unshare || true)
    [ -n "$TIMEOUT" ] && [ -n "$UNSHARE" ] \
      || write_error SYSTEM_DEPENDENCIES_MISSING
    exec "$TIMEOUT" --kill-after=10s 460s "$UNSHARE" --net -- \
      /bin/sh "$0" "$WORK" netns
fi

if [ "$STAGE" = netns ]; then
    IP=$(command -v ip || true)
    SETPRIV=$(command -v setpriv || true)
    [ -n "$IP" ] && [ -x "$SETPRIV" ] || write_error SYSTEM_DEPENDENCIES_MISSING
    [ "$(/usr/bin/stat -c '%u:%a' -- "$WORK")" = '0:755' ] || write_error GUEST_WORKSPACE_MISMATCH
    LINKS=$("$IP" -o link show 2>/dev/null | /usr/bin/wc -l)
    [ "$LINKS" = 1 ] || write_error NETWORK_NAMESPACE_NOT_LOOPBACK_ONLY
    "$IP" link set lo up || write_error LOOPBACK_CONFIGURATION_FAILED
    [ "$("$IP" -o link show | /usr/bin/wc -l)" = 1 ] || write_error NETWORK_NAMESPACE_CHANGED
    "$IP" -o link show | /usr/bin/grep -q ' lo:' || write_error LOOPBACK_NOT_AVAILABLE
    exec "$SETPRIV" --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- \
      /bin/sh "$0" "$WORK" nobody
fi

[ "$(/usr/bin/id -u)" = 65534 ] || write_error GUEST_IDENTITY_MISMATCH
ARCH=$(/usr/bin/uname -m 2>/dev/null || true)
[ "$ARCH" = aarch64 ] || write_error GUEST_ARCHITECTURE_MISMATCH
OPENSSL=$(command -v openssl || true)
[ -n "$OPENSSL" ] || write_error SYSTEM_DEPENDENCIES_MISSING

TAR=$(command -v tar || true)
SHA=$(command -v sha256sum || true)
MAKE=$(command -v make || true)
CC=$(command -v gcc || command -v cc || true)
TIMEOUT=$(command -v timeout || true)
PYTHON=$(command -v python3 || true)
BZIP2=$(command -v bzip2 || true)
[ -n "$TAR" ] && [ -n "$SHA" ] && [ -n "$MAKE" ] \
  && [ -n "$CC" ] && [ -n "$TIMEOUT" ] && [ -n "$PYTHON" ] && [ -n "$BZIP2" ] \
  && [ -r /usr/include/openssl/ssl.h ] \
  || write_error SYSTEM_DEPENDENCIES_MISSING
observed=$("$SHA" -- "$ARCHIVE" | /usr/bin/awk '{print $1}')
[ "$observed" = a7fa7ed3d558172355f51406097a7bd4f6b473be80f311ef7cda96bf383d8897 ] \
  || write_error OFFICIAL_ARCHIVE_SHA256_MISMATCH
mkdir -m 700 -- "$STATE/src" || write_error GUEST_WORKSPACE_CREATE_FAILED
"$TAR" -xjf "$ARCHIVE" -C "$STATE/src" || write_error OFFICIAL_ARCHIVE_EXTRACT_FAILED
SRC="$STATE/src/postgresql-14.24"
[ -d "$SRC" ] && [ ! -L "$SRC" ] || write_error SOURCE_DIRECTORY_MISMATCH
(
    cd "$SRC" || exit 90
    CC="$CC" "$TIMEOUT" --kill-after=10s 150s ./configure \
      --prefix="$STATE/install" --with-openssl --without-readline --without-zlib \
      >"$STATE/configure.log" 2>&1
) || write_error POSTGRESQL_CONFIGURE_FAILED
"$TIMEOUT" --kill-after=10s 300s "$MAKE" -C "$SRC" -j2 >"$STATE/make.log" 2>&1 \
  || write_error POSTGRESQL_BUILD_FAILED
"$TIMEOUT" --kill-after=10s 90s "$MAKE" -C "$SRC" install >"$STATE/install.log" 2>&1 \
  || write_error POSTGRESQL_INSTALL_FAILED
PG_BINDIR="$STATE/install/bin"
SOURCE=official-source

POSTGRES="$PG_BINDIR/postgres"
INITDB="$PG_BINDIR/initdb"
PG_CTL="$PG_BINDIR/pg_ctl"
PSQL="$PG_BINDIR/psql"
for binary in "$POSTGRES" "$INITDB" "$PG_CTL" "$PSQL"; do
    [ -x "$binary" ] || write_error POSTGRESQL_BINARY_MISSING
done
observed=$("$POSTGRES" --version 2>/dev/null | /usr/bin/awk '{print $3}')
[ "$observed" = 14.24 ] || write_error POSTGRESQL_VERSION_MISMATCH

PYTHON=$(command -v python3 || true)
TIMEOUT=$(command -v timeout || true)
[ -n "$PYTHON" ] && [ -n "$TIMEOUT" ] || write_error SYSTEM_DEPENDENCIES_MISSING
PORT=$("$PYTHON" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()') \
  || write_error LOOPBACK_PORT_SELECTION_FAILED
case "$PORT" in
    ''|*[!0-9]*) write_error LOOPBACK_PORT_SELECTION_FAILED ;;
esac
[ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] || write_error LOOPBACK_PORT_SELECTION_FAILED

DATA="$STATE/data"
SOCKET="$STATE/socket"
mkdir -m 700 -- "$DATA" "$SOCKET" "$STATE/home" || write_error GUEST_WORKSPACE_CREATE_FAILED

''' + _PG_TLS_AND_RESTART
GUEST_SCRIPT_SHA256 = hashlib.sha256(GUEST_SCRIPT.encode()).hexdigest()


DEPS_RUNNER = r'''#!/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
IFS=''' + "' \t" + r'''
'
unset APT_CONFIG DEBIAN_FRONTEND DPKG_ADMINDIR DPKG_ROOT HOME NETRC \
  TMPDIR http_proxy https_proxy ftp_proxy all_proxy no_proxy \
  HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY
WORK=${1:-}
STAGE=${2:-entry}
STATE=
SUMMARY=
SOURCE=
DEPS_PACKAGES_JSON='[]'

write_error() {
    code=$1
    case "$code" in
        *[!A-Z0-9_]*) code=UNEXPECTED_GUEST_ERROR ;;
    esac
    if [ -n "$SUMMARY" ] && [ -d "$WORK" ] && [ ! -L "$WORK" ]; then
        tmp="$STATE/.summary-error-$$"
        (umask 077; printf '{"error":"%s","schema_version":1,"status":"ERROR"}\n' "$code" >"$tmp") \
          || true
        mv -f -- "$tmp" "$SUMMARY" || true
    fi
    exit 1
}

stop_postgres() {
    if [ "${PG_STARTED:-0}" = 1 ] && [ -n "${PG_CTL:-}" ] && [ -d "${DATA:-}" ]; then
        "$PG_CTL" -D "$DATA" -m immediate -w -t 15 stop >/dev/null 2>&1 || true
        "$PG_CTL" -D "$DATA" status >/dev/null 2>&1 && return 1
        PG_STARTED=0
    fi
    return 0
}

on_exit() {
    stop_postgres || true
}
trap on_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

case "$WORK" in
    /tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-DEPS-A[1-9]*-????????????????) ;;
    *) exit 1 ;;
esac
[ -d "$WORK" ] && [ ! -L "$WORK" ] || exit 1
STATE="$WORK/state"
ARCHIVE="$WORK/postgresql-14.24.tar.bz2"
SUMMARY="$STATE/postgresql-lab-summary.json"
DEPS="$STATE/deps"
DEPENDENCY_MANIFEST="$STATE/dependency-packages.json"
[ -d "$STATE" ] && [ ! -L "$STATE" ] || exit 1
[ -f "$ARCHIVE" ] && [ ! -L "$ARCHIVE" ] || write_error PINNED_ARCHIVE_MISSING
[ -f "$0" ] && [ ! -L "$0" ] || write_error RUNNER_SCRIPT_MISSING
[ "$(/usr/bin/stat -c '%u:%a' -- "$WORK" "$ARCHIVE" "$0" "$STATE")" = \
  '0:755
0:444
0:444
65534:700' ] || write_error GUEST_WORKSPACE_MISMATCH

case "$STAGE" in
    entry|acquire|netns|isolated) ;;
    *) exit 1 ;;
esac

write_pass() {
    packages=$(cat -- "$DEPENDENCY_MANIFEST") || return 1
    case "$packages" in
        \[*\]) ;;
        *) return 1 ;;
    esac
    tmp="$STATE/.summary-pass-$$"
    (umask 077; printf '%s\n' \
      '{"architecture":"aarch64","dependencies":{"component":"main","packages":'"$packages"',"source":"https://ports.ubuntu.com/ubuntu-ports","suite":"noble"},"invalid_ca_rejected":true,"invalid_host_rejected":true,"postgres_version":"14.24","postgres_version_num":140024,"recipe":"ubuntu-qga-pg1424-lab","restart_persistence":true,"schema_version":1,"source":"official-source","ssl":true,"status":"PASS","tls_only":true}' \
      >"$tmp") || return 1
    mv -f -- "$tmp" "$SUMMARY" || return 1
}

if [ "$STAGE" = entry ]; then
    [ "$(/usr/bin/id -u)" = 0 ] || write_error GUEST_ROOT_IDENTITY_MISMATCH
    TIMEOUT=$(command -v timeout || true)
    UNSHARE=$(command -v unshare || true)
    IP=$(command -v ip || true)
    SETPRIV=$(command -v setpriv || true)
    PYTHON=$(command -v python3 || true)
    [ -n "$TIMEOUT" ] || write_error DEPENDENCY_TIMEOUT_MISSING
    [ -n "$UNSHARE" ] || write_error DEPENDENCY_UNSHARE_MISSING
    [ -n "$IP" ] || write_error DEPENDENCY_IP_MISSING
    [ -n "$SETPRIV" ] || write_error DEPENDENCY_SETPRIV_MISSING
    [ -n "$PYTHON" ] || write_error DEPENDENCY_PYTHON3_MISSING
    "$TIMEOUT" --kill-after=10s 240s "$SETPRIV" \
      --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- \
      /bin/sh "$0" "$WORK" acquire \
      || { rc=$?; [ "$rc" = 124 ] && write_error DEPENDENCY_ACQUISITION_TIMEOUT; exit 1; }
    exec "$TIMEOUT" --kill-after=10s 720s "$UNSHARE" --net -- \
      /bin/sh "$0" "$WORK" netns
fi

if [ "$STAGE" = acquire ]; then
    [ "$(/usr/bin/id -u)" = 65534 ] || write_error GUEST_IDENTITY_MISMATCH
    ARCH=$(/usr/bin/uname -m 2>/dev/null || true)
    [ "$ARCH" = aarch64 ] || write_error GUEST_ARCHITECTURE_MISMATCH
    APT_GET=$(command -v apt-get || true)
    APT_CACHE=$(command -v apt-cache || true)
    DPKG_DEB=$(command -v dpkg-deb || true)
    SHA=$(command -v sha256sum || true)
    ENV=$(command -v env || true)
    [ -n "$APT_GET" ] || write_error DEPENDENCY_APT_GET_MISSING
    [ -n "$APT_CACHE" ] || write_error DEPENDENCY_APT_CACHE_MISSING
    [ -n "$DPKG_DEB" ] || write_error DEPENDENCY_DPKG_DEB_MISSING
    [ -n "$SHA" ] || write_error DEPENDENCY_SHA256SUM_MISSING
    [ -n "$ENV" ] || write_error DEPENDENCY_ENV_MISSING
    [ -f /usr/share/keyrings/ubuntu-archive-keyring.gpg ] \
      || write_error DEPENDENCY_ARCHIVE_KEYRING_MISSING

    MISSING=
    [ -n "$(command -v make || true)" ] || MISSING="$MISSING make"
    [ -n "$(command -v bzip2 || true)" ] || MISSING="$MISSING bzip2"
    [ -r /usr/include/openssl/ssl.h ] || MISSING="$MISSING libssl-dev"
    if [ -z "$MISSING" ]; then
        (umask 077; printf '[]\n' >"$DEPENDENCY_MANIFEST") \
          || write_error DEPENDENCY_MANIFEST_WRITE_FAILED
        exit 0
    fi

    APT_ROOT="$STATE/apt"
    APT_CONF="$APT_ROOT/apt.conf"
    APT_SOURCES="$APT_ROOT/sources.list"
    APT_DL="$APT_ROOT/downloads"
    DEP_ROOT="$DEPS/root"
    mkdir -m 700 -p -- "$APT_ROOT/state/lists/partial" "$APT_ROOT/cache/archives/partial" \
      "$APT_ROOT/log" "$APT_ROOT/tmp" "$APT_DL" "$DEP_ROOT" "$STATE/home" \
      || write_error DEPENDENCY_SCRATCH_CREATE_FAILED
    cat >"$APT_SOURCES" <<'EOF'
deb [arch=arm64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://ports.ubuntu.com/ubuntu-ports noble main
EOF
    cat >"$APT_CONF" <<EOF
Dir::Etc::main "$APT_CONF";
Dir::Etc::parts "-";
Dir::Etc::sourcelist "$APT_SOURCES";
Dir::Etc::sourceparts "-";
Dir::Etc::preferencesparts "-";
Dir::State "$APT_ROOT/state";
Dir::State::lists "$APT_ROOT/state/lists";
Dir::Cache "$APT_ROOT/cache";
Dir::Cache::archives "$APT_ROOT/cache/archives";
Dir::Log "$APT_ROOT/log";
APT::Get::List-Cleanup "false";
Acquire::http::Proxy "";
Acquire::https::Proxy "";
Acquire::ftp::Proxy "";
Acquire::Retries "0";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
APT::Get::AllowUnauthenticated "false";
EOF
    chmod 600 -- "$APT_SOURCES" "$APT_CONF" || write_error DEPENDENCY_SCRATCH_PERMISSIONS_FAILED
    "$ENV" -i PATH="$PATH" HOME="$STATE/home" TMPDIR="$APT_ROOT/tmp" LC_ALL=C \
      APT_CONFIG="$APT_CONF" DEBIAN_FRONTEND=noninteractive \
      "$APT_GET" -o Debug::NoLocking=true update >"$APT_ROOT/update.log" 2>&1 \
      || write_error DEPENDENCY_APT_UPDATE_FAILED

    version_for() {
        case "$1" in
            make) printf '%s\n' '4.3-4.1build2' ;;
            bzip2) printf '%s\n' '1.0.8-5.1' ;;
            libssl-dev) printf '%s\n' '3.0.13-0ubuntu3' ;;
            *) return 1 ;;
        esac
    }

    hash_for() {
        case "$1" in
            make) printf '%s\n' '3bbbf5d426bc68fc232fc4e20f135aaf3eb76a514839acf82eeffa0dce9c81d4' ;;
            bzip2) printf '%s\n' 'beb46a881ba69d7566f76049ae51ef6ed4ce5ebfa6282e58e729d74cf8304dc9' ;;
            libssl-dev) printf '%s\n' '6de1d5fba4be658601fa100af502d968158409e2b256fd12cbc18e093bc69240' ;;
            *) return 1 ;;
        esac
    }

    PACKAGES_JSON='[]'
    for package in $MISSING; do
        version=$(version_for "$package") || write_error DEPENDENCY_PACKAGE_NOT_ALLOWED
        pinned_sha=$(hash_for "$package") || write_error DEPENDENCY_PACKAGE_NOT_ALLOWED
        metadata=$("$ENV" -i PATH="$PATH" HOME="$STATE/home" TMPDIR="$APT_ROOT/tmp" \
          LC_ALL=C APT_CONFIG="$APT_CONF" DEBIAN_FRONTEND=noninteractive \
          "$APT_CACHE" show "$package=$version") \
          || write_error DEPENDENCY_PACKAGE_METADATA_MISSING
        count=$(printf '%s\n' "$metadata" | /usr/bin/grep -c '^SHA256: ' || true)
        [ "$count" = 1 ] || write_error DEPENDENCY_PACKAGE_METADATA_AMBIGUOUS
        expected_sha=$(printf '%s\n' "$metadata" | /usr/bin/awk '/^SHA256: /{print $2; exit}')
        expected_arch=$(printf '%s\n' "$metadata" | /usr/bin/awk '/^Architecture: /{print $2; exit}')
        pool_path=$(printf '%s\n' "$metadata" | /usr/bin/awk '/^Filename: /{print $2; exit}')
        [ "$expected_arch" = arm64 ] || write_error DEPENDENCY_PACKAGE_ARCHITECTURE_MISMATCH
        [ "${#expected_sha}" = 64 ] || write_error DEPENDENCY_PACKAGE_HASH_METADATA_INVALID
        case "$expected_sha" in *[!0-9a-f]*) write_error DEPENDENCY_PACKAGE_HASH_METADATA_INVALID ;; esac
        [ "$expected_sha" = "$pinned_sha" ] \
          || write_error DEPENDENCY_PACKAGE_METADATA_HASH_MISMATCH
        deb=${pool_path##*/}
        case "$deb" in
            *.deb) ;;
            *) write_error DEPENDENCY_PACKAGE_FILENAME_INVALID ;;
        esac
        (
            cd "$APT_DL" || exit 90
            "$ENV" -i PATH="$PATH" HOME="$STATE/home" TMPDIR="$APT_ROOT/tmp" \
              LC_ALL=C APT_CONFIG="$APT_CONF" DEBIAN_FRONTEND=noninteractive \
              "$APT_GET" -o Debug::NoLocking=true download "$package=$version"
        ) >"$APT_ROOT/download.log" 2>&1 \
          || write_error DEPENDENCY_PACKAGE_DOWNLOAD_FAILED
        [ -f "$APT_DL/$deb" ] && [ ! -L "$APT_DL/$deb" ] \
          || write_error DEPENDENCY_PACKAGE_BYTES_MISSING
        observed=$("$SHA" -- "$APT_DL/$deb" | /usr/bin/awk '{print $1}')
        [ "$observed" = "$expected_sha" ] || write_error DEPENDENCY_PACKAGE_HASH_MISMATCH
        "$DPKG_DEB" -x "$APT_DL/$deb" "$DEP_ROOT" >"$APT_ROOT/extract.log" 2>&1 \
          || write_error DEPENDENCY_PACKAGE_EXTRACT_FAILED
        entry=$(printf '{"name":"%s","sha256":"%s","version":"%s"}' \
          "$package" "$expected_sha" "$version")
        if [ "$PACKAGES_JSON" = '[]' ]; then
            PACKAGES_JSON="[$entry]"
        else
            PACKAGES_JSON="${PACKAGES_JSON%]}"
            PACKAGES_JSON="$PACKAGES_JSON,$entry]"
        fi
    done
    (umask 077; printf '%s\n' "$PACKAGES_JSON" >"$DEPENDENCY_MANIFEST") \
      || write_error DEPENDENCY_MANIFEST_WRITE_FAILED
    exit 0
fi

if [ "$STAGE" = netns ]; then
    [ "$(/usr/bin/id -u)" = 0 ] || write_error GUEST_ROOT_IDENTITY_MISMATCH
    IP=$(command -v ip || true)
    SETPRIV=$(command -v setpriv || true)
    [ -n "$IP" ] || write_error DEPENDENCY_IP_MISSING
    [ -n "$SETPRIV" ] || write_error DEPENDENCY_SETPRIV_MISSING
    [ "$(/usr/bin/stat -c '%u:%a' -- "$WORK")" = '0:755' ] || write_error GUEST_WORKSPACE_MISMATCH
    LINKS=$("$IP" -o link show 2>/dev/null | /usr/bin/wc -l)
    [ "$LINKS" = 1 ] || write_error NETWORK_NAMESPACE_NOT_LOOPBACK_ONLY
    "$IP" link set lo up || write_error LOOPBACK_CONFIGURATION_FAILED
    [ "$("$IP" -o link show | /usr/bin/wc -l)" = 1 ] || write_error NETWORK_NAMESPACE_CHANGED
    "$IP" -o link show | /usr/bin/grep -q ' lo:' || write_error LOOPBACK_NOT_AVAILABLE
    exec "$SETPRIV" --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- \
      /bin/sh "$0" "$WORK" isolated
fi

[ "$(/usr/bin/id -u)" = 65534 ] || write_error GUEST_IDENTITY_MISMATCH
ARCH=$(/usr/bin/uname -m 2>/dev/null || true)
[ "$ARCH" = aarch64 ] || write_error GUEST_ARCHITECTURE_MISMATCH
[ -f "$DEPENDENCY_MANIFEST" ] && [ ! -L "$DEPENDENCY_MANIFEST" ] \
  || write_error DEPENDENCY_MANIFEST_MISSING
[ "$(/usr/bin/stat -c '%s' -- "$DEPENDENCY_MANIFEST")" -le 8192 ] \
  || write_error DEPENDENCY_MANIFEST_TOO_LARGE
DEPS_PACKAGES_JSON=$(cat -- "$DEPENDENCY_MANIFEST") \
  || write_error DEPENDENCY_MANIFEST_READ_FAILED
case "$DEPS_PACKAGES_JSON" in
    \[*\]) ;;
    *) write_error DEPENDENCY_MANIFEST_INVALID ;;
esac

PATH="$DEPS/root/usr/local/sbin:$DEPS/root/usr/local/bin:$DEPS/root/usr/sbin:$DEPS/root/usr/bin:$DEPS/root/sbin:$DEPS/root/bin:$PATH"
export PATH
HOME="$STATE/home"
export HOME
OPENSSL=$(command -v openssl || true)
[ -n "$OPENSSL" ] || write_error DEPENDENCY_OPENSSL_MISSING
TAR=$(command -v tar || true)
SHA=$(command -v sha256sum || true)
MAKE=$(command -v make || true)
CC=$(command -v gcc || command -v cc || true)
TIMEOUT=$(command -v timeout || true)
PYTHON=$(command -v python3 || true)
BZIP2=$(command -v bzip2 || true)
LN=$(command -v ln || true)
[ -n "$TAR" ] || write_error DEPENDENCY_TAR_MISSING
[ -n "$SHA" ] || write_error DEPENDENCY_SHA256SUM_MISSING
[ -n "$MAKE" ] || write_error DEPENDENCY_MAKE_MISSING
[ -n "$CC" ] || write_error DEPENDENCY_CC_MISSING
[ -n "$TIMEOUT" ] || write_error DEPENDENCY_TIMEOUT_MISSING
[ -n "$PYTHON" ] || write_error DEPENDENCY_PYTHON3_MISSING
[ -n "$BZIP2" ] || write_error DEPENDENCY_BZIP2_MISSING
[ -n "$LN" ] || write_error DEPENDENCY_LN_MISSING
[ -r /usr/include/openssl/ssl.h ] || [ -r "$DEPS/root/usr/include/openssl/ssl.h" ] \
  || write_error DEPENDENCY_OPENSSL_HEADERS_MISSING

CPPFLAGS="-I$DEPS/root/usr/include -I$DEPS/root/usr/include/aarch64-linux-gnu"
LDFLAGS="-L$DEPS/root/usr/lib/aarch64-linux-gnu -L/usr/lib/aarch64-linux-gnu"
PKG_CONFIG_PATH="$DEPS/root/usr/lib/aarch64-linux-gnu/pkgconfig:$DEPS/root/usr/share/pkgconfig"
SSL_LIBDIR="$DEPS/root/usr/lib/aarch64-linux-gnu"
if [ -d "$SSL_LIBDIR" ]; then
    for library in libssl.so.3 libcrypto.so.3; do
        [ -e "$SSL_LIBDIR/$library" ] || [ -L "$SSL_LIBDIR/$library" ] && continue
        if [ -e "/usr/lib/aarch64-linux-gnu/$library" ]; then
            "$LN" -s "/usr/lib/aarch64-linux-gnu/$library" "$SSL_LIBDIR/$library" \
              || write_error DEPENDENCY_OPENSSL_RUNTIME_LINK_FAILED
        elif [ -e "/lib/aarch64-linux-gnu/$library" ]; then
            "$LN" -s "/lib/aarch64-linux-gnu/$library" "$SSL_LIBDIR/$library" \
              || write_error DEPENDENCY_OPENSSL_RUNTIME_LINK_FAILED
        else
            write_error DEPENDENCY_OPENSSL_RUNTIME_MISSING
        fi
    done
fi
export CPPFLAGS LDFLAGS PKG_CONFIG_PATH
observed=$("$SHA" -- "$ARCHIVE" | /usr/bin/awk '{print $1}')
[ "$observed" = a7fa7ed3d558172355f51406097a7bd4f6b473be80f311ef7cda96bf383d8897 ] \
  || write_error OFFICIAL_ARCHIVE_SHA256_MISMATCH
mkdir -m 700 -- "$STATE/src" || write_error GUEST_WORKSPACE_CREATE_FAILED
"$TAR" -xjf "$ARCHIVE" -C "$STATE/src" || write_error OFFICIAL_ARCHIVE_EXTRACT_FAILED
SRC="$STATE/src/postgresql-14.24"
[ -d "$SRC" ] && [ ! -L "$SRC" ] || write_error SOURCE_DIRECTORY_MISMATCH
(
    cd "$SRC" || exit 90
    CC="$CC" CPPFLAGS="$CPPFLAGS" LDFLAGS="$LDFLAGS" PKG_CONFIG_PATH="$PKG_CONFIG_PATH" \
      "$TIMEOUT" --kill-after=10s 150s ./configure \
      --prefix="$STATE/install" --with-openssl --without-readline --without-zlib \
      >"$STATE/configure.log" 2>&1
) || write_error POSTGRESQL_CONFIGURE_FAILED
"$TIMEOUT" --kill-after=10s 300s "$MAKE" -C "$SRC" -j2 >"$STATE/make.log" 2>&1 \
  || write_error POSTGRESQL_BUILD_FAILED
"$TIMEOUT" --kill-after=10s 90s "$MAKE" -C "$SRC" install >"$STATE/install.log" 2>&1 \
  || write_error POSTGRESQL_INSTALL_FAILED
PG_BINDIR="$STATE/install/bin"
SOURCE=official-source

POSTGRES="$PG_BINDIR/postgres"
INITDB="$PG_BINDIR/initdb"
PG_CTL="$PG_BINDIR/pg_ctl"
PSQL="$PG_BINDIR/psql"
for binary in "$POSTGRES" "$INITDB" "$PG_CTL" "$PSQL"; do
    [ -x "$binary" ] || write_error POSTGRESQL_BINARY_MISSING
done
observed=$("$POSTGRES" --version 2>/dev/null | /usr/bin/awk '{print $3}')
[ "$observed" = 14.24 ] || write_error POSTGRESQL_VERSION_MISMATCH

PORT=$("$PYTHON" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()') \
  || write_error LOOPBACK_PORT_SELECTION_FAILED
case "$PORT" in
    ''|*[!0-9]*) write_error LOOPBACK_PORT_SELECTION_FAILED ;;
esac
[ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] || write_error LOOPBACK_PORT_SELECTION_FAILED

DATA="$STATE/data"
SOCKET="$STATE/socket"
mkdir -m 700 -- "$DATA" "$SOCKET" || write_error GUEST_WORKSPACE_CREATE_FAILED

''' + _PG_TLS_AND_RESTART
DEPS_RUNNER_SHA256 = hashlib.sha256(DEPS_RUNNER.encode()).hexdigest()


# Both registered recipes must produce byte-identical payloads to their approved versions.
_PROCESS_SCAN_BODY = r'''if not re.fullmatch(pattern, needle):
    raise SystemExit(2)
try:
    if os.fsencode(os.path.realpath(sys.argv[1])) != needle:
        raise SystemExit(2)
except OSError:
    raise SystemExit(1)
own = os.getpid()

def related(raw):
    return raw == needle or raw.startswith(needle + b'/')

for name in os.listdir('/proc'):
    if not name.isdigit() or int(name) == own:
        continue
    root = f'/proc/{name}'
    try:
        with open(root + '/cmdline', 'rb') as stream:
            payload = stream.read(4194305)
        if len(payload) > 4194304 or needle in payload:
            raise SystemExit(1)
    except (FileNotFoundError, ProcessLookupError):
        continue
    except PermissionError:
        raise SystemExit(1)
    try:
        cwd = os.fsencode(os.readlink(root + '/cwd')).removesuffix(b' (deleted)')
        if related(cwd):
            raise SystemExit(1)
    except (FileNotFoundError, ProcessLookupError):
        pass
    except PermissionError:
        raise SystemExit(1)
    try:
        descriptors = os.listdir(root + '/fd')
    except (FileNotFoundError, ProcessLookupError):
        continue
    except PermissionError:
        raise SystemExit(1)
    for descriptor in descriptors:
        try:
            target = os.fsencode(os.readlink(root + '/fd/' + descriptor)).removesuffix(b' (deleted)')
            if related(target):
                raise SystemExit(1)
        except (FileNotFoundError, ProcessLookupError):
            pass
        except PermissionError:
            raise SystemExit(1)
raise SystemExit(0)
'''


PROCESS_SCAN = r'''import os
import re
import sys
needle = os.fsencode(sys.argv[1])
pattern = rb'/tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-A[1-9][0-9]*-[0-9a-f]{16}'
''' + _PROCESS_SCAN_BODY


DEPS_PROCESS_SCAN = r'''import os
import re
import sys
needle = os.fsencode(sys.argv[1])
pattern = rb'/tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-DEPS-A[1-9][0-9]*-[0-9a-f]{16}'
''' + _PROCESS_SCAN_BODY


PREFIX_PROCESS_SCAN = r'''import os
import re
import sys
task = sys.argv[1].encode()
try:
    attempt = int(sys.argv[2])
except ValueError:
    raise SystemExit(2)
if task != b'AUDIT-V2-UBUNTU-PG' or attempt < 1 or str(attempt) != sys.argv[2]:
    raise SystemExit(2)
prefix = b'/tmp/PHONG-DEV-' + task + b'-A' + str(attempt).encode() + b'-'
own = os.getpid()

def related(raw):
    return raw.startswith(prefix)

for name in os.listdir('/proc'):
    if not name.isdigit() or int(name) == own:
        continue
    root = f'/proc/{name}'
    try:
        with open(root + '/cmdline', 'rb') as stream:
            payload = stream.read(4194305)
        if len(payload) > 4194304 or prefix in payload:
            raise SystemExit(1)
    except (FileNotFoundError, ProcessLookupError):
        continue
    except PermissionError:
        raise SystemExit(1)
    try:
        cwd = os.fsencode(os.readlink(root + '/cwd')).removesuffix(b' (deleted)')
        if related(cwd):
            raise SystemExit(1)
    except (FileNotFoundError, ProcessLookupError):
        pass
    except PermissionError:
        raise SystemExit(1)
    try:
        descriptors = os.listdir(root + '/fd')
    except (FileNotFoundError, ProcessLookupError):
        continue
    except PermissionError:
        raise SystemExit(1)
    for descriptor in descriptors:
        try:
            target = os.fsencode(os.readlink(root + '/fd/' + descriptor)).removesuffix(b' (deleted)')
            if related(target):
                raise SystemExit(1)
        except (FileNotFoundError, ProcessLookupError):
            pass
        except PermissionError:
            raise SystemExit(1)
raise SystemExit(0)
'''


WORKSPACE_SCAN = r'''import json
import os
import re
import sys
task = sys.argv[1]
try:
    attempt = int(sys.argv[2])
except ValueError:
    raise SystemExit(2)
if task != 'AUDIT-V2-UBUNTU-PG' or attempt < 1 or str(attempt) != sys.argv[2]:
    raise SystemExit(2)
prefix = f'/tmp/PHONG-DEV-{task}-A{attempt}-'
pattern = re.compile(re.escape(prefix) + r'[0-9a-f]{16}\Z')
exact = []
ambiguous = []
for entry in os.scandir('/tmp'):
    if not entry.name.startswith(prefix):
        continue
    if pattern.fullmatch(entry.path):
        exact.append(entry.path)
    else:
        ambiguous.append(entry.name)
exact.sort()
if ambiguous or len(exact) > 1:
    status = 'AMBIGUOUS'
elif exact:
    status = 'ONE'
else:
    status = 'ZERO'
print(json.dumps({'status': status, 'workspaces': exact, 'ambiguous_count': len(ambiguous)},
                 sort_keys=True, separators=(',', ':')))
'''


WORKSPACE_INSPECT = r'''import hashlib
import json
import os
import re
import stat
import sys
path = sys.argv[1]
pattern = r'/tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-A[1-9][0-9]*-[0-9a-f]{16}\Z'
if not re.fullmatch(pattern, path):
    raise SystemExit(2)
try:
    if os.path.realpath(path) != path:
        raise SystemExit(2)
    root = os.lstat(path)
except OSError:
    raise SystemExit(1)

def digest_file(candidate, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(candidate, flags)
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(descriptor, 'rb') as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                return None
            digest.update(chunk)
    return digest.hexdigest()

entries = []
for name in sorted(os.listdir(path)):
    candidate = path + '/' + name
    metadata = os.lstat(candidate)
    regular = stat.S_ISREG(metadata.st_mode)
    is_link = stat.S_ISLNK(metadata.st_mode)
    digest = None
    if regular and name == 'runner.sh' and metadata.st_size <= 1024 * 1024:
        digest = digest_file(candidate, 1024 * 1024)
    elif regular and name == 'postgresql-14.24.tar.bz2' and metadata.st_size <= 33554432:
        digest = digest_file(candidate, 33554432)
    entries.append({
        'name': name,
        'uid': metadata.st_uid,
        'mode': metadata.st_mode & 0o7777,
        'bytes': metadata.st_size,
        'links': metadata.st_nlink,
        'regular': regular,
        'symlink': is_link,
        'sha256': digest,
    })
print(json.dumps({
    'workspace_is_directory': stat.S_ISDIR(root.st_mode),
    'workspace_symlink': stat.S_ISLNK(root.st_mode),
    'workspace_uid': root.st_uid,
    'workspace_links': root.st_nlink,
    'workspace_mode': root.st_mode & 0o7777,
    'entries': entries,
}, sort_keys=True, separators=(',', ':')))
'''


ASSEMBLE_CHUNKS = r'''import os
import re
import sys
workspace = sys.argv[1]
destination = sys.argv[2]
chunks = sys.argv[3:]
if not re.fullmatch(r'/tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG(?:-DEPS)?-A[1-9][0-9]*-[0-9a-f]{16}', workspace):
    raise SystemExit(2)
if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', destination):
    raise SystemExit(2)
if not chunks or len(chunks) > 32:
    raise SystemExit(2)
for name in chunks:
    if not re.fullmatch(r'\.[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.part-[0-9]{4}-[0-9]{2}', name):
        raise SystemExit(2)
output = os.open(workspace + '/' + destination,
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(output, 'wb') as target:
    for name in chunks:
        source = os.open(workspace + '/' + name, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(source, 'rb') as stream:
            while True:
                payload = stream.read(65536)
                if not payload:
                    break
                target.write(payload)
    target.flush()
    os.fsync(target.fileno())
'''


def _action(case, exit_code, started):
    return {'case': case, 'exit': exit_code, 'elapsed_ms': int((time.monotonic() - started) * 1000)}


def _call(native, case, args, *, timeout, data=None):
    started = time.monotonic()
    try:
        process = native(*args, timeout=timeout, data=data)
    except subprocess.TimeoutExpired:
        raise
    return process, _action(case, process.returncode, started)


def _remaining(deadline, requested):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('guest execution deadline')
    return min(requested, remaining)


def _recorded_call(native, case, args, *, timeout, data=None, actions):
    started = time.monotonic()
    try:
        process = native(*args, timeout=timeout, data=data)
    except subprocess.TimeoutExpired:
        actions.append(_action(case, 124, started))
        return None
    actions.append(_action(case, process.returncode, started))
    return process


def _bounded_upload(native, uuid, workspace, destination, payload, label, actions, deadline):
    parts = [
        payload[offset:offset + TRANSFER_CHUNK_BYTES]
        for offset in range(0, len(payload), TRANSFER_CHUNK_BYTES)
    ]
    if not 1 <= len(parts) <= 32 or any(not part for part in parts):
        raise PgLabError('PG_LAB_TRANSFER_SIZE')
    transferred = []
    attempted = []
    for index, part in enumerate(parts):
        pushed = False
        for attempt in range(TRANSFER_ATTEMPTS):
            remote = (
                f'{workspace}/.{destination}.part-{index:04d}-{attempt:02d}'
            )
            attempted.append(remote.rsplit('/', 1)[1])
            process = _recorded_call(
                native,
                f'push-{label}-{index:04d}-{attempt:02d}',
                ('file', 'push', '--hide', uuid, remote),
                timeout=_remaining(deadline, TRANSFER_TIMEOUT_SECONDS),
                data=part,
                actions=actions,
            )
            if process is not None and process.returncode == 0:
                transferred.append(remote.rsplit('/', 1)[1])
                pushed = True
                break
        if not pushed:
            raise PgLabError(f'PG_LAB_{label.upper()}_TRANSFER_FAILED')
    assembled = _recorded_call(
        native,
        f'assemble-{label}',
        (
            'exec', '--hide', uuid, '--cmd', '/usr/bin/python3', '-c',
            ASSEMBLE_CHUNKS, workspace, destination, *transferred,
        ),
        timeout=_remaining(deadline, 30),
        actions=actions,
    )
    if assembled is None or assembled.returncode != 0:
        raise PgLabError(f'PG_LAB_{label.upper()}_ASSEMBLY_FAILED')
    removed = _recorded_call(
        native,
        f'remove-{label}-chunks',
        (
            'exec', '--hide', uuid, '--cmd', '/bin/rm', '-f', '--',
            *(workspace + '/' + name for name in attempted),
        ),
        timeout=_remaining(deadline, 20),
        actions=actions,
    )
    if removed is None or removed.returncode != 0:
        raise PgLabError(f'PG_LAB_{label.upper()}_CHUNK_CLEANUP_FAILED')


def _record_workspace_identity(attempt_dir, packet, workspace):
    identity = {
        'attempt': packet['attempt'],
        'project_id': packet['project_id'],
        'recipe': RECIPE_ID,
        'task_id': packet['task_id'],
        'workspace': workspace,
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    descriptor = os.open(Path(attempt_dir) / 'workspace.json', flags, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write((json.dumps(identity, sort_keys=True) + '\n').encode())
        stream.flush()
        os.fsync(stream.fileno())


def _parse_summary(payload, *, task_id=EXPECTED_TASK_ID):
    if not isinstance(payload, bytes) or len(payload) > MAX_SUMMARY_BYTES:
        raise PgLabError('PG_LAB_SUMMARY_SIZE')
    try:
        summary = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PgLabError('PG_LAB_SUMMARY_JSON') from error
    if not isinstance(summary, dict):
        raise PgLabError('PG_LAB_SUMMARY_OBJECT')
    if summary.get('status') != 'PASS':
        error = summary.get('error')
        if not isinstance(error, str) or not re.fullmatch(r'[A-Z0-9_]{1,128}', error):
            error = 'GUEST_ORACLE_FAILED'
        raise PgLabError(error)
    expected_keys = DEPS_SUMMARY_KEYS if task_id in DEPS_TASK_IDS else SUMMARY_KEYS
    if set(summary) != expected_keys:
        raise PgLabError('PG_LAB_SUMMARY_KEYS')
    expected = {
        'architecture': 'aarch64',
        'invalid_ca_rejected': True,
        'invalid_host_rejected': True,
        'postgres_version': POSTGRES_VERSION,
        'postgres_version_num': POSTGRES_VERSION_NUM,
        'recipe': RECIPE_ID,
        'restart_persistence': True,
        'schema_version': 1,
        'source': summary.get('source'),
        'ssl': True,
        'status': 'PASS',
        'tls_only': True,
    }
    if task_id in DEPS_TASK_IDS:
        dependencies = summary.get('dependencies')
        if (not isinstance(dependencies, dict)
                or set(dependencies) != DEPENDENCY_PROVENANCE_KEYS
                or dependencies.get('source') != DEPENDENCY_SOURCE
                or dependencies.get('suite') != DEPENDENCY_SUITE
                or dependencies.get('component') != DEPENDENCY_COMPONENT):
            raise PgLabError('PG_LAB_DEPENDENCY_PROVENANCE_INVALID')
        packages = dependencies.get('packages')
        if not isinstance(packages, list) or len(packages) > len(PACKAGE_ORDER):
            raise PgLabError('PG_LAB_DEPENDENCY_PROVENANCE_INVALID')
        names = []
        for package in packages:
            if (not isinstance(package, dict)
                    or set(package) != {'name', 'sha256', 'version'}
                    or package.get('name') not in PACKAGE_NAMES
                    or package.get('version') != PACKAGE_VERSIONS.get(package.get('name'))
                    or package.get('sha256') != PACKAGE_SHA256.get(package.get('name'))):
                raise PgLabError('PG_LAB_DEPENDENCY_PROVENANCE_INVALID')
            names.append(package['name'])
        if names != [name for name in PACKAGE_ORDER if name in set(names)]:
            raise PgLabError('PG_LAB_DEPENDENCY_PROVENANCE_INVALID')
        expected['dependencies'] = dependencies
    elif summary.get('source') != 'official-source':
        raise PgLabError('PG_LAB_SUMMARY_VALUE')
    if summary != expected:
        raise PgLabError('PG_LAB_SUMMARY_VALUE')
    return summary


def _read_pinned_archive(inputs):
    if not isinstance(inputs, dict) or set(inputs) != {ARCHIVE_NAME}:
        raise PgLabError('PG_LAB_EXECUTION_INPUT_MISMATCH')
    path = inputs[ARCHIVE_NAME]
    if not isinstance(path, (str, os.PathLike)):
        raise PgLabError('PG_LAB_EXECUTION_INPUT_MISMATCH')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= MAX_ARCHIVE_BYTES:
                raise PgLabError('PG_LAB_ARCHIVE_SIZE_OR_LINK')
            payload = stream.read(MAX_ARCHIVE_BYTES + 1)
    except OSError as error:
        raise PgLabError('PG_LAB_ARCHIVE_READ') from error
    if len(payload) != meta.st_size or len(payload) > MAX_ARCHIVE_BYTES:
        raise PgLabError('PG_LAB_ARCHIVE_SIZE_OR_LINK')
    if hashlib.sha256(payload).hexdigest() != ARCHIVE_SHA256:
        raise PgLabError('PG_LAB_ARCHIVE_SHA256_MISMATCH')
    return payload


def _cleanup(native, uuid, workspace, actions, *, process_scan=PROCESS_SCAN):
    process, action = _call(
        native,
        'cleanup-process-scan',
        ('exec', '--hide', uuid, '--cmd', '/usr/bin/python3', '-c', process_scan, workspace),
        timeout=20,
    )
    actions.append(action)
    if process.returncode != 0:
        return 'PENDING'
    process, action = _call(
        native,
        'cleanup-files',
        ('exec', '--hide', uuid, '--cmd', '/bin/rm', '-rf', '--', workspace),
        timeout=25,
    )
    actions.append(action)
    if process.returncode != 0:
        return 'PENDING'
    process, action = _call(
        native,
        'cleanup-verify',
        ('exec', '--hide', uuid, '--cmd', '/usr/bin/test', '!', '-e', workspace),
        timeout=15,
    )
    actions.append(action)
    return 'PASS' if process.returncode == 0 else 'PENDING'


def execute(context):
    """Run the fixed oracle without accepting caller-controlled inputs."""
    if context.get('uuid') != EXPECTED_RUNNER_UUID:
        raise PgLabError('PG_LAB_RECIPIENT_MISMATCH')
    if context.get('lab_environment') != EXPECTED_LAB_ENVIRONMENT:
        raise PgLabError('PG_LAB_ENVIRONMENT_MISMATCH')
    packet = context['packet']
    validate_packet(
        packet,
        expected_uuid=EXPECTED_RUNNER_UUID,
        expected_env=EXPECTED_LAB_ENVIRONMENT,
    )
    uuid = EXPECTED_RUNNER_UUID
    native = context['run_utm']
    attempt_dir = Path(context['attempt_dir'])
    dependency_alias = packet['task_id'] in DEPS_TASK_IDS
    workspace = _workspace_path(packet)
    script_path = workspace + '/runner.sh'
    archive_path = workspace + '/' + ARCHIVE_NAME
    state_path = workspace + '/state'
    remote_summary = state_path + '/' + SUMMARY_NAME
    host_summary = attempt_dir / SUMMARY_NAME
    script, script_sha256 = _runner_for_packet(packet)
    script_payload = script.encode()
    result = {
        'passed': False,
        'cleanup': 'PASS',
        'actions': [],
        'recipe': RECIPE_ID,
        'provenance': {
            'archive_url': ARCHIVE_URL,
            'archive_sha256': ARCHIVE_SHA256,
            'guest_script_sha256': script_sha256,
        },
        'transfer_integrity': {
            'archive': {'bytes': None, 'sha256': ARCHIVE_SHA256, 'verified_before_extraction': False},
            'script': {
                'bytes': len(script_payload),
                'sha256': script_sha256,
                'verified_before_execution': False,
            },
        },
        'capabilities': {
            'arch': EXPECTED_ARCH,
            'inputs': (
                'official-archive-and-signed-task-local-dependencies'
                if dependency_alias else 'single-pinned-official-archive'
            ),
            'network': 'fresh-loopback-namespace',
            'platform': EXPECTED_PLATFORM,
            'postgres_version': POSTGRES_VERSION,
            'role': 'qa',
            'tls_only': True,
        },
    }
    if dependency_alias:
        result['provenance']['dependency_source'] = {
            'component': DEPENDENCY_COMPONENT,
            'keyring': DEPENDENCY_KEYRING,
            'source': DEPENDENCY_SOURCE,
            'suite': DEPENDENCY_SUITE,
        }
        result['provenance']['dependency_versions'] = dict(PACKAGE_VERSIONS)
        result['provenance']['dependency_sha256'] = dict(PACKAGE_SHA256)
    created = False
    create_pending = False
    deadline = time.monotonic() + (900 if dependency_alias else 540)
    process_scan = DEPS_PROCESS_SCAN if dependency_alias else PROCESS_SCAN

    def guest(case, argv, timeout=25, data=None, cleanup=False):
        nonlocal deadline
        if not cleanup:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('guest execution deadline')
            timeout = min(timeout, remaining)
        process, action = _call(
            native,
            case,
            ('exec', '--hide', uuid, '--cmd', *argv),
            timeout=timeout,
            data=data,
        )
        result['actions'].append(action)
        return process

    try:
        archive_payload = _read_pinned_archive(context.get('inputs'))
        result['transfer_integrity']['archive']['bytes'] = len(archive_payload)
        for _ in range(7):
            ready = guest('guest-agent-ready', ('/usr/bin/uname', '-m'), timeout=20)
            if ready.returncode == 0 and ready.stdout.strip() == b'aarch64':
                break
            time.sleep(4)
        else:
            result['error'] = 'GUEST_AGENT_OR_ARCH_UNAVAILABLE'
            return result

        _record_workspace_identity(attempt_dir, packet, workspace)
        create_pending = True
        made = guest('make-workspace', ('/usr/bin/mkdir', '-m', '0755', '--', workspace))
        create_pending = False
        if made.returncode:
            result['error'] = 'GUEST_DIRECTORY_CREATE_FAILED'
            return result
        created = True

        _bounded_upload(
            native, uuid, workspace, 'runner.sh', script_payload, 'script', result['actions'], deadline,
        )
        _bounded_upload(
            native, uuid, workspace, ARCHIVE_NAME, archive_payload, 'archive', result['actions'], deadline,
        )
        for case, expected, remote in (
            ('check-script-size', len(script_payload), script_path),
            ('check-archive-size', len(archive_payload), archive_path),
        ):
            sized = guest(case, ('/usr/bin/stat', '-c', '%s', '--', remote))
            if sized.returncode or sized.stdout.strip() != str(expected).encode():
                result['error'] = f'PG_LAB_{case.removeprefix("check-").replace("-", "_").upper()}_MISMATCH'
                return result
        setup_commands = (
            ('make-state', ('/usr/bin/mkdir', '-m', '700', '--', state_path)),
            ('set-root-ownership', (
                '/usr/bin/chown', '0:0', '--', workspace, script_path, archive_path,
            )),
            ('set-workspace-mode', ('/usr/bin/chmod', '0755', '--', workspace)),
            ('set-readonly-files', ('/usr/bin/chmod', '0444', '--', script_path, archive_path)),
            ('set-build-owner', (
                '/usr/bin/chown', f'{NOBODY_UID}:{NOBODY_GID}', '--', state_path,
            )),
            ('set-build-mode', ('/usr/bin/chmod', '700', '--', state_path)),
        )
        for case, argv in setup_commands:
            prepared = guest(case, argv)
            if prepared.returncode:
                result['error'] = 'GUEST_WORKSPACE_PREPARATION_FAILED'
                return result
        checked = guest(
            'check-workspace',
            ('/usr/bin/stat', '-c', '%u:%a', '--', workspace, script_path, archive_path, state_path),
        )
        expected_modes = b'0:755\n0:444\n0:444\n65534:700'
        if checked.returncode or checked.stdout.strip() != expected_modes:
            result['error'] = 'GUEST_WORKSPACE_OWNERSHIP_MISMATCH'
            return result
        integrity = guest(
            'verify-transfer-integrity',
            ('/usr/bin/sha256sum', '--', script_path, archive_path),
        )
        if integrity.returncode:
            result['error'] = 'GUEST_TRANSFER_INTEGRITY_UNAVAILABLE'
            return result
        observed_hashes = [line.split()[0] for line in integrity.stdout.splitlines() if line.split()]
        if observed_hashes != [script_sha256.encode(), ARCHIVE_SHA256.encode()]:
            result['error'] = 'PG_LAB_TRANSFER_INTEGRITY_MISMATCH'
            return result
        result['transfer_integrity']['script']['verified_before_execution'] = True
        result['transfer_integrity']['archive']['verified_before_extraction'] = True

        ran = guest(
            'run-fixed-oracle',
            ('/bin/sh', script_path, workspace),
            timeout=860 if dependency_alias else 500,
        )
        if ran.returncode:
            result['error'] = 'PG_LAB_ORACLE_COMMAND_FAILED'

        pulled, action = _call(
            native,
            'pull-summary',
            ('file', 'pull', '--hide', uuid, remote_summary),
            timeout=45,
        )
        result['actions'].append(action)
        if pulled.returncode:
            result.setdefault('error', 'PG_LAB_SUMMARY_PULL_FAILED')
            return result
        summary = _parse_summary(pulled.stdout, task_id=packet['task_id'])
        if ran.returncode:
            raise PgLabError(result.get('error', 'PG_LAB_ORACLE_COMMAND_FAILED'))
        payload = (json.dumps(summary, sort_keys=True) + '\n').encode()
        with host_summary.open('xb') as stream:
            stream.write(payload)
        metadata = {'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}
        result.update(
            passed=True,
            oracle=summary,
            artifacts={SUMMARY_NAME: metadata},
        )
        return result
    except PgLabError as error:
        result['error'] = str(error)
        return result
    except TimeoutError as error:
        result['error'] = str(error)
        return result
    except (OSError, ValueError, TypeError, AttributeError, subprocess.TimeoutExpired) as error:
        result['error'] = type(error).__name__
        return result
    finally:
        if create_pending:
            result['cleanup'] = 'PENDING'
        elif created:
            result['cleanup'] = 'PENDING'
            try:
                result['cleanup'] = _cleanup(
                    native,
                    uuid,
                    workspace,
                    result['actions'],
                    process_scan=process_scan,
                )
            except (OSError, subprocess.TimeoutExpired):
                result['cleanup'] = 'PENDING'

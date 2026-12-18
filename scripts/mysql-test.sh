#!/usr/bin/env bash
# Runs the tests of tenantmig that need a real MySQL server
# (tenantmig/mysqltest). With TENANTMIG_MYSQL_DSN set they use that server.
# Without it the script starts a private mysqld as the current user,
# listening on 127.0.0.1 only, and stops it when the tests are done.
#
#   TENANTMIG_MYSQL_DIR   data directory of the private server (default /tmp/tenantmig-mysql-<user>)
#   TENANTMIG_MYSQL_PORT  its port (default 33451)
#   MYSQLD                the server binary (default /usr/sbin/mysqld)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

run_tests() {
  (cd "$ROOT/tenantmig/mysqltest" && go vet ./... && go test -race -count=1 "$@" ./...)
}

if [ -n "${TENANTMIG_MYSQL_DSN:-}" ]; then
  run_tests "$@"
  exit
fi

BASE="${TENANTMIG_MYSQL_DIR:-/tmp/tenantmig-mysql-$(id -un)}"
PORT="${TENANTMIG_MYSQL_PORT:-33451}"
MYSQLD="${MYSQLD:-/usr/sbin/mysqld}"
DATA="$BASE/data"; SOCK="$BASE/mysqld.sock"; PIDF="$BASE/mysqld.pid"; LOG="$BASE/mysqld.log"
mkdir -p "$BASE"

if [ ! -d "$DATA/mysql" ]; then
  "$MYSQLD" --no-defaults --initialize-insecure --user="$(id -un)" --datadir="$DATA" --log-error="$LOG"
fi
"$MYSQLD" --no-defaults --user="$(id -un)" --datadir="$DATA" --port="$PORT" --bind-address=127.0.0.1 \
  --socket="$SOCK" --pid-file="$PIDF" --log-error="$LOG" --mysqlx=OFF \
  --character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci \
  --innodb-buffer-pool-size=64M --skip-name-resolve >/dev/null 2>&1 &
SERVER=$!
stop() {
  # Only the server this script started.
  kill "$SERVER" 2>/dev/null || true
  wait "$SERVER" 2>/dev/null || true
}
trap stop EXIT

ready=0
for _ in $(seq 1 120); do
  if mysqladmin -S "$SOCK" -uroot ping >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "$SERVER" 2>/dev/null || break
  sleep 0.5
done
if [ "$ready" != 1 ]; then
  echo "mysqld did not start; see $LOG" >&2
  tail -20 "$LOG" >&2 || true
  exit 1
fi
mysql -S "$SOCK" -uroot -e "CREATE USER IF NOT EXISTS 'tenantmig'@'127.0.0.1' IDENTIFIED BY 'tenantmig-test'; GRANT ALL PRIVILEGES ON *.* TO 'tenantmig'@'127.0.0.1'; FLUSH PRIVILEGES;"

export TENANTMIG_MYSQL_DSN="tenantmig:tenantmig-test@tcp(127.0.0.1:$PORT)/"
run_tests "$@"

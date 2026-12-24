#!/usr/bin/env bash
# Deploy and look after a single-host MISP server, using the official MISP containers.
# Usage: deploy/misp.sh up | status | backup | restore <file> | destroy --yes
# shellcheck disable=SC2016  # the quoted variables expand inside the container
set -euo pipefail
umask 077

COMMIT=1fb9775b76f0c224ee27819f19284ae939d0b486   # MISP/misp-docker, 2026-12-18
CORE=v3.0.1
MODULES=v3.1.9
PORT=8443

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=$ROOT/run
STACK=$RUN/misp-docker
BACKUPS=$RUN/backups
HELPER=ghcr.io/misp/misp-docker/misp-nginx:$CORE

compose() { docker compose --project-directory "$STACK" -f "$STACK/docker-compose.yml" --env-file "$STACK/.env" "$@"; }
secret() { openssl rand -hex "$1"; }
as_root() { docker run --rm --user 0:0 --network none -v "$STACK:/stack" -v "$BACKUPS:/backups" --entrypoint "$1" "$HELPER" "${@:2}"; }

configure() {
  mkdir -p "$RUN" "$BACKUPS"
  if [ ! -d "$STACK/.git" ]; then
    git init -q "$STACK"
    git -C "$STACK" fetch -q --depth 1 https://github.com/MISP/misp-docker.git "$COMMIT"
    git -C "$STACK" checkout -q FETCH_HEAD
  fi
  if [ ! -f "$STACK/.env" ]; then
    local key; key=$(secret 20)
    cp "$STACK/template.env" "$STACK/.env"
    # Later lines win, so these override the template.
    cat >> "$STACK/.env" <<EOF

CORE_RUNNING_TAG=$CORE
MODULES_RUNNING_TAG=$MODULES
BASE_URL=https://localhost:$PORT
NGINX_HTTP_PORT=127.0.0.1:8080
NGINX_HTTPS_PORT=127.0.0.1:$PORT
ADMIN_EMAIL=admin@intelkeeper.test
ADMIN_ORG=IntelKeeper
ADMIN_PASSWORD=Aa1!$(secret 16)
ADMIN_KEY=$key
DISABLE_PRINTING_PLAINTEXT_CREDENTIALS=true
GPG_PASSPHRASE=$(secret 16)
ENCRYPTION_KEY=$(secret 16)
MYSQL_PASSWORD=$(secret 16)
MYSQL_ROOT_PASSWORD=$(secret 16)
REDIS_PASSWORD=$(secret 16)
SUPERVISOR_PASSWORD=$(secret 16)
INNODB_BUFFER_POOL_SIZE=512M
EOF
    printf 'MISP_URL=https://localhost:%s\nMISP_KEY=%s\nMISP_CA=%s\n' "$PORT" "$key" "$RUN/ca.pem" > "$RUN/client.env"
  fi
  if [ ! -f "$RUN/ca.pem" ]; then
    mkdir -p "$STACK/ssl"
    openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 -subj /CN=localhost \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -addext "keyUsage=critical,digitalSignature,keyCertSign" \
      -keyout "$STACK/ssl/key.pem" -out "$STACK/ssl/cert.pem" 2>/dev/null
    cp "$STACK/ssl/cert.pem" "$RUN/ca.pem"
    as_root chown -R 101:101 /stack/ssl   # nginx runs as uid 101, and the key stays 0600
  fi
}

wait_ready() {
  local key; key=$(sed -n 's/^MISP_KEY=//p' "$RUN/client.env")
  for _ in $(seq 1 300); do
    # The key goes in through stdin so it never shows in the process list.
    if printf 'header = "Authorization: %s"\n' "$key" | curl -sf -K - --cacert "$RUN/ca.pem" \
        -H 'Accept: application/json' "https://localhost:$PORT/servers/getVersion" >/dev/null; then
      echo "MISP is ready at https://localhost:$PORT"; return
    fi
    sleep 2
  done
  echo "MISP did not become ready in 10 minutes" >&2; compose ps >&2; return 1
}

case "${1:-}" in
  up) configure; compose up -d --quiet-pull; wait_ready ;;
  status) compose ps ;;
  backup)
    name=misp-$(date -u +%Y%m%dT%H%M%SZ)
    compose exec -T db sh -c 'MYSQL_PWD=$MYSQL_ROOT_PASSWORD exec mariadb-dump -uroot --single-transaction --quick --routines "$MYSQL_DATABASE"' > "$STACK/db.sql"
    tail -c 200 "$STACK/db.sql" | grep -q 'Dump completed' || { echo "database dump is incomplete" >&2; exit 1; }
    # .env and configs hold the keys that decrypt the database, so they belong together.
    as_root tar -czf "/backups/$name.tar.gz" -C /stack db.sql .env configs files gnupg
    as_root chown "$(id -u):$(id -g)" "/backups/$name.tar.gz"
    chmod 600 "$BACKUPS/$name.tar.gz"
    rm "$STACK/db.sql"
    (cd "$BACKUPS" && openssl dgst -sha256 -r "$name.tar.gz" > "$name.tar.gz.sha256")
    echo "$BACKUPS/$name.tar.gz" ;;
  restore)
    file=$(basename "${2:?usage: misp.sh restore <file>}")
    [ "$(cd "$BACKUPS" && openssl dgst -sha256 -r "$file")" = "$(cat "$BACKUPS/$file.sha256")" ] || { echo "checksum mismatch, not restoring" >&2; exit 1; }
    configure
    compose down
    as_root tar -xzf "/backups/$file" -C /stack
    as_root chown "$(id -u):$(id -g)" /stack/.env /stack/db.sql
    printf 'MISP_URL=https://localhost:%s\nMISP_KEY=%s\nMISP_CA=%s\n' "$PORT" "$(sed -n 's/^ADMIN_KEY=//p' "$STACK/.env" | tail -1)" "$RUN/ca.pem" > "$RUN/client.env"
    compose up -d --wait db
    compose exec -T db sh -c 'MYSQL_PWD=$MYSQL_ROOT_PASSWORD exec mariadb -uroot "$MYSQL_DATABASE"' < "$STACK/db.sql"
    rm "$STACK/db.sql"
    compose up -d; wait_ready ;;
  destroy)
    [ "${2:-}" = --yes ] || { echo "this deletes the MISP database; run: misp.sh destroy --yes" >&2; exit 1; }
    compose down -v
    as_root sh -c 'rm -rf /stack/* /stack/.[!.]*'
    rm -rf "$STACK" "$RUN/ca.pem" "$RUN/client.env" "$RUN/state.json" ;;
  *) sed -n '2,3p' "$0"; exit 2 ;;
esac

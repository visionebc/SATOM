#!/usr/bin/env bash
# Prepare THIS machine as the database of a SATOM "High performance" installation.
# Use:  bash satom-db-server.sh <address of server A> <address of server B>
# Installs PostgreSQL, turns TLS on, creates an empty database that only those two
# addresses can reach, and prints what the High Availability page of SATOM asks for.
set -euo pipefail
die() { echo "satom-db-server: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run it as root"
[ $# = 2 ] || die "use: $0 <address of server A> <address of server B>"
for a in "$@"; do [[ "$a" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "not an IPv4 address: $a"; done
command -v apt-get >/dev/null || die "this script is for Debian and Ubuntu; on another system prepare PostgreSQL by hand (INSTALL.md)"

export DEBIAN_FRONTEND=noninteractive
command -v pg_lsclusters >/dev/null || { apt-get update -qq; apt-get install -y -qq postgresql openssl >/dev/null; }
read -r VER CLUSTER PORT _ < <(pg_lsclusters -h) || die "no PostgreSQL cluster"
CONF="/etc/postgresql/$VER/$CLUSTER"
sql() { (cd / && runuser -u postgres -- psql -p "$PORT" -v ON_ERROR_STOP=1 -tAq "$@"); }
FOUND="$(sql -c "SELECT 1 FROM pg_database WHERE datname='satom'")"
[ -z "$FOUND" ] || die "the database satom exists already: nothing was changed"

IP="$(ip -4 route get "$1" | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
[ -n "$IP" ] || die "no route to $1"
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=satom-db" -addext "subjectAltName=IP:$IP" \
    -keyout "$CONF/satom.key" -out "$CONF/satom.crt" 2>/dev/null
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
cat > "$CONF/conf.d/satom.conf" <<C
listen_addresses = '$IP,127.0.0.1'
ssl = on
ssl_cert_file = '$CONF/satom.crt'
ssl_key_file = '$CONF/satom.key'
max_connections = 200
shared_buffers = $((MEM_MB / 4))MB
C
chown postgres:postgres "$CONF/satom.key" "$CONF/satom.crt" "$CONF/conf.d/satom.conf"
printf 'hostssl satom satom %s/32 scram-sha-256\n' "$@" >> "$CONF/pg_hba.conf"
PASS="$(openssl rand -hex 24)"
systemctl restart "postgresql@$VER-$CLUSTER"
# On standard input: a password on the command line is visible to every user of the machine.
sql <<S
SET password_encryption = 'scram-sha-256';
CREATE ROLE satom LOGIN PASSWORD '$PASS';
CREATE DATABASE satom OWNER satom TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';
S
cat <<O

Ready. Write this in SATOM: Settings > High Availability > High performance > Set up

  Address:   $IP
  Port:      $PORT
  Database:  satom
  User:      satom
  Password:  $PASS
  Certificate:
$(cat "$CONF/satom.crt")

The password is not stored anywhere else.
Only $1 and $2 can connect.
O

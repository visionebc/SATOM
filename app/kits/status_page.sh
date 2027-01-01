#!/bin/bash
# SATOM status page: shows the state of the backends on this Linux server, behind a
# sign-in with user and password against a group of the directory (AD or LDAP).
#
#   bash status_page.sh            install, or update with new values
#   bash status_page.sh --check    ask SATOM, the web server and the directory now
#   bash status_page.sh --remove   take everything away (installed packages stay)
#
# Values come from the environment (SATOM sets them); what is missing is asked when
# you run it by hand. It runs its OWN Apache, with its own configuration and port:
# the web sites of this server are not touched.
#
#   /etc/satom-status/           settings, token, password of the directory, certificate
#   /var/www/satom-status/       the page and the last answer of SATOM
#   satom-status.timer           asks SATOM every minute
#   satom-status-web.service     the page
set -u
ETC=/etc/satom-status
WWW=/var/www/satom-status
BIN=/usr/local/lib/satom-status
RUNUSER=satom-status
PROBLEMS=0
say()  { printf '%s\n' "$*"; }
good() { say "OK    $*"; }
bad()  { say "FAIL  $*"; PROBLEMS=$((PROBLEMS + 1)); }
die()  { say "FAIL  $*"; exit 1; }
[ "$(id -u)" = 0 ] || die "run it as root (in SATOM: a credential that may use sudo)"
command -v systemctl >/dev/null || die "this server has no systemd"

# ---------------------------------------------------------------- --check --
check() {
  [ -f "$ETC/httpd.conf" ] || die "the status page is not installed on this server"
  systemctl start satom-status.service 2>/dev/null
  python3 - "$WWW/status.json" <<'PY' || PROBLEMS=$((PROBLEMS + 1))
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except (OSError, ValueError) as exc:
    print("FAIL  no answer of SATOM yet: %s" % exc); sys.exit(1)
c = d.get("collector") or {}
if not c.get("ok"):
    print("FAIL  SATOM: %s" % c.get("error")); sys.exit(1)
print("OK    SATOM answers: %d service(s)" % len(d.get("services") or []))
PY
  local port log mark
  port=$(sed -n 's/^Listen //p' "$ETC/httpd.conf")
  log=$(sed -n 's/^ErrorLog "\(.*\)"/\1/p' "$ETC/httpd.conf")
  mark=$(wc -l < "$log" 2>/dev/null || echo 0)
  if ! systemctl is-active -q satom-status-web.service; then
    bad "the web server does not run: journalctl -u satom-status-web"
    return
  fi
  python3 - "$port" <<'PY' || PROBLEMS=$((PROBLEMS + 1))
import base64, ssl, sys, urllib.error, urllib.request
ctx = ssl._create_unverified_context()          # this server asking itself
def ask(path, auth=None):
    r = urllib.request.Request("https://127.0.0.1:%s%s" % (sys.argv[1], path))
    if auth:
        r.add_header("Authorization", "Basic " + base64.b64encode(auth).decode())
    try:
        return urllib.request.urlopen(r, context=ctx, timeout=20).status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception as exc:
        return str(exc)
got = [ask("/"), ask("/status.json"), ask("/", b"satom-status-check:not-a-password")]
if got[:2] == [401, 401] and got[2] in (401, 500):
    print("OK    nobody enters without signing in"); sys.exit(0)
print("FAIL  the page answered %s where a sign-in was expected" % got); sys.exit(1)
PY
  sleep 1
  local said
  said=$(tail -n +"$((mark + 1))" "$log" 2>/dev/null | grep -iE 'ldap' | grep -viE 'user not found|no such object' | tail -1)
  if [ -n "$said" ]; then
    bad "the directory did not answer the search:"
    say "      $said"
  else
    good "the directory answers and the searching account may search"
  fi
}

if [ "${1:-}" = --check ]; then
  check
  [ "$PROBLEMS" = 0 ]; exit
fi

# --------------------------------------------------------------- --remove --
if [ "${1:-}" = --remove ]; then
  port=$(sed -n 's/^Listen //p' "$ETC/httpd.conf" 2>/dev/null)
  systemctl disable --now satom-status.timer satom-status-web.service 2>/dev/null
  systemctl stop satom-status.service 2>/dev/null
  if [ -n "$port" ] && command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --remove-port="$port/tcp"; firewall-cmd -q --reload
  fi
  rm -f /etc/systemd/system/satom-status.service /etc/systemd/system/satom-status.timer \
        /etc/systemd/system/satom-status-web.service /etc/logrotate.d/satom-status
  rm -rf /etc/satom-status /var/www/satom-status /usr/local/lib/satom-status /var/log/satom-status
  systemctl daemon-reload
  systemctl reset-failed 'satom-status*' 2>/dev/null
  id "$RUNUSER" >/dev/null 2>&1 && userdel "$RUNUSER"
  good "the status page is gone. The packages of Apache stay installed."
  say "      Removed by hand? Then revoke its token in SATOM: Administrator > Access > Tokens."
  exit 0
fi
[ -z "${1:-}" ] || die "use no option, --check or --remove"

# ---------------------------------------------------------------- values --
ask() {   # name, question, default, secret
  local v="${!1:-}"
  if [ -z "$v" ] && [ -t 0 ]; then
    if [ -n "${4:-}" ]; then read -r -s -p "$2: " v; echo; else read -r -p "$2${3:+ [$3]}: " v; fi
  fi
  printf -v "$1" '%s' "${v:-${3:-}}"
}
ask SATOM_URL     "Address of SATOM (https://...)"
ask PORT          "Port of the page" 8443
ask LDAP_HOSTS    "Domain controllers, separated by spaces"
ask LDAP_TLS      "Encryption: ldaps or starttls" ldaps
ask LDAP_ATTR     "Attribute with the user name (AD: sAMAccountName, LDAP: uid)" sAMAccountName
ask LDAP_BASE     "Search base (DC=example,DC=com)"
ask LDAP_BIND_DN  "Account that searches (full name in the directory)"
ask LDAP_GROUP    "Group that may enter (full name in the directory)"
LDAP_USERS="${LDAP_USERS:-}"
[ -s "$ETC/ldap-password" ] || ask LDAP_PASSWORD "Password of the account that searches" "" secret
[ -s "$ETC/token" ] || ask SATOM_TOKEN "Token of SATOM (capability backend_status)" "" secret
LDAP_PASSWORD="${LDAP_PASSWORD:-}"; SATOM_TOKEN="${SATOM_TOKEN:-}"
for n in SATOM_URL PORT LDAP_HOSTS LDAP_BASE LDAP_BIND_DN LDAP_GROUP; do
  [ -n "${!n}" ] || die "$n is empty"
done
for n in SATOM_URL PORT LDAP_HOSTS LDAP_BASE LDAP_BIND_DN LDAP_GROUP LDAP_ATTR LDAP_USERS; do
  case "${!n}" in *[\"\\\?]*|*$'\n'*) die "$n: quotes, backslashes, question marks and line breaks are not allowed" ;; esac
done
case "$SATOM_URL" in https://*) ;; *) die "SATOM_URL starts with https://" ;; esac
case "$LDAP_TLS" in
  ldaps) SCHEME=ldaps; LMODE=SSL ;;
  starttls) SCHEME=ldap; LMODE=STARTTLS ;;
  *) die "LDAP_TLS is ldaps or starttls: a password never travels in clear" ;;
esac
[ -n "$LDAP_PASSWORD" ] || [ -s "$ETC/ldap-password" ] || die "the password of the searching account is missing"
[ -n "$SATOM_TOKEN" ] || [ -s "$ETC/token" ] || die "the token is missing: tick New token in SATOM"

# -------------------------------------------------------------- packages --
. /etc/os-release
lacking() {   # only what is not there: naming an installed package would also upgrade it
  local p; for p in "$@"; do rpm -q "$p" >/dev/null 2>&1 || printf '%s ' "$p"; done
}
case " $ID ${ID_LIKE:-} " in
  *" debian "*|*" ubuntu "*)
    WUSER=www-data
    if ! [ -x /usr/sbin/apache2 ]; then     # the binary only: no site on port 80 appears
      export DEBIAN_FRONTEND=noninteractive
      apt-get -q update >/dev/null 2>&1
      apt-get -q -y --no-install-recommends install apache2-bin || die "apache2-bin could not be installed"
    fi
    command -v openssl >/dev/null || apt-get -q -y install openssl || die "openssl could not be installed" ;;
  *" rhel "*|*" fedora "*|*" centos "*)
    WUSER=apache
    LACK=$(lacking httpd mod_ssl mod_ldap python3 openssl)
    if [ -n "$LACK" ]; then
      HAD_SSL=$(rpm -q mod_ssl >/dev/null 2>&1 && echo yes)
      dnf -q -y install $LACK || die "httpd, mod_ssl and mod_ldap could not be installed"
      # A new mod_ssl brings a site on port 443: the sites of this server stay as they were.
      [ -n "$HAD_SSL" ] || echo "# Emptied by the SATOM status page: it added mod_ssl only for its own Apache." > /etc/httpd/conf.d/ssl.conf
    fi ;;
  *" suse "*|*" sles "*|*" opensuse "*)
    WUSER=wwwrun
    LACK=$(lacking apache2 apache2-prefork python3 openssl)
    if [ -n "$LACK" ]; then
      zypper -q -n install --no-recommends $LACK || die "apache2 could not be installed"
    fi ;;
  *) die "$PRETTY_NAME: Debian, Ubuntu, Red Hat, Rocky, Alma, SUSE and openSUSE are supported" ;;
esac
command -v python3 >/dev/null || die "python3 is missing"
id "$WUSER" >/dev/null 2>&1 || die "Apache's account $WUSER does not exist"
WGROUP=$(id -gn "$WUSER")
HTTPD=
for f in /usr/sbin/apache2 /usr/sbin/httpd /usr/sbin/httpd-prefork; do [ -x "$f" ] && HTTPD=$f && break; done
[ -n "$HTTPD" ] || die "Apache is installed but its program was not found"

load() {   # LoadModule lines for what is not built in
  local static dir m found
  static=$("$HTTPD" -l 2>/dev/null)
  for m in "$@"; do
    case "$static" in *"mod_$m.c"*) continue ;; esac
    found=
    for dir in /usr/lib/apache2/modules /usr/lib64/httpd/modules /usr/lib64/apache2-prefork /usr/lib64/apache2 /usr/lib/apache2; do
      [ -f "$dir/mod_$m.so" ] && found="$dir/mod_$m.so" && break
    done
    [ -n "$found" ] || { say "NOTE  module mod_$m was not found" >&2; return 1; }
    printf 'LoadModule %s_module %s\n' "$m" "$found"
  done
}
case "$("$HTTPD" -l 2>/dev/null)" in
  *prefork.c*|*event.c*|*worker.c*) MPM= ;;
  *) MPM=$(load mpm_event 2>/dev/null) || MPM=$(load mpm_prefork) || die "Apache has no process module" ;;
esac
MODULES=$(load authn_core authz_core authz_user auth_basic ldap authnz_ldap socache_shmcb ssl \
               headers dir mime reqtimeout unixd log_config) || die "an Apache module is missing (see the line above)"

# ----------------------------------------------------------------- files --
umask 022
id "$RUNUSER" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin "$RUNUSER" || die "the account $RUNUSER could not be made"
RGROUP=$(id -gn "$RUNUSER")
mkdir -p "$ETC" "$BIN" "$WWW" /var/log/satom-status
chmod 755 "$ETC"; chmod 750 /var/log/satom-status
chown "$RUNUSER:$WGROUP" "$WWW"; chmod 750 "$WWW"

put() {   # path, mode, owner: the content comes from stdin, in one step
  local t; t=$(mktemp "$1.XXXXXX") || die "$1 could not be written"
  cat > "$t" && chmod "$2" "$t" && chown "$3" "$t" && mv -f "$t" "$1" || die "$1 could not be written"
}
[ -z "$SATOM_TOKEN" ] || printf '%s' "$SATOM_TOKEN" | put "$ETC/token" 640 "root:$RGROUP"
[ -z "$LDAP_PASSWORD" ] || printf '%s' "$LDAP_PASSWORD" | put "$ETC/ldap-password" 600 root:root
printf '%s\n' "$SATOM_URL" | put "$ETC/satom-url" 644 root:root
CA=
for i in 1 2 3 4 5 6 7 8 9; do n="CA_PEM_$i"; CA="$CA${!n:-}"; done
[ -z "$CA" ] || printf '%s\n' "$CA" | put "$ETC/ca.pem" 644 root:root
if ! [ -s "$ETC/tls.crt" ] || ! [ -s "$ETC/tls.key" ]; then
  FQDN=$(hostname -f 2>/dev/null || hostname); ADDR=$(hostname -I 2>/dev/null | awk '{print $1}')
  T=$(mktemp -d); chmod 700 "$T"
  printf '[req]\ndistinguished_name=d\nx509_extensions=e\nprompt=no\n[d]\nCN=%s\n[e]\nsubjectAltName=DNS:%s%s\n' \
    "${FQDN:0:64}" "$FQDN" "${ADDR:+,IP:$ADDR}" > "$T/c"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -config "$T/c" -keyout "$T/k" -out "$T/p" 2>/dev/null \
    || die "openssl could not make a certificate"
  put "$ETC/tls.key" 600 root:root < "$T/k"; put "$ETC/tls.crt" 644 root:root < "$T/p"; rm -rf "$T"
  say "NOTE  the page uses a certificate made here, so browsers warn. Put yours in $ETC/tls.crt and"
  say "      $ETC/tls.key, then: systemctl reload satom-status-web"
fi

put "$BIN/collect.py" 755 root:root <<'PY'
#!/usr/bin/env python3
"""Asks SATOM for the state of the backends and keeps the answer for the page.
When SATOM does not answer, the last answer stays and says why."""
import json
import os
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request

ETC, OUT = "/etc/satom-status", "/var/www/satom-status/status.json"


def read(name):
    with open(os.path.join(ETC, name)) as fh:
        return fh.read().strip()


def ask():
    ctx = ssl.create_default_context()
    ca = os.path.join(ETC, "ca.pem")
    if os.path.exists(ca):
        ctx.load_verify_locations(ca)
    req = urllib.request.Request(read("satom-url") + "/api/v1/backends/status", headers={
        "Authorization": "Bearer " + read("token"), "Accept": "application/json",
        "User-Agent": "satom-status-page"})
    try:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
            got = json.loads(r.read(20000000).decode("utf-8"))
        if not isinstance(got.get("services"), list):
            return None, "the answer is not the state of the backends"
        return got, ""
    except urllib.error.HTTPError as exc:
        try:
            why = json.loads(exc.read(20000).decode("utf-8")).get("message") or ""
        except (ValueError, AttributeError):
            why = ""
        return None, "SATOM answered %d. %s" % (exc.code, why)
    except (OSError, ValueError) as exc:
        return None, "SATOM did not answer: %s" % (getattr(exc, "reason", None) or exc)


def main():
    got, error = ask()
    if got is None:
        try:
            with open(OUT) as fh:
                got = json.load(fh)
        except (OSError, ValueError):
            got = {"services": [], "summary": {}, "generated_at": ""}
    got["collector"] = {"ok": not error, "error": error.strip(),
                        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(OUT))
    with os.fdopen(fd, "w") as fh:
        json.dump(got, fh)
    os.chmod(tmp, 0o644)            # the folder keeps other accounts out
    os.replace(tmp, OUT)
    if error:
        print(error, file=sys.stderr)
    return 1 if error else 0


if __name__ == "__main__":
    sys.exit(main())
PY

put "$WWW/index.html" 644 root:root <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>State of the services</title>
<link rel="stylesheet" href="page.css"></head>
<body><main>
<header><h1>State of the services</h1><p id="when" role="status">Loading…</p></header>
<p id="problem" role="alert" hidden></p>
<p id="counts"></p>
<label for="q">Search</label> <input id="q" type="search" autocomplete="off">
<label><input id="only" type="checkbox"> Only what needs attention</label>
<div class="scroll"><table><thead><tr><th scope="col">State</th><th scope="col">Service</th>
<th scope="col">Servers up</th><th scope="col">Servers</th><th scope="col">What it means</th>
<th scope="col">Checked</th></tr></thead><tbody id="rows"></tbody></table></div>
<p id="none" hidden>Nothing to show.</p>
</main><script src="page.js"></script></body></html>
HTML
put "$WWW/page.css" 644 root:root <<'CSS'
:root{color-scheme:light dark;--bg:#f5f7fa;--card:#fff;--ink:#1d2733;--soft:#5b6776;--line:#d9dfe7;
--ok:#1b7f4d;--warn:#8a5a00;--bad:#b3261e;--unknown:#5b6776}
@media (prefers-color-scheme:dark){:root{--bg:#12171e;--card:#1b222c;--ink:#e6ebf1;--soft:#a3afbd;
--line:#303a47;--ok:#5fd39b;--warn:#f0bd5a;--bad:#ff8a80;--unknown:#a3afbd}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px}header{display:flex;flex-wrap:wrap;gap:4px 24px;align-items:baseline}
h1{font-size:22px;margin:0}#when{margin:0;color:var(--soft)}#problem{border:1px solid var(--bad);color:var(--bad);padding:10px 12px;border-radius:6px}
input[type=search]{padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:inherit;font:inherit;margin-right:16px}
.scroll{overflow-x:auto;margin-top:14px;background:var(--card);border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}th{color:var(--soft);font-weight:600;font-size:13px}td small{color:var(--soft);display:block}
.s{font-weight:600;white-space:nowrap}.s::before{content:"";display:inline-block;width:9px;height:9px;border-radius:50%;background:currentColor;margin-right:7px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.unknown{color:var(--unknown)}ul{margin:0;padding:0;list-style:none}
CSS
put "$WWW/page.js" 644 root:root <<'JS'
(function () {
  var WORDS = {ok: 'Up', warn: 'Attention', bad: 'Down', unknown: 'Unknown'};
  var SERVER = {up: 'up', down: 'down', out: 'out for maintenance', unknown: 'not checked'};
  var ORDER = ['bad', 'warn', 'unknown', 'ok'], data = null;
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, text, cls) { var e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
  function time(iso) { return iso ? new Date(iso).toLocaleString() : 'never'; }
  function draw() {
    if (!data) return;
    var c = data.collector || {}, q = $('q').value.trim().toLowerCase(), only = $('only').checked;
    var old = !data.generated_at || Date.now() - Date.parse(data.generated_at) > 5 * 60000;
    $('when').textContent = 'As of ' + time(data.generated_at);
    $('problem').hidden = !!c.ok && !old;
    $('problem').textContent = c.ok ? 'These data are old.' : 'These data are old. ' + (c.error || '');
    var rows = (data.services || []).slice().sort(function (a, b) {
      return ORDER.indexOf(a.state) - ORDER.indexOf(b.state) || a.service.localeCompare(b.service); });
    $('counts').textContent = ORDER.map(function (k) {
      return rows.filter(function (r) { return r.state === k; }).length + ' ' + WORDS[k].toLowerCase(); }).join(' · ');
    var body = $('rows'); body.textContent = '';
    rows.forEach(function (r) {
      if (only && r.state === 'ok') return;
      if (q && (r.service + ' ' + r.device + ' ' + r.text + ' ' + (r.servers || []).map(function (s) { return s.address; }).join(' ')).toLowerCase().indexOf(q) < 0) return;
      var state = ORDER.indexOf(r.state) < 0 ? 'unknown' : r.state, tr = el('tr'), td;
      td = el('td'); td.appendChild(el('span', WORDS[state], 's ' + state)); tr.appendChild(td);
      td = el('td', r.service); td.appendChild(el('small', r.device)); tr.appendChild(td);
      tr.appendChild(el('td', r.servers_up + ' of ' + r.servers_total));
      td = el('td'); var ul = el('ul');
      (r.servers || []).forEach(function (s) { ul.appendChild(el('li', s.address + ' — ' + (SERVER[s.state] || s.state))); });
      td.appendChild(ul); tr.appendChild(td);
      tr.appendChild(el('td', r.text)); tr.appendChild(el('td', time(r.checked_at)));
      body.appendChild(tr);
    });
    $('none').hidden = body.children.length > 0;
  }
  function load() {
    fetch('status.json', {cache: 'no-store', credentials: 'same-origin'}).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status); return r.json();
    }).then(function (d) { data = d; draw(); }).catch(function (e) {
      $('problem').hidden = false; $('problem').textContent = 'No answer from this server: ' + e.message; });
  }
  $('q').addEventListener('input', draw); $('only').addEventListener('change', draw);
  load(); setInterval(load, 60000);
})();
JS

USERS=
if [ -n "$LDAP_USERS" ]; then USERS="      Require ldap-user $LDAP_USERS"; fi
CALINE=
[ -s "$ETC/ca.pem" ] && CALINE="LDAPTrustedGlobalCert CA_BASE64 $ETC/ca.pem"
put "$ETC/httpd.conf" 600 root:root <<CONF
# Written by the SATOM status page. A new installation overwrites it.
ServerRoot "$ETC"
ServerName $(hostname -f 2>/dev/null || hostname)
PidFile "/run/satom-status-web.pid"
Listen $PORT
$MPM
$MODULES
User $WUSER
Group $WGROUP
ServerTokens Prod
ServerSignature Off
TraceEnable Off
Timeout 60
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
LogLevel warn authnz_ldap:info
ErrorLog "/var/log/satom-status/error.log"
LogFormat "%h %u %t \"%r\" %>s %b" common
CustomLog "/var/log/satom-status/access.log" common
$CALINE
LDAPVerifyServerCert On
LDAPConnectionTimeout 5
LDAPCacheTTL 60
LDAPOpCacheTTL 60
SSLSessionCache none
SSLEngine on
SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
SSLCertificateFile "$ETC/tls.crt"
SSLCertificateKeyFile "$ETC/tls.key"
TypesConfig /dev/null
AddType text/html .html
AddType text/css .css
AddType application/javascript .js
AddType application/json .json
AddDefaultCharset utf-8
DocumentRoot "$WWW"
DirectoryIndex index.html
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
Header always set X-Content-Type-Options nosniff
Header always set Referrer-Policy no-referrer
Header always set Cache-Control no-store
Header always set Strict-Transport-Security "max-age=31536000"
<Directory "/">
  AllowOverride None
  Require all denied
</Directory>
<Directory "$WWW">
  Options None
  AllowOverride None
  AuthType Basic
  AuthName "State of the services"
  AuthBasicProvider ldap
  AuthLDAPURL "$SCHEME://$LDAP_HOSTS/$LDAP_BASE?$LDAP_ATTR?sub?(objectClass=*)" $LMODE
  AuthLDAPBindDN "$LDAP_BIND_DN"
  AuthLDAPBindPassword "exec:/bin/cat $ETC/ldap-password"
  AuthLDAPGroupAttribute member
  AuthLDAPGroupAttribute uniqueMember
  AuthLDAPGroupAttributeIsDN on
  AuthLDAPMaxSubGroupDepth 5
  AuthLDAPSubGroupAttribute member
  AuthLDAPSubGroupAttribute uniqueMember
  AuthLDAPSubGroupClass group
  AuthLDAPSubGroupClass groupOfNames
  AuthLDAPSubGroupClass groupOfUniqueNames
  LDAPReferrals Off
  <RequireAll>
      Require ldap-group $LDAP_GROUP
$USERS
  </RequireAll>
</Directory>
CONF

put /etc/systemd/system/satom-status.service 644 root:root <<UNIT
[Unit]
Description=SATOM status page: ask SATOM for the state of the backends
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=$RUNUSER
NoNewPrivileges=yes
ExecStart=/usr/bin/env python3 $BIN/collect.py
UNIT
put /etc/systemd/system/satom-status.timer 644 root:root <<'UNIT'
[Unit]
Description=SATOM status page: every minute
[Timer]
OnBootSec=30
OnUnitActiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
UNIT
put /etc/systemd/system/satom-status-web.service 644 root:root <<UNIT
[Unit]
Description=SATOM status page: web server on port $PORT
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=$HTTPD -f $ETC/httpd.conf -DFOREGROUND
ExecReload=/bin/kill -USR1 \$MAINPID
KillMode=mixed
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
put /etc/logrotate.d/satom-status 644 root:root <<'ROT'
/var/log/satom-status/*.log {
  weekly
  rotate 8
  compress
  missingok
  notifempty
  copytruncate
}
ROT

# ------------------------------------------------------------------ start --
if command -v getenforce >/dev/null && [ "$(getenforce)" != Disabled ]; then
  command -v restorecon >/dev/null && restorecon -R "$WWW" "$ETC" "$BIN"
  setsebool -P httpd_can_connect_ldap on 2>/dev/null
fi
"$HTTPD" -t -f "$ETC/httpd.conf" 2>&1 | grep -v 'Syntax OK'
"$HTTPD" -t -f "$ETC/httpd.conf" >/dev/null 2>&1 || die "Apache refuses the configuration (see the line above)"
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd -q --permanent --add-port="$PORT/tcp"; firewall-cmd -q --reload
  say "NOTE  port $PORT is open in firewalld"
fi
systemctl daemon-reload
systemctl enable satom-status.timer satom-status-web.service >/dev/null 2>&1
systemctl restart satom-status.timer satom-status-web.service
sleep 2
check
say "      The page: https://$(hostname -f 2>/dev/null || hostname):$PORT/"
[ "$PROBLEMS" = 0 ]

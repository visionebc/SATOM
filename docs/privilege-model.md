# SATOM — Privilege model and HA trust

Status: **normative**. Applies to `install-satom.sh` v1.2 and later, and to any
node migrated with `deploy/migrate-deprivilege.sh`.

This document exists because every earlier version of SATOM ran the whole
product as `root`, and the HA pair trusted each other with an unrestricted
`root` SSH key. Both are fixed. Read this before changing a systemd unit, a
sudoers rule, or anything under `pki/`.

---

## 1. The one rule

> **The web worker never has a privilege it can be tricked into using.**

SATOM parses attacker-influenced input all day: REST payloads from FortiWeb,
FortiADC and FortiAnalyzer appliances, uploaded firmware, PEM blobs pasted into
the certificate manager, backup containers pulled off `backup-server`. The process
doing that parsing must not be able to install a package, write a unit file, or
open a shell on the peer node.

---

## 2. Accounts

| Account | Used by | Shell | Notes |
|---|---|---|---|
| `satom` (default; `SATOM_APP_USER` overrides) | web, scheduler, reconciler, alerts, cert-renew, git-publish, ha-datasync | `nologin` | Owns `/opt/satom` and `/var/log/satom` |
| `root` | `satom-updater.service` only | — | The single privileged runner |
| `satom` | Postgres role **only** | n/a | Legacy name, deliberately not renamed |
| `satominstall` (any name) | running the installer | `bash` | **Temporary.** `sudo` to one binary at one fixed path; removed after the install window |

`satom` as a *Linux* user is a legacy artifact on nodes installed before
v1.2. It is unrelated to the Postgres role of the same name — the app connects
over TCP with a password, not peer auth. Migrated nodes may keep the name by
setting `SATOM_APP_USER=satom`; fresh installs get `satom`.

### Filesystem ownership

```
/opt/satom              satom:satom  0750
/opt/satom/.env         root:satom   0640   # app READS it, never writes it
/opt/satom/state        satom:satom  0700   # node-local cert-renew journal
/opt/satom/.ssh         satom:satom  0700   # HA datasync identity
/opt/satom/pki          satom:satom  0750   # 0700 on internal-ca/
/var/log/satom          satom:satom  0755
```

`.env` is root-owned on purpose: it holds `FERNET_KEY` and the DB password. The
app only ever needs to read it, so a write primitive in the web worker cannot
rewrite the app's own secrets.

### The installer account is not the service account

Two accounts, two lifetimes, two `sudoers` files. Conflating them is the single
easiest way to undo this whole document:

| | `/etc/sudoers.d/satom-installer` | `/etc/sudoers.d/satom` |
|---|---|---|
| Grantee | the human running the install | the service account |
| Grant | `bash /opt/staging/install-satom.sh` (+ its subcommands) | `nginx -t`, `systemctl reload nginx` |
| Lifetime | the install window, then `rm` | permanent |
| Equivalent to root? | **yes, in practice** | no |

Installing *is* root: it creates accounts, installs distro packages, writes unit
files and reconfigures Postgres and nginx. There is no honest subset — a rule
granting `apt-get install` is root anyway, because a `.deb` runs its own
maintainer scripts as root. So the installer rule does not pretend to reduce
privilege during the install; what it buys is:

1. **No root password is handed out.** The operator uses their own nominal
   account, and `journalctl _COMM=sudo` records who ran it.
2. **The privilege is pinned to one binary at one path**, not a shell.
3. **It is temporary** — the rule is removed once the node is up.
4. **What keeps running afterwards is not root**, which is the part that
   actually matters, because that is the process parsing appliance input.

The path must be fixed and the script must be `root:root`. If the operator can
write `/opt/staging/install-satom.sh`, the rule is `NOPASSWD: ALL` with extra
steps.

Generate the file without shipping the repo:

```bash
bash install-satom.sh --print-sudoers [account]   # needs no root, touches nothing
```

---

## 3. sudo — and what is deliberately NOT granted

`/etc/sudoers.d/satom` grants **exactly two commands**:

```
Cmnd_Alias SATOM_CERT_RELOAD = /usr/sbin/nginx -t, /usr/bin/systemctl reload nginx
satom ALL=(root) NOPASSWD: SATOM_CERT_RELOAD
```

That is the complete list. It exists because `app/services/cert_service.py`
validates and activates a new TLS certificate: it needs `nginx -t` (which reads
private keys under `/etc/nginx/ssl`) and a reload. Nothing else in the web
worker needs root.

Whether this file APPLIES is the host's decision, not SATOM's: a managed
`/etc/sudoers` without `@includedir /etc/sudoers.d`, an LDAP/SSSD sudo source or
a later rule makes `sudo -n` answer "a password is required" on a correctly
installed node. `cert_service` therefore treats a sudo refusal as "use the root
runner": it enqueues `nginx.service reload` for `satom-updater.path`, whose
handler runs `nginx -t` before the reload. `reload` is allowlisted for nginx
only and is never drawn as a button. The installer checks the rule is honoured
(`runuser -u satom -- sudo -n nginx -t`) and warns if not.

### Rejected: `sudo` for package installation

A rule like `satom ALL=(root) NOPASSWD: /usr/bin/apt install *` **is root**, not
a subset of it. A `.deb` runs its own `preinst`/`postinst` scripts as root, so
permission to install any package is permission to run any code as root. The
same holds for `dnf`, `zypper`, `pacman`, and for `pip install` into a venv the
service account owns.

Package installation happens in exactly two places, both correct:

1. **Install time** — `install-satom.sh` runs as root, once, driven by a human.
2. **Runtime library upgrades** — Settings → Libraries, via the enqueue →
   privileged-runner path in §4. Curated allowlist, never arbitrary names.

### Rejected: unrestricted `systemctl`

`satom ALL=(root) NOPASSWD: /usr/bin/systemctl` lets the worker start *any*
unit, including one it just wrote. Note that the allowlist above pins both the
verb and the unit: `systemctl reload nginx`, not `systemctl *`.

`systemctl is-active <unit>` (used by `app/services/system_health.py`) needs no
privilege at all and is not in the allowlist.

---

## 4. The privileged runner boundary

Anything that genuinely requires root goes through the pre-existing self-update
mechanism. Nothing about that design changed in v1.2 — it is simply now the
*only* path, instead of one path alongside a root web worker.

```
web worker (satom)                 privileged runner (root)
────────────────────               ─────────────────────────
writes JSON request        ──►     satom-updater.path notices
to data/update-requests/           └─► satom-updater.service
                                       · re-validates the request
                                       · pip / unit install / restart
                                       · health check + auto-rollback
                           ◄──     writes data/update-status/<uid>.json
```

The runner **re-validates** every request against its own allowlist. The web
worker's validation is a UX affordance; the runner's is the security boundary.
A compromised worker can enqueue whatever it likes and still only get the
curated set.

Units and their accounts:

| Unit | Runs as | Why |
|---|---|---|
| `satom.service` | `satom` | Web/gunicorn, `127.0.0.1:8000` behind nginx |
| `satom-scheduler.service` | `satom` | Fires scheduled actions (primary-only guard) |
| `satom-reconciler.service` | `satom` | Stages self-updates; enqueues only |
| `satom-alerts.service` | `satom` | Email/alert engine |
| `satom-cert-renew.service` | `satom` | Uses the two sudo commands above |
| `satom-ha-datasync.service` | `satom` | Pulls peer `data/`. **Cluster mode only** — the installer writes this unit (and its timer) only when the node is joined to a pair, so a standalone node has no such unit at all; the script is additionally role-guarded and is a no-op on whichever node is currently primary |
| **`satom-updater.service`** | **root** | **Installs units, runs pip, restarts services** |

`satom-updater.path` + `.service` are the only units that must stay root. If you
find yourself adding a second one, you are probably about to reintroduce this
whole problem.

---

## 4b. The container counterpart: the operations agent

The Docker stack has no systemd and no root runner, so by default it renounces
what the runner does (`app/runtime.py`). Since 2.3.0 an **optional** `agent`
service (`deploy/docker/compose.agent.yaml`, off by default) is the same model
in container form. Nothing in the web changes side: it writes the same request
file into the same `data/update-requests/` path and polls the same
`data/update-status/<uid>.json` — in the container those two paths are the
volumes `satom-agent-requests` and `satom-agent-status`, shared with the agent.

| Host install | Container stack with the agent |
|---|---|
| `satom-updater.path` notices a file | the agent polls `satom-agent-requests` every 2 s |
| `satom-updater.service`, root | `agent`, uid 0, the **only** container that mounts `/var/run/docker.sock` — which is root on the host |
| re-validates against its own allowlist | re-validates against its own closed tables (`deploy/docker/satom_agent.py`): three request kinds, a fixed set of keys per kind, a fixed service → action table, `X.Y.Z` versions only, PEM-only certificates |
| pip / unit install / restart | restart a service of the `satom` project; switch the stack to a release; import a certificate into `satom-pki` and reload `proxy` gracefully (`nginx -t`, then SIGHUP — never a restart) |
| health check + auto-rollback | an update waits up to 420 s for `web` to be healthy and otherwise rolls back to the previous tree and image |
| writes `update-status/<uid>.json` | writes `<uid>.json` in the same shape (`"runner": "container-agent"`), symlink-safe |
| promotion (`satom-promote.sh`) | **not performed** — `ha_promote` is never delegated; failover stays manual |

The same rule holds in both columns: **the web worker's validation is a UX
affordance; the privileged side's is the security boundary.** The container
adds two requirements the host does not need, because there the privileged
side is a different container rather than a different Unix account:

* **Declared and alive.** `app/runtime.py` delegates a capability only when
  the overlay declares the agent (`SATOM_AGENT=docker`) *and* its heartbeat is
  younger than 60 s. A queue nobody drains must refuse, not accept.
* **Unreachable.** The agent publishes no port, listens on nothing and is not
  on the `satom` network; its only input is the request volume.

The agent is as much root as `satom-updater.service`, and more directly:
whoever controls it controls the engine. The operator manual,
[`docker-compose.md`](docker-compose.md) §7, is the review checklist.

---

## 5. HA trust between nodes

### What was wrong

Up to v1.1 the **primary** generated the datasync keypair and shipped the
**private half inside the join key** — a base64 blob that also carries the
internal CA private key, `FERNET_KEY`, `SECRET_KEY` and both DB passwords, and
that a human pastes between two terminals. The matching `authorized_keys` entry
on the primary had no `from=`, no `restrict` and no `command=`: whoever held
that join key had an interactive **root shell on the primary from any address**.

### What it is now

1. The **secondary generates its own keypair** during install. The private key
   is written once, to `/opt/satom/.ssh/id_ha_rsync`, and never leaves the disk.
2. `rsync_key` is **removed from the join key payload**.
3. The secondary prints its **public** key plus the exact command to run on the
   primary:

   ```
   sudo ./install-satom.sh --authorize-peer <standby-ip> "ssh-ed25519 AAAA..."
   ```

4. That subcommand appends a fully constrained entry to the *service account's*
   `authorized_keys` — not root's:

   ```
   from="192.0.2.249",restrict,command="/usr/local/sbin/satom-ha-rsync-shell" ssh-ed25519 AAAA...
   ```

   * `from=` — only from the standby's address.
   * `restrict` — no pty, no agent/port/X11 forwarding, no user-rc.
   * `command=` — the key cannot run anything else, ever.

5. `satom-ha-rsync-shell` accepts **only** `rsync --server --sender` rooted at
   `/opt/satom/data`, and rejects shell metacharacters. `--sender` is rsync's
   read side, so the key is structurally incapable of writing to the primary.
   SATOM ships this wrapper rather than depending on `rrsync`, which lives at
   different paths per distro and is absent on some.

6. The peer's host key is seeded with `ssh-keyscan` during the join, and the
   client uses `StrictHostKeyChecking=yes`. The previous `accept-new` meant the
   first connection trusted whatever answered on that IP.

### Verifying it

From the standby:

```bash
sudo -u satom ssh -i /opt/satom/.ssh/id_ha_rsync satom@<primary-ip> true
# MUST be refused. A shell here means the forced command is missing.

sudo systemctl start satom-ha-datasync.service
sudo systemctl show satom-ha-datasync.service -p Result --value   # => success
```

### Known gap: the reverse direction

After a promote, the old primary becomes a standby and needs to pull from the
new one — but only one direction is authorized at install time. Run
`--authorize-peer` on the *new* primary for the *old* one as part of the
promote runbook. `/usr/local/sbin/satom-ha-datasync.sh` must also be present on
both nodes; before v1.2 it was installed only on the standby.

---

## 5b. Why `User=` lives in a drop-in, not in the unit file

**This is the single most important durability detail of the whole model, and it
was learned the hard way.** After the v1.2 migration the standby was found back
on `User=root` for exactly three units: `satom.service`,
`satom-scheduler.service` and `satom-reconciler.service`.

Those three were, at the time, the only templates that `deploy/` shipped *and*
that the runner re-copied. `UNIT_FILES` is now derived from the directory
listing (2026-08-07 — the hand-written list had drifted to six names while
`deploy/` shipped ten, so `satom-alerts.*` and `satom-cert-renew.*` were never
refreshed at all), which means **every** template is re-copied on **every**
update and the drop-in is the only thing keeping any of them de-privileged:

```python
for unit in UNIT_FILES:
    src = APP / "deploy" / unit
    if src.exists():
        subprocess.run(["cp", str(src), "/etc/systemd/system/" + unit])
```

The templates declare `User=root`, so a `sed` applied to the live unit file is
erased by the next code update. The privilege model silently reverts — the app
goes back to root and nothing alerts anyone.

The fix is a systemd drop-in, which is a **separate file** and therefore
survives overwriting the unit:

```
/etc/systemd/system/satom.service.d/10-app-user.conf
```
```ini
[Service]
User=satom
Group=satom
```

Three writers keep it in place, and all three derive the account the same way so
there is no environment variable to forget:

| Writer | When |
|---|---|
| `installers/install-satom.sh` (`satom_enforce_unit_user`) | at install, once every unit exists |
| `deploy/migrate-deprivilege.sh` | when migrating a legacy node |
| `deploy/self_update_runner.py` (`enforce_unit_user`) | after the unit copy, before `daemon-reload` |

`satom-updater.{service,path}` is deliberately **excluded** from that list: it
*is* the privileged runner and must stay root.

`self_update_runner.APP_USER` is derived from the **owner of the app tree**
(`_app_user_from_tree()`), not from `FM_APP_USER`'s old `satom` default: a
fresh install creates `satom` and nobody sets that variable, so the runner would
otherwise run `pip` and `flask` as the wrong account. If the tree is root-owned
(an un-migrated node) it returns `root` and no drop-in is written — self-healing
and safe on any node.

Verify durability by reproducing the original breakage:

```bash
cp /opt/satom/deploy/satom.service /etc/systemd/system/satom.service   # says root
systemctl daemon-reload && systemctl restart satom.service
systemctl show satom.service -p User --value      # -> satom  (the drop-in wins)
ps -o user= -p $(systemctl show satom.service -p MainPID --value)
```

**Lesson for any future privilege or hardening change:** if the setting lives in
a file that a deploy step regenerates, it is not applied — it is merely
scheduled for deletion. Put it in a drop-in, a `conf.d/`, or the generator.

---

## 5c. Signed releases (root-side content)

The update runner is the only SATOM unit that runs as root, and it installs
unit files and runs the `install-*.sh` scripts from `deploy/` — content the service account can
edit. Signed-release enforcement pins that root-side content to a release the
operator signed.

* **Anchor:** `/etc/satom/release-trust.allowed_signers` (root:root, 0644), one
  line per trusted key: `satom-release namespaces="git" ssh-ed25519 AAAA...`.
  A single key at `/etc/satom/release-trust.pub` also works. No anchor =
  commit-signature enforcement off (see "Without an anchor" below).
* **Without an anchor (SEC-01, 2026-12-18):** a signed update **package**
  always runs its units and `install-*.sh` from a root-only copy of the
  verified package, never from `/opt/satom/deploy`, and keeps that `deploy/`
  in `/var/lib/satom-release/verified-deploy`. A later git update or a
  system-package refresh on that node takes root-side content from that copy
  while the working tree's `deploy/` is byte-identical to it, and **holds**
  the root-side refresh (warning, application still updates) when it differs.
* **HA standby without an anchor:** it follows its primary by git and never
  applies a package itself. When its `deploy/` does not match the kept copy,
  the runner first runs `satom-ha-datasync.service` (so the primary's
  `data/update-uploads/` is current), then takes each signed
  `satom-update-*.tar.gz` there, newest first: copied once into root-only
  space, verified against **this node's** `/etc/satom/update-keys`
  (signature, every hash), refused when older than
  `/var/lib/satom-release/package-version`. The first whose `deploy/` is the
  working tree's (per-file sha256 from the signed `app_tree` for /2, byte
  comparison with the signed `app.tar.gz` for /1) becomes the kept copy and
  root runs that. The datasync channel is not trusted: a forged or replaced
  upload fails verification. No such package -> the root-side refresh is
  **held** (warning), never the working tree as root. The same adoption runs
  on a primary whose staged packages match.
* **Residual:** a primary with no anchor that never saw a signed package (a
  git-only installation) still runs the working tree's `deploy/` as root:
  nothing signed exists to compare against. Install an anchor there and sign
  releases.
* **Verification** happens in a root-only mirror (`/var/lib/satom-release/`),
  never inside `/opt/satom`, so nothing the service account writes in
  `.git/config` or attributes is executed by root.
* **Three cases on every update:**
  1. the target commit is signed → root-side content comes from the target;
  2. the target is unsigned but `deploy/` is identical to its newest signed
     ancestor → root-side content comes from that signed commit (same bytes);
  3. `deploy/` changed since the last signed release → the application still
     updates, the root-side refresh is **held** and the update shows a warning.
* **Signing:** on the primary, as root, `satom execute sign-release` (dry run:
  shows the `deploy/` diff since the last signed release) then
  `satom execute sign-release --yes`. It adds one signed empty commit on top of
  `main` with the root-only key `/root/.satom-release/release_ed25519` and
  pushes it; the key never becomes readable by the service account.
  `satom get release trust` shows the anchor, the newest signed commit and
  whether `HEAD`'s `deploy/` matches it.
* The `satom execute reinstall` verbs follow the same rule: with an anchor they
  install from a root-only staged copy of the signed release, otherwise they
  refuse and ask for `sign-release`.
* **Rollback:** remove the anchor file(s) on both nodes; the next update runs
  with enforcement off.

## 6. Migrating an existing node

`deploy/migrate-deprivilege.sh`, one node at a time, **standby first**. It
creates the account (or adopts `satom`), fixes ownership of `state/` and
`/var/log/satom` (root-owned on legacy nodes because the app used to run as
root), installs the sudoers file, rewrites `User=` in the units, and restarts.

Roll back by restoring `/root/satom-units.pre-deprivilege-<ts>/` and removing
`/etc/sudoers.d/satom`.

The venv, PKI and `data/` are **not** touched: they are already owned by the
app account on legacy nodes.

---

## 7. Checklist when adding a feature

- Does it shell out? Then it does **not** run in the web worker. Enqueue it.
- Does it need a new sudo rule? Pin the verb *and* the operand. If you cannot,
  it belongs in the runner.
- Does it write outside `/opt/satom` or `/var/log/satom`? Then it needs the
  runner.
- Does it add a secret to the join key? Justify it in review — that blob is
  already the highest-value artifact in the product.
- **Does it call `runuser` or `su`?** Those only work as root. Any helper script
  that a v1.1 node ran as root and a v1.2 node runs as the service account must
  either branch on `id -u` or stop needing root at all — `deploy/satom-ha-datasync.sh`
  is the worked example: its role probe replaced `runuser -u postgres -- psql`
  with the app's own DB credentials from `.env`. This is not theoretical: the
  hourly SoT publisher (retired 2026-08-05) kept `runuser -u satom -- git`, so
  after the de-privileging it failed every hour — and because the failure was
  swallowed by `|| exit 0`, systemd reported SUCCESS while a whole copy of the
  backup architecture silently stopped being published.
  `tests/test_deploy_scripts.py::test_deploy_scripts_do_not_call_runuser_without_a_root_guard`
  enforces this.
- **Does it hardcode the service account or the database name?** Derive the
  account from the tree owner (`stat -c %U /opt/satom`) and the database from
  `SQLALCHEMY_DATABASE_URI` in `.env`. A fresh install uses `satom` and a
  migrated one may keep `satom`; both must work from the same script.
- **Does a failure exit 0?** Then nobody will ever find out. Prefer a non-zero
  exit so the unit shows `failed` and the alerting picks it up.

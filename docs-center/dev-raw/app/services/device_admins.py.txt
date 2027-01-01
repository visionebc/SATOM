"""Administrator accounts of the devices, one small driver per product.

What a driver answers is one of three things, and the difference is the whole
safety of ``services.device_accounts``:

* it worked;
* :class:`Refused` -- the device answered and said no;
* :class:`NoAnswer` -- nobody knows (no connection, a lock-out, a reply that
  is neither). Never read as "wrong password", never as "the account is gone".

Every fact below was measured on the lab devices on 2026-12-29 (FortiWeb and
FortiADC 8.0, FortiAnalyzer 7.6, FortiGate and FortiAuthenticator 8.0). No
method returns, logs or raises a password or a password hash.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import string
import time
from types import SimpleNamespace

from . import change_freeze

FULL, READ = "full", "read"

#: Accepted by REST and by the CLI of the four products without quoting. No
#: character that is mistaken for another when it is read aloud (0/O, 1/l/I).
LENGTH = 28
_LETTERS = "".join(c for c in string.ascii_letters if c not in "lIoO")
_DIGITS = "23456789"
_SYMBOLS = "-_.+=@"

#: The profile SATOM makes on a FortiADC, which has no read-only one.
ADC_READ_PROFILE = "satom-read"
_ADC_AREAS = ("firewall", "global-load-balance", "link-load-balance", "load-balance", "log",
              "router", "security", "share-resource", "ssli-instance", "system", "user")
_ANY4, _ANY6, _NONE6 = "0.0.0.0/0", "::/0", "::1/128"


class Refused(RuntimeError):
    """The device answered no. The text is safe to show."""


class AlreadyThere(Refused):
    """An administrator with that name exists and SATOM did not make it."""


class NoAnswer(RuntimeError):
    """It is not known what the device thinks. The text is safe to show."""


def new_password() -> str:
    """28 random characters with every class a password policy can ask for; a
    letter first, so no CLI reads it as an option."""
    pools = (string.ascii_uppercase.replace("I", "").replace("O", ""),
             string.ascii_lowercase.replace("l", "").replace("o", ""), _DIGITS, _SYMBOLS)
    rest = [secrets.choice(p) for p in pools]
    rest += [secrets.choice(_LETTERS + _DIGITS + _SYMBOLS) for _ in range(LENGTH - 1 - len(rest))]
    secrets.SystemRandom().shuffle(rest)
    return secrets.choice(_LETTERS) + "".join(rest)


def login_as(row, username: str, password: str):
    """``row`` as the clients and the SSH sessions want it, with another login."""
    keep = {k: getattr(row, k, None) for k in (
        "id", "name", "host", "port", "verify_ssl", "tls_name", "vdom", "kind", "ssh_port",
        "firmware", "model", "fw_version")}
    return SimpleNamespace(**keep, username=username, password=password,
                           ssh_login=username, ssh_secret=password)


def _cidr(ip, mask) -> str:
    try:
        return str(ipaddress.ip_network("%s/%s" % (ip, mask), strict=False))
    except ValueError:
        return "%s %s" % (ip, mask)


def is_open(hosts) -> bool:
    return not hosts or any(str(h).endswith("/0") and ":" not in str(h) for h in hosts)


def admin(name, profile, hosts, *, second_factor=None, type_="local", enabled=True) -> dict:
    """One administrator. ``second_factor`` None = the product does not show it."""
    return {"name": str(name), "profile": str(profile or ""), "hosts": sorted(set(hosts)),
            "open": is_open(hosts), "second_factor": second_factor, "type": type_,
            "enabled": bool(enabled)}


# --------------------------------------------------------------------------- #
#  SSH                                                                         #
# --------------------------------------------------------------------------- #
def ssh_works(login) -> bool:
    """Sign in over SSH and read the status. False = the password was refused.

    The first session after a password change sometimes dies while it opens
    ("Socket is closed"): that is no answer, so it is tried again."""
    from .ssh_console import FortiWriteSSH
    from .ssh_ops import FortiSSHError
    why = ""
    for attempt in range(3):
        if attempt:
            time.sleep(2)
        try:
            with FortiWriteSSH(login) as session:
                if session.run_readonly("get system status").strip():
                    return True
            why = "the session printed nothing"
        except Exception as exc:  # noqa: BLE001 -- told apart just below
            if isinstance(exc, FortiSSHError) and "auth failed" in str(exc):
                return False
            why = str(exc) or type(exc).__name__
    raise NoAnswer("SSH to %s: %s" % (login.name, why[:200]))


#: A FortiGate asks for the password of who is signed in; a FortiADC asks for
#: the password the changed account has now.
_ASKS_OWN = re.compile(r"current administrator password:\s*$", re.I)
_ASKS_TARGET = re.compile(r"current password for .{0,80}:\s*$", re.I)


def run_cli(login, lines, *, target_password: str = "", hide=()) -> None:
    """Type ``lines`` in one session, answering the device's password
    questions. Stops at the first refusal and leaves the edit with ``abort``."""
    from .cli_writer import CliWriteSession, detect_error, prompt_context, strip_echo
    from .ssh_console import assert_console_command
    secret_values = [s for s in (login.ssh_secret, target_password, *hide) if s]

    def clean(text):
        for value in secret_values:
            text = text.replace(value, "***")
        return text

    for attempt in range(3):
        session = CliWriteSession(login)
        try:
            session.connect()
            break
        except Exception as exc:  # noqa: BLE001 -- nothing was typed yet: safe to repeat
            session.close()
            why = clean(str(exc) or type(exc).__name__)
            if attempt == 2 or "auth failed" in why:     # a second refusal would lock the account
                raise NoAnswer("SSH to %s: %s" % (login.name, why[:200])) from None
            time.sleep(2)
    try:
        shell = session._shell
        for line in lines:
            assert_console_command(line, allow_disruptive=True)
            shell.send(line + "\n")
            answer, asked, end = "", 0, time.time() + 20
            while time.time() < end:
                if not shell.recv_ready():
                    time.sleep(0.1)
                    continue
                answer += shell.recv(16384).decode("utf-8", "replace")
                tail = answer.replace("\r", "")
                own, target = _ASKS_OWN.search(tail), _ASKS_TARGET.search(tail)
                if (own or target) and asked < 3:
                    asked += 1
                    shell.send((login.ssh_secret if own else target_password) + "\n")
                    answer += "(answered)\n"      # or the same question matches again
                    continue
                if prompt_context(answer, login.kind)[0]:
                    time.sleep(0.15)
                    if not shell.recv_ready():
                        break
            else:
                shell.send("abort\n")
                raise NoAnswer("%s did not answer the CLI line '%s'"
                               % (login.name, " ".join(line.split()[:2])))
            error = detect_error(strip_echo(answer.replace("\r", ""), line))
            if error:
                shell.send("abort\n")
                time.sleep(0.5)
                raise Refused("%s refused '%s': %s" % (
                    login.name, " ".join(line.split()[:2]), clean(error["line"] or error["pattern"])[:200]))
    except (Refused, NoAnswer):
        raise
    except Exception as exc:  # noqa: BLE001 -- the socket died in the middle
        raise NoAnswer("SSH to %s: %s" % (login.name, clean(str(exc))[:200])) from None
    finally:
        session.close()


# --------------------------------------------------------------------------- #
#  the drivers                                                                 #
# --------------------------------------------------------------------------- #
class Driver:
    """``row`` is signed in with; it may be an Appliance or :func:`login_as`."""

    can_create = True

    def __init_subclass__(cls, **kw):
        """The password work never waits for the end of a freeze: an account
        half changed locks SATOM and people out."""
        super().__init_subclass__(**kw)
        for name in ("set_password", "_create", "_delete"):
            if name in vars(cls):
                setattr(cls, name, change_freeze.always_passes("device accounts")(vars(cls)[name]))

    def __init__(self, row):
        self.row = row

    # each product: admins(), sign_in(user, password), _create(...),
    # set_password(user, new, current), _delete(user), facts()

    def names(self) -> list:
        return [a["name"] for a in self.admins()]

    def create(self, username, password, rights, hosts=()) -> None:
        """Create the account and read it back."""
        if username in self.names():
            raise AlreadyThere("%s already has an administrator called %s, and SATOM did not make it"
                          % (self.row.name, username))
        self._create(username, password, rights, list(hosts))
        if username not in self.names():
            raise Refused("%s accepted the new administrator %s but does not list it"
                          % (self.row.name, username))

    def delete(self, username) -> None:
        """Delete the account (no error when it is already gone) and read it back."""
        if username in ("admin", self.row.username, self.row.ssh_login):
            raise Refused("SATOM never deletes %s: it signs in with it" % username)
        if username in self.names():
            self._delete(username)
            if username in self.names():
                raise Refused("%s still lists the administrator %s" % (self.row.name, username))

    def sign_in_ssh(self, username, password) -> bool:
        return ssh_works(login_as(self.row, username, password))


class _FortiWeb(Driver):
    PATH = "/api/v2.0/cmdb/system/admin"

    def _call(self, method, query="", data=None, path=PATH):
        from ..clients.fortiweb import FortiWebClient
        try:
            body = [{"data": data}] if data is not None else []
            resp = getattr(FortiWebClient(self.row), method)(path + query, *body)
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("%s: %s" % (self.row.name, type(exc).__name__)) from None
        try:
            body = resp.json()
        except ValueError:
            body = None
        # a read-only administrator is answered with HTTP 220
        if 200 <= resp.status_code < 300 and isinstance(body, dict):
            result = body.get("results")
            code = result.get("errcode") if isinstance(result, dict) else None
            if code in (None, 0, "0"):
                return result
            raise Refused("%s: %s" % (self.row.name, result.get("message") or "error %s" % code))
        result = body.get("results") if isinstance(body, dict) else None
        text = (result.get("message") if isinstance(result, dict) else "") or "HTTP %s" % resp.status_code
        raise (Refused if resp.status_code < 500 else NoAnswer)("%s: %s" % (self.row.name, text))

    def admins(self):
        rows = self._call("get")
        if not isinstance(rows, list) or not rows:
            raise NoAnswer("%s listed no administrators" % self.row.name)
        return [admin(r["name"], r.get("access-profile"),
                      (str(r.get("trusthostv4") or "") + " " + str(r.get("trusthostv6") or "")).split(),
                      type_="local" if r.get("type") == "local-user" else "remote") for r in rows]

    def sign_in(self, username, password):
        from ..clients.fortiweb import FortiWebClient
        try:
            resp = FortiWebClient(login_as(self.row, username, password)).get(
                "/api/v2.0/system/status.systemstatus")
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("%s: %s" % (self.row.name, type(exc).__name__)) from None
        if resp.status_code == 401:
            return False
        if 200 <= resp.status_code < 300:
            return True
        raise NoAnswer("%s answered HTTP %s to the sign-in" % (self.row.name, resp.status_code))

    def _create(self, username, password, rights, hosts):
        self._call("post", data={
            "name": username, "type": "local-user", "domains": "root ",
            "access-profile": "prof_admin" if rights == FULL else "prof_readonly_admin",
            "trusthostv4": " ".join(hosts or [_ANY4]) + " ",
            "trusthostv6": (_NONE6 if hosts else _ANY6) + " ", "password": password})

    def set_password(self, username, new, current=""):
        self._call("put", "?mkey=" + username, {"password": new})

    def _delete(self, username):
        self._call("delete", "?mkey=" + username)

    def facts(self):
        g = self._call("get", path="/api/v2.0/cmdb/system/global")
        p = self._call("get", path="/api/v2.0/cmdb/system/password-policy")
        return {"lockout": int(g.get("admin-lockout-duration") or 60),
                "password_policy": p.get("status") == "enable"}


class _FortiADC(Driver):
    PATH, PROFILES = "/api/system_admin", "/api/system_accprofile"

    def _client(self, row=None):
        from ..clients.fortiadc import FortiADCClient
        if row is not None:
            return FortiADCClient(row)
        if not hasattr(self, "_own"):
            self._own = FortiADCClient(self.row)
        return self._own

    def _call(self, method, path=PATH, params=None, data=None):
        kw = {"json": data} if data is not None else {}
        try:
            resp = self._client()._api(method, path, params=params, **kw)
            if resp.status_code == 401:       # an SSH login of the same user ends its REST session
                del self._own
                resp = self._client()._api(method, path, params=params, **kw)
            payload = resp.json().get("payload")
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("%s: %s" % (self.row.name, type(exc).__name__)) from None
        if resp.status_code >= 500:
            raise NoAnswer("%s: HTTP %s" % (self.row.name, resp.status_code))
        if resp.status_code >= 400 or (method != "GET" and payload != 0) or not isinstance(
                payload, (list, dict, int)):
            raise Refused("%s: %s" % (self.row.name, str(payload)[:160] if payload is not None
                                     else "HTTP %s" % resp.status_code))
        return payload

    def admins(self):
        rows = self._call("GET")
        if not isinstance(rows, list) or not rows:
            raise NoAnswer("%s listed no administrators" % self.row.name)
        return [admin(r["mkey"], "%s%s" % (r.get("profile") or "", "" if r.get("is-system-admin") != "yes"
                                           else " (system administrator)"),
                      str(r.get("trusted-host") or "").split(),
                      second_factor=(r.get("tfa-type") or "none") != "none",
                      type_="local" if r.get("auth_strategy") == "local" else "remote") for r in rows]

    def sign_in(self, username, password):
        import httpx
        client = self._client(login_as(self.row, username, password))
        try:
            client.login()
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 403):
                return False
            raise NoAnswer("%s answered HTTP %s to the sign-in"
                           % (self.row.name, exc.response.status_code)) from None
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("%s: %s" % (self.row.name, type(exc).__name__)) from None
        return bool(client._token)

    def _create(self, username, password, rights, hosts):
        if rights == READ and ADC_READ_PROFILE not in self._profiles():
            self._call("POST", self.PROFILES, data=dict(
                {area: "read" for area in _ADC_AREAS}, mkey=ADC_READ_PROFILE))
        # "is-system-admin: yes" makes the device ignore the profile, so an
        # account that may only read must be "no".
        self._call("POST", data={
            "mkey": username, "passwd": password, "admin-type": "normal", "auth_strategy": "local",
            "vdom": "root ", "wildcard": "disable",
            "trusted-host": " ".join((hosts or [_ANY4]) + [_NONE6 if hosts else _ANY6]) + " ",
            "profile": "super_admin_prof" if rights == FULL else ADC_READ_PROFILE,
            "is-system-admin": "yes" if rights == FULL else "no"})

    def _profiles(self):
        return [p.get("mkey") for p in self._call("GET", self.PROFILES)]

    def set_password(self, username, new, current=""):
        # REST answers "Invalid Old Password" for a system administrator
        # whatever is sent; the CLI changes it.
        run_cli(self.row, ["config system admin", "edit %s" % username,
                           "set password %s" % new, "next", "end"],
                target_password=current, hide=(new,))

    def _delete(self, username):
        self._call("DELETE", params={"mkey": username})
        if ADC_READ_PROFILE in self._profiles() and not any(
                r.get("profile") == ADC_READ_PROFILE for r in self._call("GET")):
            self._call("DELETE", self.PROFILES, params={"mkey": ADC_READ_PROFILE})

    def facts(self):
        p = self._call("GET", "/api/system_password_policy")
        # its lock-out is not shown anywhere; it locks the SOURCE ADDRESS
        return {"lockout": 120, "password_policy": p.get("status") == "enable"}


class _FortiAnalyzer(Driver):
    PATH = "/cli/global/system/admin/user"

    def _call(self, method, url=PATH, data=None):
        from ..clients.fortianalyzer import FortiAnalyzerClient
        client = FortiAnalyzerClient(self.row)
        try:
            client.login()
            got, error = client.call(method, url, data)
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("%s: %s" % (self.row.name, str(exc)[:160] or type(exc).__name__)) from None
        finally:
            client.logout()
        if error:
            raise (Refused if error.startswith(("device code", "code")) else NoAnswer)("%s: %s" % (self.row.name, error[:200]))
        return got

    def admins(self):
        rows = self._call("get")
        if not isinstance(rows, list) or not rows:
            raise NoAnswer("%s listed no administrators" % self.row.name)
        out = []
        for r in rows:
            hosts = []
            for i in range(1, 11):
                pair = r.get("trusthost%d" % i)
                if isinstance(pair, list) and len(pair) == 2 and pair != ["255.255.255.255"] * 2:
                    hosts.append(_cidr(*pair))
                six = str(r.get("ipv6_trusthost%d" % i) or "")
                if six and not six.startswith("ffff:ffff"):
                    hosts.append(six)
            factor = r.get("two-factor-auth")
            out.append(admin(r["userid"], r.get("profileid"), hosts,
                             second_factor=None if factor is None else factor not in (0, "0", "disable"),
                             type_="local" if r.get("user_type") in (None, 0, "local") else "remote"))
        return out

    def sign_in(self, username, password):
        from ..clients.fortianalyzer import FortiAnalyzerClient, FortiAnalyzerError
        client = FortiAnalyzerClient(login_as(self.row, username, password))
        try:
            client.login()
            return True
        except FortiAnalyzerError as exc:
            if "(code -22)" in str(exc):
                return False
            raise NoAnswer("%s: %s" % (self.row.name, exc)) from None     # -23 = locked out
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("%s: %s" % (self.row.name, type(exc).__name__)) from None
        finally:
            client.logout()

    def _create(self, username, password, rights, hosts):
        data = {"userid": username, "password": password,
                "profileid": "Super_User" if rights == FULL else "Restricted_User",
                "rpc-permit": "read-write" if rights == FULL else "read"}
        for i, host in enumerate(hosts, 1):
            net = ipaddress.ip_network(host)
            data["trusthost%d" % i] = [str(net.network_address), str(net.netmask)]
        if hosts:
            data["ipv6_trusthost1"] = _NONE6
        self._call("add", data=data)

    def set_password(self, username, new, current=""):
        # "set" creates what is not there: never let a change make an account
        if username not in self.names():
            raise Refused("%s has no administrator called %s" % (self.row.name, username))
        self._call("set", self.PATH + "/" + username, {"password": new})

    def _delete(self, username):
        self._call("delete", self.PATH + "/" + username)

    def facts(self):
        g = self._call("get", "/cli/global/system/global")
        p = self._call("get", "/cli/global/system/password-policy")
        return {"lockout": int(g.get("admin-lockout-duration") or 60),
                "password_policy": p.get("status") in (1, "1", "enable")}


class _FortiGate(Driver):
    """All of it over SATOM's SSH login: the REST token would need System >
    Administrator Users = Read/Write, and a token cannot touch a super
    administrator at all."""

    def _login(self):
        return login_as(self.row, self.row.ssh_login, self.row.ssh_secret)

    def _show(self):
        from .cli_writer import CliWriteSession
        try:
            with CliWriteSession(self._login()) as session:
                status, _seen, _ctx = session.send_line("get system status", maxt=15)
                if self._has_vdoms(status):
                    session.send_line("config global")
                out = []
                for table in ("admin", "api-user"):
                    text, seen, _ctx = session.send_line(
                        "show full-configuration system " + table, maxt=20)
                    if not seen:
                        raise NoAnswer("%s did not finish the list of administrators" % self.row.name)
                    out.append(text)
                return out
        except NoAnswer:
            raise
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("SSH to %s: %s" % (self.row.name, str(exc)[:200])) from None

    @staticmethod
    def _has_vdoms(status) -> bool:
        m = re.search(r"Virtual domain configuration:\s*(\S+)", status)
        return bool(m) and m.group(1).lower() != "disable"

    def admins(self):
        from .cli_writer import row_values, show_rows
        admins, tokens = self._show()
        out = []
        for chain, lines in show_rows(admins).items():
            if chain[0][0] != "system admin" or len(chain) != 1 or not chain[0][1]:
                continue
            v = row_values(lines, "system admin")["values"]
            hosts = []
            for i in range(1, 11):
                pair = str(v.get("trusthost%d" % i) or "0.0.0.0 0.0.0.0").split()
                if pair != ["0.0.0.0", "0.0.0.0"]:
                    hosts.append(_cidr(*pair))
            factor = v.get("two-factor")
            out.append(admin(chain[0][1], v.get("accprofile"), hosts or [_ANY4],
                             second_factor=None if factor is None else factor != "disable",
                             type_="remote" if v.get("remote-auth") == "enable" else "local"))
        if not out:
            raise NoAnswer("%s listed no administrators" % self.row.name)
        api: dict = {}
        for chain, lines in show_rows(tokens).items():
            if chain[0][0] != "system api-user" or not chain[0][1]:
                continue
            entry = api.setdefault(chain[0][1], {"profile": "", "hosts": []})
            values = row_values(lines, "system api-user")["values"]
            if len(chain) == 1:
                entry["profile"] = values.get("accprofile") or entry["profile"]
            elif values.get("ipv4-trusthost"):
                entry["hosts"].append(_cidr(*str(values["ipv4-trusthost"]).split()[:2]))
        out += [admin("%s (REST token)" % name, e["profile"], e["hosts"] or [_ANY4], type_="token")
                for name, e in api.items()]
        return out

    def names(self):
        return [a["name"] for a in self.admins() if a["type"] != "token"]

    def sign_in(self, username, password):
        return ssh_works(login_as(self.row, username, password))

    sign_in_ssh = sign_in

    def _cli(self, lines, hide=()):
        login = self._login()
        from .ssh_console import FortiWriteSSH
        try:
            with FortiWriteSSH(login) as session:
                vdoms = self._has_vdoms(session.run_readonly("get system status"))
        except Exception as exc:  # noqa: BLE001
            raise NoAnswer("SSH to %s: %s" % (self.row.name, str(exc)[:200])) from None
        run_cli(login, (["config global"] if vdoms else []) + lines, hide=hide)

    def _create(self, username, password, rights, hosts):
        nets = [ipaddress.ip_network(h) for h in hosts]
        self._cli(["config system admin", "edit %s" % username,
                   "set accprofile %s" % ("super_admin" if rights == FULL else "super_admin_readonly"),
                   "set vdom root"]
                  + ["set trusthost%d %s %s" % (i, n.network_address, n.netmask)
                     for i, n in enumerate(nets, 1)]
                  + (["set ip6-trusthost1 " + _NONE6] if nets else [])
                  + ["set password %s" % password, "next", "end"], hide=(password,))

    def set_password(self, username, new, current=""):
        if username not in self.names():       # "edit" creates what is not there
            raise Refused("%s has no administrator called %s" % (self.row.name, username))
        self._cli(["config system admin", "edit %s" % username, "set password %s" % new,
                   "next", "end"], hide=(new,))

    def _delete(self, username):
        self._cli(["config system admin", "delete %s" % username, "end"])

    def facts(self):
        from ..clients.fortigate import FortiGateClient
        client = FortiGateClient(self.row)
        g, _err = client.cmdb("system/global")
        p, _err = client.cmdb("system/password-policy")
        return {"lockout": int((g or {}).get("admin-lockout-duration") or 60),
                "password_policy": p.get("status") == "enable" if isinstance(p, dict) else None,
                "missing_right": self._missing_right(client)}

    @staticmethod
    def _missing_right(client) -> str:
        """What SATOM's REST token would need to manage administrators itself."""
        rows, err = client.cmdb("system/admin")
        if rows:
            return ""
        return ("System > Administrator Users = Read/Write, in the administrator profile of SATOM's "
                "REST token" + ("" if err is None else " (%s)" % err[:80]))


class _FortiAuthenticator(Driver):
    """Read only: POST /localapiadmin/ answers 500 for every valid body on
    8.0.3, and neither the CLI nor a known page manages administrators."""

    can_create = False
    PATH = "/api/v1/localapiadmin/%d/"
    #: The list itself answers 405, so the numbers are asked one by one.
    #: shortcut: stops after 25 free numbers in a row, or at 300; raise it when a
    #: unit with more deleted administrators than that shows up.
    GAP, LAST = 25, 300

    def admins(self):
        from ..clients.fortiauthenticator import FortiAuthenticatorClient
        client, out, free = FortiAuthenticatorClient(self.row), [], 0
        for number in range(1, self.LAST + 1):
            row, err = client._call("GET", self.PATH % number)
            if err and "HTTP 404" not in err:
                raise NoAnswer("%s: %s" % (self.row.name, err[:160]))
            if not isinstance(row, dict):
                free += 1
                if free >= self.GAP:
                    break
                continue
            free = 0
            entry = admin(row.get("username"), "Administrator" if row.get("is_staff") else "User", [],
                          second_factor=bool(row.get("token_auth")), enabled=row.get("active", True))
            entry["open"] = None                # its trusted hosts are not in the answer
            out.append(entry)
        if not out:
            raise NoAnswer("%s listed no administrators" % self.row.name)
        return out

    def facts(self):
        return {"lockout": 60, "password_policy": None}


_DRIVERS = {"fortiweb": _FortiWeb, "fortiadc": _FortiADC, "fortianalyzer": _FortiAnalyzer,
            "fortigate": _FortiGate, "fortiauthenticator": _FortiAuthenticator}
KINDS = tuple(_DRIVERS)


def driver(row) -> Driver:
    return _DRIVERS[row.kind](row)


def can_create(kind: str) -> bool:
    return kind in _DRIVERS and _DRIVERS[kind].can_create

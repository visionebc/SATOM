#!/usr/bin/env python3
"""Open a sealed copy of the emergency accounts, without SATOM.

    python3 open_sealed_accounts.py satom-emergency-20261229-1200.sealed.json
    python3 open_sealed_accounts.py --selftest

Asks for the passphrase typed when the file was downloaded and prints one
block per device. Nothing is written to disk. Needs Python 3.8 or newer and
the Python package "cryptography".
"""
import base64
import getpass
import json
import os
import sys


def _key(passphrase, kdf):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=base64.b64decode(kdf["salt"]), length=32, n=int(kdf["n"]), r=int(kdf["r"]),
                  p=int(kdf["p"])).derive(passphrase.encode("utf-8"))


def open_sealed(text, passphrase):
    """The list of accounts; ValueError when the file or the passphrase is wrong."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        header = json.loads(text)
        sealed = base64.b64decode(header.pop("ct"))
        if header["what"] != "satom-emergency-accounts" or header["v"] != 1:
            raise ValueError
        nonce, key = base64.b64decode(header["nonce"]), _key(passphrase, header["kdf"])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("this is not a sealed copy of the emergency accounts") from None
    try:
        return json.loads(AESGCM(key).decrypt(nonce, sealed, json.dumps(header, sort_keys=True).encode()))
    except InvalidTag:
        raise ValueError("wrong passphrase, or the file was changed") from None


def show(accounts):
    out = []
    for a in accounts:
        out += [a["device"] + "  (" + a["product"] + ", " + a["address"] + ")",
                "  user      " + a["username"], "  password  " + str(a["password"])]
        if a.get("also_try"):
            out.append("  or        " + a["also_try"])
        out += ["  changed   " + a["changed"] + " UTC", ""]
    return "\n".join(out)


def selftest():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    kdf = {"name": "scrypt", "n": 1 << 14, "r": 8, "p": 1, "salt": base64.b64encode(os.urandom(16)).decode()}
    nonce = os.urandom(12)
    header = {"what": "satom-emergency-accounts", "v": 1, "kdf": kdf,
              "nonce": base64.b64encode(nonce).decode()}
    accounts = [{"device": "fw1", "product": "fortiweb", "address": "192.0.2.1", "username": "emergency",
                 "password": "example", "also_try": "", "changed": "2026-01-01 00:00"}]
    sealed = AESGCM(_key("a long passphrase", kdf)).encrypt(
        nonce, json.dumps(accounts).encode(), json.dumps(header, sort_keys=True).encode())
    text = json.dumps(dict(header, ct=base64.b64encode(sealed).decode()))
    assert open_sealed(text, "a long passphrase") == accounts
    assert "example" in show(accounts)
    for bad_text, bad_pass in ((text, "another passphrase"),
                               (text.replace('"v": 1', '"v": 1, "x": 1'), "a long passphrase"),
                               ("{}", "a long passphrase")):
        try:
            open_sealed(bad_text, bad_pass)
        except ValueError:
            continue
        raise AssertionError("a wrong passphrase or a changed file was accepted")
    print("OK: this computer can open sealed copies")


def main(argv):
    try:
        import cryptography  # noqa: F401
    except ImportError:
        sys.exit('The Python package "cryptography" is missing on this computer.')
    if argv == ["--selftest"]:
        return selftest()
    if len(argv) != 1 or argv[0].startswith("-"):
        sys.exit(__doc__)
    try:
        with open(argv[0], encoding="utf-8") as handle:
            text = handle.read()
        print(show(open_sealed(text, getpass.getpass("Passphrase: "))))
    except (OSError, ValueError) as exc:
        sys.exit("Could not open it: %s" % exc)


if __name__ == "__main__":
    main(sys.argv[1:])

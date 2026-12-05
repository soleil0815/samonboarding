# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Automatic trust for LDAPS (trust on first use with pinning) - the same rules as in SAMAUDIT.

Without LDAP_CA_FILE nobody could check the DC's certificate: a machine pretending to be the DC would receive the
passwords of everyone who signs in. So on first contact with a DC its certificate chain is read and the topmost
verifiably connected issuer (usually the enterprise CA; with Samba the self-generated certificate) is remembered in
data/dc-zertifikate.json. Later connections are only accepted if the chain leads back to this pinned certificate and
the server certificate carries one of the names seen on first contact - a foreign certificate slipped in later
(man-in-the-middle) is detected, while a DC certificate renewed by the same CA keeps working. The check runs after
the TLS handshake and BEFORE the bind, so the password is never sent to a DC that fails it.

Reset (e.g. after a deliberate change of the CA) - on the server only:
    docker compose exec samonboarding python -m samonboarding.dc_pins list
    docker compose exec samonboarding python -m samonboarding.dc_pins reset            # all
    docker compose exec samonboarding python -m samonboarding.dc_pins reset dc01.firma.local
    docker compose exec samonboarding python -m samonboarding.dc_pins approve "<entry>"
"""

import datetime as dt
import hashlib
import json
import logging
import os
import sys
import threading
import time

from . import config
from .storage import save_json

log = logging.getLogger(__name__)

_lock = threading.RLock()
MAX_PENDING = 20
DC_NAMES_REFRESH_SECONDS = 6 * 3600
SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"
ANY_PURPOSE_OID = "2.5.29.37.0"


class PinMismatch(Exception):
    def __init__(self, host, expected, got):
        super().__init__(f"{host}: expected {str(expected)[:16]}..., got {str(got)[:16]}...")
        self.host, self.expected, self.got = host, expected, got


class PinStoreError(Exception):
    """data/dc-zertifikate.json exists but cannot be read. Never treated as "nothing pinned" - that would trust
    whatever answers next as a first contact (fail closed; reset: python -m samonboarding.dc_pins reset)."""


class PinPending(PinMismatch):
    """Another DC with a self-signed certificate: waits for approval (PIN_NEW_DC=approve)."""

    def __init__(self, host, got):
        super().__init__(host, "approval", got)


# --- storage (data/dc-zertifikate.json) -------------------------------------------------------------------------


def _now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _default():
    return {"pins": {}, "pending": {}, "dcNames": [], "dcNamesAt": ""}


def _load():
    """The pin file; missing = nothing pinned yet. Unreadable or broken = PinStoreError (fail closed) - unlike
    storage.load_json, which would start over with an empty default."""
    path = config.DC_PINS_FILE
    if not os.path.exists(path):
        return _default()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise PinStoreError(f"{path} nicht lesbar: {type(e).__name__}") from None
    if not isinstance(data, dict) or not isinstance(data.get("pins"), dict):
        raise PinStoreError(f"{path} hat kein gültiges Format")
    for key, empty in _default().items():
        if not isinstance(data.get(key), type(empty)):
            data[key] = empty
    return data


def _save(data):
    save_json(config.DC_PINS_FILE, data, invalidate=False)


def get_pin(host):
    with _lock:
        pin = _load()["pins"].get(host.lower())
    return dict(pin, host=host.lower()) if pin else None


def family_pins(base):
    """All pinned entries of a configured name ("name" and "name [IP]")."""
    b = base.lower()
    with _lock:
        pins = _load()["pins"]
    return [dict(p, host=h) for h, p in pins.items() if h == b or h.startswith(b + " [")]


def list_pins():
    with _lock:
        pins = _load()["pins"]
    out = []
    for host in sorted(pins):
        p = pins[host]
        out.append(
            {
                "host": host,
                "fingerprint": p.get("fingerprint", ""),
                "subject": p.get("subject", ""),
                "notAfter": p.get("notAfter", ""),
                "isCa": bool(p.get("isCa")),
                "firstSeen": p.get("firstSeen", ""),
                "lastSeen": p.get("lastSeen", ""),
                "names": [n for n in str(p.get("names") or "").split(",") if n],
            }
        )
    return out


def _save_pin(host, fp, subject, not_after, is_ca, der, names):
    with _lock:
        data = _load()
        now = _now_iso()
        data["pins"][host.lower()] = {
            "fingerprint": fp,
            "subject": subject,
            "notAfter": not_after,
            "isCa": bool(is_ca),
            "der": der.hex() if isinstance(der, (bytes, bytearray)) else str(der),
            "firstSeen": now,
            "lastSeen": now,
            "names": names,
        }
        _save(data)


def _update_pin(host, **fields):
    with _lock:
        data = _load()
        pin = data["pins"].get(host.lower())
        if pin is None:
            return
        pin.update(fields)
        _save(data)


def touch_pin(host):
    """Last seen - written at most once an hour (every sign-in would otherwise rewrite the file)."""
    pin = get_pin(host)
    if pin is None:
        return
    try:
        last = dt.datetime.fromisoformat(pin.get("lastSeen") or "")
        if (dt.datetime.now(dt.timezone.utc) - last).total_seconds() < 3600:
            return
    except ValueError:
        pass
    try:
        _update_pin(host, lastSeen=_now_iso())
    except OSError as e:  # e.g. data folder full: only "last seen" is lost - never stop a sign-in because of it
        log.warning("Zuletzt-gesehen des DC-Zertifikats nicht gespeichert: %s", e)


def delete_pins(host=None):
    """Removes pinned certificates: all, or those of a name (also its addresses "name [IP]") or of one entry.
    Resetting all also works when the file is broken (it is kept as .corrupt-<time>)."""
    with _lock:
        try:
            data = _load()
        except PinStoreError:
            if host:
                raise
            backup = f"{config.DC_PINS_FILE}.corrupt-{int(time.time())}"
            os.replace(config.DC_PINS_FILE, backup)
            log.error("Kaputte Datei der DC-Zertifikate gesichert als %s", backup)
            _save(_default())
            return 0
        if host:
            h = host.lower()
            keys = [k for k in data["pins"] if k == h or k.startswith(h + " [")]
        else:
            keys = list(data["pins"])
        for k in keys:
            data["pins"].pop(k, None)
        if host:
            for k in [k for k in data["pending"] if k == host.lower() or k.startswith(host.lower() + " [")]:
                data["pending"].pop(k, None)
        else:
            data["pending"] = {}
        _save(data)
    return len(keys)


def pending():
    """DCs waiting for approval: host -> {fingerprint, subject, notAfter, names, der (hex), seen}."""
    with _lock:
        return dict(_load()["pending"])


def _remember_pending(host, anchor, fp, names):
    subject, not_after, _is_ca = _describe(anchor)
    with _lock:
        data = _load()
        new = host not in data["pending"] or data["pending"][host].get("fingerprint") != fp
        data["pending"][host] = {
            "fingerprint": fp,
            "subject": subject,
            "notAfter": not_after,
            "names": sorted(names),
            "der": _der(anchor).hex(),
            "seen": _now_iso(),
        }
        if len(data["pending"]) > MAX_PENDING:  # never grows without limit (crafted answers)
            oldest = sorted(data["pending"], key=lambda k: data["pending"][k]["seen"])
            for k in oldest[: len(data["pending"]) - MAX_PENDING]:
                data["pending"].pop(k, None)
        _save(data)
    if new:
        _audit("dc-cert-pending", host, subject=subject, fingerprint=fp[:23])
        log.warning("LDAPS: neuer DC %s wartet auf Freigabe (%s, SHA256 %s)", host, subject, fp)


def _drop_pending(host):
    with _lock:
        data = _load()
        if data["pending"].pop(host.lower(), None) is None:
            return False
        _save(data)
        return True


def approve(host, actor="", fingerprint=""):
    """Approve a waiting DC: its certificate is pinned - only exactly the certificate shown (fingerprint). Never
    replaces a pin that exists by now: an old waiting entry (possibly someone else's certificate) is dropped."""
    host = host.lower()
    with _lock:
        p = pending().get(host)
        if not p or not fingerprint or p["fingerprint"] != fingerprint.lower():
            return False
        if get_pin(host) is not None:
            _drop_pending(host)
            return False
        _save_pin(
            host, p["fingerprint"], p["subject"], p["notAfter"], False, bytes.fromhex(p["der"]), ",".join(p["names"])
        )
        _drop_pending(host)
    _audit("dc-cert-approved", host, actor=actor, subject=p["subject"], fingerprint=p["fingerprint"][:23])
    return True


def discard(host, actor=""):
    if _drop_pending(host):
        _audit("dc-cert-discarded", host, actor=actor)
        return True
    return False


def known_dc_names():
    """DNS names of the domain controllers, read from the directory after a sign-in (empty until then)."""
    with _lock:
        return {str(n).lower() for n in _load()["dcNames"] if n}


def dc_names_due():
    with _lock:
        at = _load()["dcNamesAt"]
    try:
        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(at)).total_seconds()
    except (TypeError, ValueError):
        return True
    return age > DC_NAMES_REFRESH_SECONDS


def remember_dc_names(names):
    clean = sorted({str(n).lower().rstrip(".") for n in names if n})[:200]
    with _lock:
        data = _load()
        data["dcNames"], data["dcNamesAt"] = clean, _now_iso()
        _save(data)


def _audit(action, host, actor="", ok=True, **details):
    from .audit import audit

    audit(actor or "system", action, host, ok, **details)


# --- certificates ---------------------------------------------------------------------------------------------


def peer_chain(sock):
    """DER certificates as sent by the server (leaf first)."""
    chain = []
    getter = getattr(sock, "get_unverified_chain", None)  # Python >= 3.13
    if getter:
        try:
            for c in getter() or []:
                chain.append(bytes(c) if isinstance(c, (bytes, bytearray)) else c.public_bytes(_der_format()))
        except Exception:
            chain = []
    if not chain:
        leaf = sock.getpeercert(binary_form=True)
        if leaf:
            chain = [leaf]
    return chain


def _der_format():
    import ssl

    return getattr(ssl, "ENCODING_DER", None) or getattr(getattr(ssl, "_ssl", None), "ENCODING_DER", 1)


def _load_cert(der):
    from cryptography import x509

    return x509.load_der_x509_certificate(bytes.fromhex(der) if isinstance(der, str) else der)


def _der(cert):
    from cryptography.hazmat.primitives.serialization import Encoding

    return cert.public_bytes(Encoding.DER)


def _issued_by(child, parent):
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:
        return False


def verified_prefix(chain):
    """The partial chain from the leaf in which each certificate is signed by the next one."""
    certs = [_load_cert(d) for d in chain]
    out = certs[:1]
    for i in range(len(certs) - 1):
        if _issued_by(certs[i], certs[i + 1]):
            out.append(certs[i + 1])
        else:
            break
    return out


def fingerprint(cert):
    return hashlib.sha256(_der(cert)).hexdigest()


def _describe(cert):
    from cryptography import x509

    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        is_ca = False
    try:
        not_after = cert.not_valid_after_utc.isoformat(timespec="seconds")
    except AttributeError:
        not_after = cert.not_valid_after.isoformat()
    return cert.subject.rfc4514_string(), not_after, is_ca


def leaf_names(cert):
    """DNS names of the server certificate (SAN, or CN as a fallback), lower case."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    names = set()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names |= {n.lower().rstrip(".") for n in san.get_values_for_type(x509.DNSName)}
    except x509.ExtensionNotFound:
        pass  # no SAN: the CN below
    except Exception as e:
        log.info("SAN des DC-Zertifikats nicht lesbar: %s", e)
    if not names:
        names |= {str(a.value).lower().rstrip(".") for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)}
    return names


def _server_cert_ok(cert):
    """A server certificate: either without EKU (= all purposes) or with "Server Authentication" - otherwise any
    user or computer certificate of the enterprise CA could pose as a DC."""
    from cryptography import x509

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return True
    except Exception:
        return False
    return any(o.dotted_string in (SERVER_AUTH_OID, ANY_PURPOSE_OID) for o in eku)


def _anchor_matches(pin, fp, path, anchor):
    if pin["fingerprint"] == fp or any(fingerprint(c) == pin["fingerprint"] for c in path):
        return True
    try:  # chain without the pinned certificate this time -> check the signature
        return _issued_by(anchor, _load_cert(pin["der"]))
    except Exception:
        return False


def _names_of(pin):
    return {n for n in str(pin.get("names") or "").split(",") if n}


def _host_matches(host, names):
    h = host.lower().rstrip(".")
    return any(n == h or (n.startswith("*.") and h.endswith(n[1:]) and h.count(".") == n.count(".")) for n in names)


def check(host, chain):
    """Checks or pins the certificate; raises PinMismatch (PinPending) on a deviation.

    Rules (against man-in-the-middle):
    - The certificate must be a server certificate.
    - Known entry: the chain must lead to the pinned certificate AND the server certificate must carry one of the
      DNS names seen on first contact (renewals keep the name).
    - New address of an already pinned name: no new "first trust" - only if the chain leads to a pinned certificate
      of this name and the certificate recognisably belongs to a DC; a further DC with a self-signed certificate
      waits for approval (PIN_NEW_DC=approve).
    """
    if not chain:
        raise PinMismatch(host, "?", "no certificate")
    try:
        path = verified_prefix(chain)
    except Exception as e:  # unreadable certificate
        raise PinMismatch(host, "?", f"unreadable certificate ({e.__class__.__name__})") from e
    leaf, anchor = path[0], path[-1]
    fp = fingerprint(anchor)
    names = leaf_names(leaf)
    if not _server_cert_ok(leaf):
        _audit("dc-cert-mismatch", host, ok=False, error="kein Serverzertifikat", subject=leaf.subject.rfc4514_string())
        raise PinMismatch(host, "server certificate", "certificate without server authentication")
    base = host.split(" [", 1)[0]
    with _lock:
        pin = get_pin(host)
        if pin is not None:
            if not _anchor_matches(pin, fp, path, anchor):
                _audit("dc-cert-mismatch", host, ok=False, expected=pin["fingerprint"][:23], received=fp[:23])
                raise PinMismatch(host, pin["fingerprint"], fp)
            known = _names_of(pin)
            if known and not (known & names):
                _audit(
                    "dc-cert-mismatch",
                    host,
                    ok=False,
                    expected=", ".join(sorted(known))[:120],
                    received=", ".join(sorted(names))[:120],
                )
                raise PinMismatch(host, ", ".join(sorted(known)), ", ".join(sorted(names)) or "?")
            touch_pin(host)
            return {"firstUse": False, "fingerprint": pin["fingerprint"]}

        family = [p for p in family_pins(base) if p["host"] != host.lower()]
        if family:
            return _further_address(host, base, family, path, anchor, fp, names)
        return _first_use(host, anchor, fp, names)


def _further_address(host, base, family, path, anchor, fp, names):
    """Further address of an already pinned name (e.g. a second DC behind the domain name): only adopted if the
    certificate recognisably belongs to a DC of this domain."""
    dcs = known_dc_names()

    def plausible_dc():
        if dcs:
            return bool(names & dcs) or _host_matches(base, names)
        # no DC names known yet: only the configured name itself - "any *.domain" would let every server
        # certificate of the enterprise CA pose as a DC
        return base.lower() in names

    for p in family:
        if not _anchor_matches(p, fp, path, anchor):
            continue
        if not _names_of(p) or _names_of(p) & names or plausible_dc():
            _save_pin(
                host, p["fingerprint"], p["subject"], p["notAfter"], bool(p["isCa"]), p["der"], ",".join(sorted(names))
            )
            _drop_pending(host)
            _audit("dc-cert-pinned", host, subject=p["subject"], names=", ".join(sorted(names))[:120], further=True)
            log.warning("LDAPS: weitere Adresse %s fuer %s uebernommen", host, ", ".join(sorted(names)))
            return {"firstUse": False, "fingerprint": p["fingerprint"]}
    if not any(p["isCa"] for p in family):
        # self-signed DC certificates (Samba): every DC has its own. The names inside prove nothing (anyone can
        # issue a self-signed certificate for any name) - so a further DC needs approval
        if config.PIN_NEW_DC != "auto":
            _remember_pending(host, anchor, fp, names)
            raise PinPending(host, fp)
        b = base.lower()
        if (dcs and (names & dcs)) or any(n == b or n.endswith("." + b) for n in names):
            return _first_use(host, anchor, fp, names, further_dc=True)
    _audit("dc-cert-mismatch", host, ok=False, error="neue Adresse mit unbekanntem Zertifikat", received=fp[:23])
    raise PinMismatch(host, family[0]["fingerprint"], fp)


def _first_use(host, anchor, fp, names, further_dc=False):
    subject, not_after, is_ca = _describe(anchor)
    _save_pin(host, fp, subject, not_after, is_ca, _der(anchor), ",".join(sorted(names)))
    _drop_pending(host)  # pinned now: an older waiting entry for it must not be approvable any more
    _audit("dc-cert-pinned", host, subject=subject, fingerprint=fp[:23], further=further_dc or None)
    log.warning("LDAPS: Zertifikat von %s automatisch vertraut und gemerkt (%s, SHA256 %s)", host, subject, fp)
    return {"firstUse": True, "fingerprint": fp, "subject": subject}


def summary():
    """For the diagnostic package and the settings page: counts only, no names."""
    pins, waiting = list_pins(), pending()
    return {
        "mode": "verify" if config.LDAP_CA_FILE else config.LDAP_CERT_MODE,
        "pinned": len(pins),
        "pinnedCa": sum(1 for p in pins if p["isCa"]),
        "pending": len(waiting),
        "newDc": config.PIN_NEW_DC,
    }


# --- command line ---------------------------------------------------------------------------------------------


def _cli(argv):
    from .diagnose import _drop_root

    _drop_root()  # docker compose exec runs as root: the file belongs to the program user
    if not argv or argv[0] not in ("list", "reset", "approve"):
        print("Usage: python -m samonboarding.dc_pins list | reset [host] | approve <host>")
        return 2
    if argv[0] == "list":
        for p in list_pins():
            print(
                f"{p['host']:35} {'CA ' if p['isCa'] else 'DC '} {p['subject']}\n{'':35} SHA256 {p['fingerprint']}  "
                f"valid until {p['notAfter']}  pinned {p['firstSeen']}"
            )
        for host, p in pending().items():
            print(f"{host:35} WAITING FOR APPROVAL {p['subject']}\n{'':35} SHA256 {p['fingerprint']}  seen {p['seen']}")
        if not list_pins() and not pending():
            print("No certificate pinned yet - this happens at the next sign-in.")
        return 0
    if argv[0] == "approve":
        if len(argv) < 2:
            print("Usage: python -m samonboarding.dc_pins approve <host> [fingerprint]   (see: ... dc_pins list)")
            return 2
        waiting = pending().get(argv[1].lower())
        fp = argv[2] if len(argv) > 2 else (waiting or {}).get("fingerprint", "")
        if waiting:
            print(f"{argv[1]}: {waiting['subject']}\n  SHA256 {waiting['fingerprint']}")
        if approve(argv[1], "kommandozeile", fp):
            print(f"{argv[1]}: certificate approved and pinned.")
            return 0
        if get_pin(argv[1]) is not None:
            print(f"{argv[1]}: already pinned - nothing to approve (an old waiting entry was dropped).")
        else:
            print(f"{argv[1]}: nothing waits for approval.")
        return 1
    host = argv[1] if len(argv) > 1 else None
    n = delete_pins(host)
    _audit("dc-cert-reset", host or "*", actor="kommandozeile", count=n)
    print(f"{n} pinned certificate(s) removed. They will be trusted again at the next sign-in.")
    print("Restart is not needed; a running program reads the file at the next sign-in.")
    return 0


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))

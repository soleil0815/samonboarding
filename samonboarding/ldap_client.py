# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""LDAP access: connection, search, error checking and entry objects with convenient attribute access."""

import logging
import ssl
import time
import unicodedata
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from typing import Any

import ldap3
from fastapi import HTTPException
from ldap3.core.exceptions import LDAPBindError, LDAPCommunicationError, LDAPException, LDAPOperationResult

from . import config as _config
from . import timing
from .config import CONFIG_FILE, LDAP_ALLOW_PLAIN, LDAP_CA_FILE, LDAP_SASL_ENCRYPTION, USER_FILTER, default_config
from .errors import AdError, DcUnreachable
from .sessions import drop_session
from .storage import load_json

log = logging.getLogger(__name__)


def _first(value) -> Any:
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


class Row:
    """LDAP entry with case-insensitive attribute access."""

    __slots__ = ("dn", "_attrs")

    def __init__(self, dn, attrs):
        self.dn = dn
        self._attrs = {str(k).lower(): v for k, v in (attrs or {}).items()}

    def get(self, name):
        return self._attrs.get(name.lower())

    def text(self, name, default=""):
        value = _first(self.get(name))
        return default if value is None or value == "" else str(value)

    def list(self, name):
        value = self.get(name)
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value]
        return [str(value)]


FILETIME_NEVER = (0, 0x7FFFFFFFFFFFFFFF)  # AD: 0 = never, max = "no value" (e.g. accountExpires)
FILETIME_EPOCH_OFFSET = 11644473600  # seconds between 1601-01-01 (FILETIME) and 1970-01-01


def row_filetime(row, name):
    """AD time value (FILETIME, 100 ns since 1601) as ISO 8601 in UTC, or None for "never"/missing/invalid."""
    try:
        value = int(_first(row.get(name)))
    except (TypeError, ValueError):
        return None
    if value in FILETIME_NEVER or value < 0:
        return None
    seconds = value / 10_000_000 - FILETIME_EPOCH_OFFSET
    if not 0 < seconds < 253402300800:  # 1970 .. 9999
        return None
    return datetime.fromtimestamp(seconds, tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def row_uac(row):
    try:
        return int(_first(row.get("userAccountControl")))
    except (TypeError, ValueError):
        return 512


# Constructed attribute of AD (and Samba 4): bit 0x10 (UF_LOCKOUT) is set only while the account is really locked.
# lockoutTime stays > 0 after the lockout duration has passed, until the next logon - it is only the fallback.
LOCKOUT_COMPUTED = "msDS-User-Account-Control-Computed"
UF_LOCKOUT = 0x10


def row_is_locked(row):
    computed = _first(row.get(LOCKOUT_COMPUTED))
    if computed not in (None, ""):
        try:
            return bool(int(computed) & UF_LOCKOUT)
        except (TypeError, ValueError):
            pass
    value = _first(row.get("lockoutTime"))
    if value in (None, "", 0, "0"):
        return False
    if isinstance(value, datetime):
        return value.year > 1601
    try:
        return int(value) > 0
    except (TypeError, ValueError):
        return False


def row_display_name(row):
    return row.text("displayName") or row.text("cn") or row.text("sAMAccountName")


def _fold(text):
    """Lowercased, umlauts/accents folded to their base letters (Ä = A, ß = ss)."""
    decomposed = unicodedata.normalize("NFKD", str(text or "").casefold())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def name_sort_key(name, tiebreak=""):
    """Sort key for alphabetical lists: case and umlauts are ignored."""
    return (_fold(name), _fold(tiebreak))


def _certificate_rejected(error):
    """Did the DC present a certificate on 636 that fails verification (LDAP_CA_FILE)?

    ldap3 wraps the SSL error in LDAPSocketOpenError (an LDAPCommunicationError); it can only be recognized by its
    text. In that case we must never fall back to unencrypted LDAP (389) - otherwise an attacker with a forged
    certificate could force the login into clear text.
    """
    if isinstance(error, ssl.SSLCertVerificationError):
        return True
    text = str(error).casefold()
    # ldap3 checks the host name itself and reports a mismatch as "... doesn't match any name in ..."
    return any(k in text for k in ("certificate_verify_failed", "certificate verify failed", "doesn't match"))


def _tls_config():
    if LDAP_CA_FILE:
        return ldap3.Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLSv1_2, ca_certs_file=LDAP_CA_FILE)
    return ldap3.Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLSv1_2)


# How the last connection was made (diagnostic package): ldaps, ldap-sealed-ntlm, ldap-sealed-kerberos, ldap-plain
last_transport = {"kind": "", "dc": ""}


# DCs whose LDAPS just failed (dc -> monotonic time until which 636 is skipped). Without a certificate every request
# would otherwise first wait for the failed TLS handshake and write a warning.
LDAPS_RETRY_SECONDS = 600
_ldaps_missing: dict = {}
# DCs whose LDAPS has worked in this process: a later failure on 636 is an outage (or someone on the network path
# resetting the connection) - then never fall back to 389, where an NTLM exchange could be recorded or relayed
_ldaps_seen: set = set()


def pinning():
    """Without LDAP_CA_FILE the DC's certificate is pinned on first contact and checked afterwards (dc_pins.py),
    unless LDAP_CERT_MODE=trust."""
    return not LDAP_CA_FILE and _config.LDAP_CERT_MODE == "auto"


def unverified_ldaps():
    """Did the last connection use LDAPS without checking the DC's certificate (LDAP_CERT_MODE=trust)? Then a machine
    pretending to be the DC would receive the passwords - the administrators get a notice (code audit 2026-12)."""
    return not LDAP_CA_FILE and not pinning() and last_transport.get("kind") == "ldaps"


def pinned(dc_ip):
    """Has this DC (or another address of its name) already proven itself with a pinned certificate? Then never
    NTLM or clear text on port 389 again, where someone blocking 636 would get a weaker connection (Kerberos stays
    allowed: the DC proves its identity there and the password is never sent)."""
    if not pinning():
        return False
    from . import dc_pins

    try:
        return bool(dc_pins.family_pins(str(dc_ip)))
    except dc_pins.PinStoreError as e:  # fail closed: a broken file must not open the way to 389
        log.error("Gemerkte DC-Zertifikate nicht lesbar: %s", e)
        return True


class CertificateChanged(DcUnreachable):
    """The DC presented a certificate that does not match the pinned one (or a further DC waits for approval).
    Never a reason to try another (weaker) way: whoever answers on 636 must not get the login onto port 389."""

    def __init__(self, message, pending=False):
        super().__init__(message)
        self.pending = pending


def _pin_key(dc_ip, sock):
    """ "name" - or "name [IP]" if the configured name resolves to several addresses (DNS round robin over several
    DCs): every DC is then trusted on its own, instead of alternating DCs looking like a changed certificate."""
    import ipaddress
    import socket

    host = str(dc_ip).strip().lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(host, 636, proto=socket.IPPROTO_TCP)}
    except OSError:
        addrs = set()
    if len(addrs) <= 1:
        return host
    try:
        peer = sock.getpeername()[0]
    except OSError:
        return host
    return f"{host} [{peer}]"


def _check_pin(dc_ip, conn):
    """After the TLS handshake and before the bind (the password is not sent yet): remember the certificate on
    first contact, compare it afterwards."""
    from . import dc_pins

    sock = getattr(conn, "socket", None)
    if sock is None or not hasattr(sock, "getpeercert"):
        raise CertificateChanged("Keine TLS-Verbindung zum Domain Controller.")
    key = _pin_key(dc_ip, sock)
    try:
        dc_pins.check(key, dc_pins.peer_chain(sock))
    except dc_pins.PinPending as e:
        raise CertificateChanged(
            f"Ein weiterer Domain Controller ({e.host}) mit selbst ausgestelltem Zertifikat wartet auf Freigabe. "
            "Ein Administrator gibt ihn unter Einstellungen → Zertifikat frei (Fingerabdruck vorher mit dem DC "
            "vergleichen) - oder auf dem Server: docker compose exec samonboarding python -m samonboarding.dc_pins "
            f'approve "{e.host}". Bitte erneut anmelden; vielleicht antwortet dann ein bekannter DC.',
            pending=True,
        ) from None
    except (dc_pins.PinStoreError, OSError) as e:
        # the pins cannot be read or written: never "first contact" and never 389 because of it
        log.error("LDAPS: gemerkte DC-Zertifikate nicht nutzbar - Verbindung abgelehnt: %s", e)
        raise CertificateChanged(
            "Die gemerkten Zertifikate der Domain Controller (data/dc-zertifikate.json) sind nicht lesbar oder nicht "
            "speicherbar - die Anmeldung wurde aus Sicherheitsgründen abgebrochen. Auf dem Server prüfen "
            "(Speicherplatz, Rechte) oder zurücksetzen: docker compose exec samonboarding python -m "
            "samonboarding.dc_pins reset"
        ) from None
    except dc_pins.PinMismatch as e:
        log.error("LDAPS: Zertifikat von %s passt nicht zum gemerkten - Verbindung abgelehnt (%s)", key, e)
        raise CertificateChanged(
            "Der Domain Controller zeigt ein anderes Zertifikat als beim ersten Kontakt - die Anmeldung wurde aus "
            "Sicherheitsgründen abgebrochen, das Passwort wurde nicht gesendet. Wurde das Zertifikat des DC "
            "absichtlich gewechselt (neue CA), auf dem Server zurücksetzen: docker compose exec samonboarding "
            "python -m samonboarding.dc_pins reset"
        ) from None


def transport_of(conn):
    """ldaps, ldap-sealed-ntlm, ldap-sealed-kerberos or ldap-plain (empty for foreign connection objects)."""
    return str(getattr(conn, "sob_transport", "") or "")


def _connection_attempts():
    """Order of the connection attempts: LDAPS first; without a certificate check (LDAP_CA_FILE) then port 389
    encrypted with NTLM/Kerberos (LDAP_SASL_ENCRYPTION, default on); clear text only with LDAP_ALLOW_PLAIN.

    Code audit 2026-11b: with a CA file the certificate is verified - then there is never any fallback, otherwise an
    attacker on the network path only has to reset the connection on 636 to get a weaker connection on 389."""
    attempts = ["ldaps"]
    if not LDAP_CA_FILE:
        if LDAP_SASL_ENCRYPTION:
            attempts.append("ldap-sealed")
        if LDAP_ALLOW_PLAIN:
            attempts.append("ldap-plain")
    return attempts


def _kerberos_for(dc_ip, bind_user):
    """Kerberos target and principal, or None (no libraries, LDAP_KERBEROS=false, or AD_DC_IP is an IP address -
    the ticket's target name must come from the configuration)."""
    from . import kerberos

    if not kerberos.available() or not kerberos.is_dns_name(dc_ip):
        return None
    domain = load_json(CONFIG_FILE, default_config)["domain"]
    principal = kerberos.principal(bind_user, domain)
    if not principal.endswith("@" + kerberos.realm_of(domain)):
        return None  # a UPN with another suffix: Kerberos is not possible for it here - NTLM, not a downgrade
    kerberos.ensure_config(domain, dc_ip)
    return {"principal": principal, "target": dc_ip}


def _kerberos_or_none(dc_ip, bind_user):
    try:
        return _kerberos_for(dc_ip, bind_user)
    except ValueError as e:  # e.g. a domain name that cannot go into krb5.conf
        log.warning("Kerberos nicht moeglich: %s", e)
        return None


def _open(dc_ip, bind_user, password, kind, kerberos=None):
    port, use_ssl = (636, True) if kind == "ldaps" else (389, False)
    server = ldap3.Server(dc_ip, port=port, use_ssl=use_ssl, tls=_tls_config(), get_info=ldap3.NONE, connect_timeout=5)
    if kind in ("ldap-sealed", "ldap-kerberos"):
        from .ldap_seal import sealed_bind

        conn = ldap3.Connection(server, authentication=ldap3.ANONYMOUS, receive_timeout=30, auto_referrals=False)
        try:
            conn.open()
            if kind == "ldap-kerberos":
                return sealed_bind(conn, bind_user, password, dc_ip, kerberos, kerberos_only=True)
            return sealed_bind(conn, bind_user, password, dc_ip, kerberos)
        except Exception:
            with suppress(Exception):
                conn.unbind()
            raise
    check = kind == "ldaps" and pinning()
    conn = ldap3.Connection(
        server,
        user=bind_user,
        password=password,
        authentication=ldap3.SIMPLE,
        auto_bind=not check,
        receive_timeout=30,  # a hanging DC must not block a worker thread forever
        auto_referrals=False,  # never send requests (or the password) on to another server named in a referral
    )
    if check:
        try:
            conn.open()
            _check_pin(dc_ip, conn)  # before the bind: the password only goes to the DC we know
            if not conn.bind():
                raise LDAPBindError(
                    "automatic bind not successful" + (f" - {conn.last_error}" if conn.last_error else "")
                )
        except Exception:
            with suppress(Exception):
                conn.unbind()
            raise
    setattr(conn, "sob_transport", kind)  # noqa: B010 - own marker on the ldap3 object
    return conn


def _pin_without_bind(dc_ip):
    """TLS handshake on 636 only to remember the certificate (no bind, no password). Errors only cost the chance."""
    if not pinning() or pinned(dc_ip):
        return
    server = ldap3.Server(dc_ip, port=636, use_ssl=True, tls=_tls_config(), get_info=ldap3.NONE, connect_timeout=5)
    conn = ldap3.Connection(server, receive_timeout=10, auto_referrals=False)
    try:
        conn.open()
        _check_pin(dc_ip, conn)
    except CertificateChanged as e:
        log.warning("LDAPS-Zertifikat von %s nicht gemerkt: %s", dc_ip, e)
    except Exception as e:
        _ldaps_missing[dc_ip] = time.monotonic() + LDAPS_RETRY_SECONDS
        log.info("LDAPS von %s nicht erreichbar, Zertifikat nicht gemerkt: %s", dc_ip, e)
    finally:
        with suppress(Exception):
            conn.unbind()


@contextmanager
def ldap_connection(dc_ip, bind_user, password):
    """Connects via LDAPS, otherwise encrypted LDAP on 389 (see _connection_attempts) and always cleans up.

    The fallback happens only on connection errors - never on a wrong password, so that a typo does not count twice
    towards the account lockout.
    """
    from .ldap_seal import KerberosNotPossible, _kerberos_missing

    conn = None
    attempts = _connection_attempts()
    kerberos = _kerberos_or_none(dc_ip, bind_user) if "ldap-sealed" in attempts else None
    if dc_ip in _ldaps_seen or pinned(dc_ip):
        # the DC has shown a (pinned) certificate on 636: never NTLM or clear text on 389 again, otherwise someone
        # blocking 636 would get the login onto a weaker connection (Kerberos, added below, stays allowed)
        attempts = attempts[:1]
    now = time.monotonic()
    if _ldaps_missing.get(dc_ip, 0) > now and len(attempts) > 1:
        # LDAPS of this DC failed a moment ago (no certificate): do not wait for it on every request - try again later
        attempts = attempts[1:]
    if kerberos and _kerberos_missing.get(kerberos["target"], 0) <= now:
        # Code audit 2026-12: without LDAP_CA_FILE nobody checks the certificate on 636, and the password goes to
        # whoever answers there. Kerberos on 389 proves the DC's identity and never sends the password - so it comes
        # first; if Kerberos is not possible (no ticket, port 88 closed, account without AES key), LDAPS as before.
        attempts = ["ldap-kerberos", *attempts]
    ldaps_failed = False
    try:
        skip_weaker = False
        for kind in attempts:
            if kind in ("ldap-sealed", "ldap-plain") and (skip_weaker or pinned(dc_ip)):
                continue  # pinned during this very sign-in (first contact) - then no 389 either
            try:
                with timing.timed("connect"):
                    # after a Kerberos attempt in this login, the encrypted 389 connection uses NTLM directly
                    krb = kerberos if kind == "ldap-kerberos" or "ldap-kerberos" not in attempts else None
                    conn = _open(dc_ip, bind_user, password, kind, krb)
                transport = transport_of(conn)
                if last_transport.get("kind") != transport or last_transport.get("dc") != dc_ip:  # log changes only
                    if kind == "ldap-kerberos":
                        log.info("Verbindung zu %s: Port 389 mit Kerberos (der DC weist sich aus)", dc_ip)
                    elif kind == "ldap-sealed":
                        log.info("LDAPS zu %s nicht verfuegbar - Port 389 verschluesselt (%s)", dc_ip, transport)
                    elif kind == "ldap-plain":
                        log.warning(
                            "Unverschluesselte LDAP-Verbindung zu %s (Port 389) - LDAPS nicht erreichbar", dc_ip
                        )
                last_transport.update(kind=transport, dc=dc_ip)
                if kind == "ldaps":
                    _ldaps_missing.pop(dc_ip, None)
                    _ldaps_seen.add(dc_ip)
                elif ldaps_failed and kind == "ldap-sealed":
                    # the DC answers, only LDAPS is missing (no certificate) - not a DC that was down for a moment
                    _ldaps_missing[dc_ip] = now + LDAPS_RETRY_SECONDS
                elif kind == "ldap-kerberos" and "ldaps" in attempts and _ldaps_missing.get(dc_ip, 0) <= now:
                    # signed in with Kerberos (no password sent): remember the LDAPS certificate now, without a
                    # bind - from the next sign-in on, the DC is reached via verified LDAPS
                    _pin_without_bind(dc_ip)
                break
            except KerberosNotPossible as e:
                conn = None
                if not e.no_ntlm:
                    continue  # Kerberos not possible for this login: next way (LDAPS, then NTLM)
                # Kerberos has worked before: never NTLM or clear text now - LDAPS (TLS) is still allowed
                skip_weaker = True
                if not e.final and "ldaps" in attempts[attempts.index(kind) + 1 :]:
                    log.warning("Kerberos zu %s nicht moeglich (%s) - LDAPS, kein NTLM", dc_ip, e)
                    continue
                log.error("Anmeldung an %s abgelehnt: %s", dc_ip, e)
                raise DcUnreachable(
                    "Die verschlüsselte Anmeldung (Kerberos) ist gerade nicht möglich - aus Sicherheitsgründen "
                    "gibt es keinen schwächeren Weg. Die genaue Ursache zeigen die Seite „Diagnose“ oder "
                    "„docker compose logs“ auf dem Server."
                ) from None
            except (LDAPCommunicationError, OSError) as e:
                conn = None
                if kind == "ldaps" and _certificate_rejected(e):
                    log.error("Zertifikat des DC %s abgelehnt - kein Rueckfall auf Port 389: %s", dc_ip, e)
                    break
                if kind == "ldaps" and len(attempts) > 1:
                    ldaps_failed = True
                    if last_transport.get("dc") != dc_ip or last_transport.get("kind") == "ldaps":
                        log.warning("LDAPS zu %s nicht verfuegbar: %s", dc_ip, e)
                else:
                    log.warning("LDAP-Verbindung zu %s (%s) fehlgeschlagen: %s", dc_ip, kind, e)
        if conn is None:
            # details (socket errors) are logged above, not in the message to the browser
            raise DcUnreachable(
                f"Domain Controller {dc_ip} nicht erreichbar. Bitte Netzwerk und DC prüfen. Die genaue Ursache "
                "zeigen die Seite „Diagnose“ oder „docker compose logs“ auf dem Server."
            )
        yield conn
    finally:
        if conn is not None:
            with suppress(Exception):
                conn.unbind()


DC_FILTER = "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))"


def remember_dc_names(conn, base):
    """After a sign-in (at most every 6 hours): the DNS names of the domain controllers. With them a further DC
    behind the configured name is recognised (dc_pins: further address) - without them only the name itself."""
    if not pinning():
        return
    from . import dc_pins

    try:
        if not dc_pins.dc_names_due():
            return
        rows = ldap_search(conn, base, DC_FILTER, ["dNSHostName"], page_size=200)
        dc_pins.remember_dc_names(r.text("dNSHostName") for r in rows)
    except Exception as e:  # only a convenience for further DCs - never stop a sign-in because of it
        log.info("DC-Namen nicht gelesen: %s", e)


AD_CAPABILITY_OID = "1.2.840.113556.1.4.800"  # LDAP_CAP_ACTIVE_DIRECTORY_OID: reported by both Windows and Samba

_directory = {"type": "unknown", "label": "Active Directory", "version": "", "host": ""}


def detect_directory(conn):
    """Detects from the RootDSE whether a Samba AD or a Windows AD is responding. No setting is needed.

    Samba names itself in the RootDSE (vendorName); Windows has no such entry. If the query fails, it stays
    'Active Directory' (the application's behavior does not depend on it).
    """
    info = {"type": "unknown", "label": "Active Directory", "version": "", "host": ""}
    try:
        if conn.search(
            "",
            "(objectClass=*)",
            ldap3.BASE,
            attributes=["vendorName", "vendorVersion", "dnsHostName", "supportedCapabilities"],
        ):
            attrs = {}
            for entry in conn.response or []:
                if entry.get("type") == "searchResEntry":
                    attrs = {str(k).lower(): v for k, v in (entry.get("attributes") or {}).items()}
                    break

            def text(name):
                value = _first(attrs.get(name.lower()))
                return "" if value is None else str(value)

            vendor = (text("vendorName") + " " + text("vendorVersion")).lower()
            caps = [str(c) for c in (attrs.get("supportedcapabilities") or [])]
            info["host"] = text("dnsHostName")
            if "samba" in vendor:
                info.update(type="samba", label="Samba AD", version=text("vendorVersion"))
            elif AD_CAPABILITY_OID in caps:
                info.update(type="windows", label="Windows Server AD")
    except Exception as e:  # detection must never interfere with the login
        log.debug("Verzeichnisdienst nicht erkennbar: %s", e)
    if info != _directory:  # only on first detection or when something changes
        log.info(
            "Verzeichnisdienst erkannt: %s%s%s",
            info["label"],
            f" {info['version']}" if info["version"] else "",
            f" ({info['host']})" if info["host"] else "",
        )
    _directory.update(info)
    return info


def detect_mail_system(conn):
    """Hints whether Exchange or an Azure/Entra sync is set up in AD (None = cannot be determined).

    Exchange creates the entry 'Microsoft Exchange' in the configuration partition. Microsoft Entra Connect creates a
    service account named MSOL_* (older versions AAD_*). Both are only hints for the setting; the administrator
    makes the decision.
    """
    result: dict[str, bool | None] = {"exchange": None, "entra": None}
    try:
        if not conn.search(
            "", "(objectClass=*)", ldap3.BASE, attributes=["configurationNamingContext", "defaultNamingContext"]
        ):
            return result
        attrs = {}
        for entry in conn.response or []:
            if entry.get("type") == "searchResEntry":
                attrs = {str(k).lower(): v for k, v in (entry.get("attributes") or {}).items()}
                break
        config_nc = _first(attrs.get("configurationnamingcontext"))
        default_nc = _first(attrs.get("defaultnamingcontext"))
    except Exception as e:
        log.debug("RootDSE fuer Mail-Erkennung nicht lesbar: %s", e)
        return result
    if config_nc:
        try:
            found = conn.search(
                f"CN=Microsoft Exchange,CN=Services,{config_nc}", "(objectClass=*)", ldap3.BASE, attributes=["cn"]
            )
            code = (conn.result or {}).get("result")
            result["exchange"] = True if found else (False if code in (32, 34) else None)
        except Exception as e:
            log.debug("Exchange-Erkennung nicht moeglich: %s", e)
    if default_nc:
        try:
            conn.search(
                default_nc,
                "(|(sAMAccountName=MSOL_*)(sAMAccountName=AAD_*))",
                ldap3.SUBTREE,
                attributes=["sAMAccountName"],
                size_limit=1,
            )
            result["entra"] = any(e.get("type") == "searchResEntry" for e in conn.response or [])
        except Exception as e:
            log.debug("Entra-Erkennung nicht moeglich: %s", e)
    return result


def directory_info():
    """Most recently detected directory service (after the first login)."""
    return dict(_directory)


@contextmanager
def ad_session(user):
    """LDAP connection on behalf of the logged-in user."""
    cfg = load_json(CONFIG_FILE, default_config)
    try:
        with ldap_connection(cfg["dc_ip"], user["bind_user"], user["password"]) as conn:
            yield conn
    except LDAPBindError:
        # Password changed in the meantime / account locked -> session invalid.
        drop_session(user.get("sid"))
        raise HTTPException(status_code=401, detail="Sitzung ungueltig - bitte neu anmelden.") from None


def ldap_search(conn, base, flt, attrs, scope=ldap3.SUBTREE, page_size=500):
    """Paged search (bypasses the AD limit of 1000). Raises an LDAPException on server errors."""
    rows = []
    with timing.timed("search"):
        for entry in conn.extend.standard.paged_search(
            base, flt, search_scope=scope, attributes=attrs, paged_size=page_size, generator=True
        ):
            if entry.get("type") != "searchResEntry":
                continue
            rows.append(Row(entry["dn"], entry.get("attributes")))
    # without raise_exceptions, ldap3 raises no error here - an abort (DC busy, time limit, OU missing,
    # no permissions) would otherwise look like "nothing found" or an incomplete list
    result = getattr(conn, "result", None) or {}
    code = result.get("result") if isinstance(result, dict) else None
    if code not in (None, 0):
        raise LDAPOperationResult(
            result=code, description=result.get("description"), message=result.get("message"), dn=base
        )
    return rows


def get_object(conn, dn, attrs, flt="(objectClass=user)"):
    """Reads exactly one object. None if it does not exist."""
    conn.search(dn, flt, ldap3.BASE, attributes=attrs)
    code = (conn.result or {}).get("result")
    if code in (32, 34):  # noSuchObject, invalidDNSyntax
        return None
    if code not in (0, None):
        raise AdError(f"AD-Abfrage fehlgeschlagen: {ldap_error_text(conn)}")
    for entry in conn.response or []:
        if entry.get("type") == "searchResEntry":
            return Row(entry["dn"], entry.get("attributes"))
    return None


def ldap_error_text(conn):
    result = conn.result or {}
    description = result.get("description") or "unbekannter Fehler"
    message = (result.get("message") or "").strip()
    return f"{description} - {message}" if message else str(description)


def ensure(conn, ok, action, hint=""):
    """Success check for add/modify/delete (by default, ldap3 raises no exception here)."""
    if not ok:
        raise AdError(f"{action} fehlgeschlagen: {ldap_error_text(conn)}.{hint}")


def member_change_ok(conn, ok):
    """True if the membership change succeeded or the target state already applies."""
    if ok:
        return True
    result = conn.result or {}
    code = result.get("result")
    message = (result.get("message") or "").upper()
    if code in (16, 20, 68):  # noSuchAttribute, attributeOrValueExists, entryAlreadyExists
        return True
    return code == 53 and ("0561" in message or "NOT_IN_ALIAS" in message or "0562" in message)


def collect_users(conn, ous, attrs, build):
    users, seen = [], set()
    for ou in ous:
        if not ou:
            continue
        try:
            rows = ldap_search(conn, ou, USER_FILTER, attrs)
        except LDAPException as e:
            log.warning("Suche in OU '%s' fehlgeschlagen: %s", ou, e)
            continue
        for row in rows:
            if row.dn.lower() in seen:
                continue
            seen.add(row.dn.lower())
            users.append(build(row, ou))
    users.sort(key=lambda u: name_sort_key(u.get("name"), u.get("sam")))
    return users

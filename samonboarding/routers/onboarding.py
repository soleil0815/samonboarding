# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Onboarding: create a new AD user from a template."""

import logging
import re
import threading
import time

import ldap3
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from ..audit import audited
from ..config import (
    CONFIG_FILE,
    EXCHANGE_CONFIG_FILE,
    PWD_HINT,
    TEMPLATES_FILE,
    default_config,
)
from ..dn import base_dn, escape_rdn_value, ldap_escape, rdn_label
from ..errors import AdError
from ..exchange import ExchangeError, clean_config, default_exchange_config, enable_mailbox
from ..fileshare import FsError, create_home_folder, open_backend
from ..ldap_client import (
    ad_session,
    directory_info,
    ensure,
    get_object,
    ldap_error_text,
    ldap_search,
    member_change_ok,
)
from ..mailer import send_onboarding_mail
from ..models import OnboardModel
from ..naming import (
    DEFAULT_NAMING_MACRO,
    apply_macro,
    country_code,
    generate_secure_password,
    normalize_home_drive,
    sanitize_sam,
    valid_mail,
    valid_person_name,
)
from ..permissions import is_admin
from ..protection import privileged_group, read_sids
from ..sessions import get_current_user
from ..storage import load_json
from .templates import template_mail_mode

log = logging.getLogger(__name__)
router = APIRouter()


def unique_sam(conn, search_base, base_sam, domain=""):
    """Returns a free sAMAccountName (max. 20 characters, on collision with a counter starting at 2). Free also means:
    no other account has the logon name (UPN) <name>@<domain> derived from it."""
    sam, counter = base_sam, 1
    while True:
        flt = f"(sAMAccountName={ldap_escape(sam)})"
        if domain:
            flt = f"(|{flt}(userPrincipalName={ldap_escape(f'{sam}@{domain}')}))"
        rows = ldap_search(conn, search_base, flt, ["sAMAccountName"])
        if not rows:
            return sam
        counter += 1
        if counter > 999:
            raise AdError("Es konnte kein freier Benutzername ermittelt werden.")
        suffix = str(counter)
        sam = base_sam[: 20 - len(suffix)] + suffix


def unique_cn(conn, search_base, base_name):
    cn_val, counter = base_name, 1
    while True:
        flt = f"(|(cn={ldap_escape(cn_val)})(displayName={ldap_escape(cn_val)}))"
        if not ldap_search(conn, search_base, flt, ["cn"]):
            return cn_val
        counter += 1
        cn_val = f"{base_name} {counter}"


def read_sid(conn, user_dn):
    """SID of the account as text, otherwise None."""
    sids, _ok = read_sids(conn, user_dn, "objectSid")
    return sids[0] if sids else None


def make_backend(user):
    """SMB access on behalf of the logged-in user (replaceable in tests)."""
    return open_backend(user)


HOME_REASONS = {
    "exists": "Der Ordner existiert bereits.",
    "denied": "Zugriff verweigert.",
    "locked": "Der Ordner ist gesperrt.",
    "auth": "Anmeldung am Dateiserver fehlgeschlagen.",
    "unreachable": "Dateiserver nicht erreichbar.",
    "notfound": "Die Freigabe oder der übergeordnete Ordner existiert nicht.",
    "other": "Ursache im Programmprotokoll unter „Berichte“.",
}


def create_home(user, home_dir, sid, warnings):
    """Creates the home folder. Errors are only warnings: the account already exists and is kept."""
    backend = None
    try:
        backend = make_backend(user)
        outcome = create_home_folder(backend, home_dir, sid)
    except FsError as e:
        # a fixed text per kind for the browser; the server's own wording goes to the program log
        log.warning("Basisordner %s nicht angelegt: %s", home_dir, e)
        reason = HOME_REASONS.get(e.kind, HOME_REASONS["other"])
        warnings.append(f"Basisordner {home_dir} konnte nicht angelegt werden: {reason}")
        return "failed"
    finally:
        if backend:
            backend.close()
    if outcome == "exists":
        warnings.append(f"Basisordner {home_dir} existiert bereits - Berechtigungen wurden nicht verändert.")
    return outcome


def create_mailbox(user, user_dn, warnings):
    """Creates the Exchange mailbox (only for templates with email mode 'exchange'). Errors are only warnings:
    the account already exists. Returns 'created' or 'failed'."""
    try:
        cfg = clean_config(load_json(EXCHANGE_CONFIG_FILE, default_exchange_config))
    except ValueError:
        cfg = {"enabled": False}
    if not cfg["enabled"]:
        warnings.append(
            "Postfach nicht angelegt: Die Exchange-Anbindung ist nicht eingerichtet "
            "(Menüpunkt Templates, Kasten „Exchange im eigenen Haus“)."
        )
        return "failed"
    try:
        enable_mailbox(cfg, user, user_dn, directory_info().get("host", ""))
    except ExchangeError as e:
        # the details go to the program log (Reports), the answer to the browser carries no error text
        log.warning("Postfach fuer %s nicht angelegt: %s", user_dn, e)
        warnings.append(
            "Postfach konnte nicht angelegt werden (Ursache im Programmprotokoll unter „Berichte“). "
            "Das Konto wurde angelegt, das Postfach bitte in Exchange nachholen."
        )
        return "failed"
    return "created"


def read_mail(user, user_dn):
    """Reads the address set by Exchange (best effort)."""
    try:
        with ad_session(user) as conn:
            entry = get_object(conn, user_dn, ["mail"])
            return entry.text("mail") if entry else ""
    except Exception as e:
        log.info("Mailadresse nach Postfach-Anlage nicht lesbar: %s", e)
        return ""


def _rollback_new_account(conn, user, user_dn):
    """Deletes a just-created, still incomplete account. True on success."""
    try:
        if conn.delete(user_dn):
            return True
        log.warning("Rollback von %s: %s", user_dn, ldap_error_text(conn))
    except Exception as e:  # connection lost: retry with a new connection
        log.warning("Rollback von %s ueber die bisherige Verbindung nicht moeglich: %s", user_dn, e)
    try:
        with ad_session(user) as fresh:
            return bool(fresh.delete(user_dn))
    except Exception as e:
        log.warning("Rollback von %s auch ueber eine neue Verbindung nicht moeglich: %s", user_dn, e)
        return False


def _finish_new_account(conn, user_dn, tmpl, home_dir, warnings, result):
    """Steps after enabling: force a password change, read the SID for the home folder, add the groups.
    LDAP refusals become warnings; a lost connection raises (the caller then removes the new account)."""
    if tmpl.get("forceChange", True) and not conn.modify(user_dn, {"pwdLastSet": [(ldap3.MODIFY_REPLACE, [0])]}):
        warnings.append("Passwortänderung beim nächsten Login konnte nicht erzwungen werden: " + ldap_error_text(conn))

    result["home_sid"] = None
    if tmpl.get("createHomeFolder") and home_dir:
        result["home_sid"] = read_sid(conn, user_dn)
        if not result["home_sid"]:
            warnings.append("Basisordner nicht angelegt: Die SID des neuen Kontos konnte nicht gelesen werden.")

    for group_dn in tmpl.get("groups", []):
        if not group_dn:
            continue
        ok = conn.modify(group_dn, {"member": [(ldap3.MODIFY_ADD, [user_dn])]})
        if not member_change_ok(conn, ok):
            warnings.append(f"Gruppe '{rdn_label(group_dn)}' konnte nicht zugewiesen werden: {ldap_error_text(conn)}")


# ---------------------------------------------------------------------------------------------------------------------
# Repeated requests (code logic 2026-12): if the answer is lost (connection drop, proxy timeout) and the form is sent
# again, a second account (TIM.TEST2) would be created. The page sends a random key per form fill; the result is kept
# here in memory for REQUEST_KEY_SECONDS per (user, key) and given again instead of creating another account. The
# one-time password only goes back to the same session. Without a key, every request creates an account (as before).
# ---------------------------------------------------------------------------------------------------------------------
REQUEST_KEY_SECONDS = 15 * 60
_REQUEST_KEY_RE = re.compile(r"[A-Za-z0-9_-]{8,100}")
_requests: dict = {}
_requests_lock = threading.Lock()


def _request_slot(user, key, fingerprint):
    """Reserve the key. Returns (slot, None) for a new request or (None, response) for a finished one; raises 409
    while the first request is still running or if the key was used for other form data."""
    now = time.time()
    slot = (str(user.get("username") or "").lower(), key)
    with _requests_lock:
        for k in [k for k, v in _requests.items() if v["expires"] <= now]:
            del _requests[k]
        known = _requests.get(slot)
        if known is None:
            _requests[slot] = {"state": "running", "fingerprint": fingerprint, "expires": now + REQUEST_KEY_SECONDS}
            return slot, None
    if known["state"] == "running":
        raise HTTPException(status_code=409, detail="Dieses Konto wird gerade angelegt - bitte kurz warten.")
    if known["state"] == "left":
        raise HTTPException(status_code=409, detail=LEFT_BEHIND)
    if known["fingerprint"] != fingerprint:
        raise HTTPException(
            status_code=409,
            detail="Mit diesem Formular wurde bereits ein Konto angelegt. Bitte das Formular zurücksetzen, um ein "
            "weiteres Konto anzulegen.",
        )
    warnings = ["Das Konto wurde bereits angelegt - das ist das Ergebnis des ersten Versuchs."]
    response: dict = dict(known["response"], repeated=True)
    if known["sid"] != user.get("sid"):
        response["generatedPassword"] = ""  # the one-time password never goes to another session
        warnings.append("Das Kennwort wird nur in der Sitzung angezeigt, in der das Konto angelegt wurde.")
    response["warnings"] = warnings + list(known["response"]["warnings"])
    return None, response


def _request_done(slot, user, response):
    with _requests_lock:
        if slot in _requests:
            _requests[slot].update(
                state="done", response=response, sid=user.get("sid"), expires=time.time() + REQUEST_KEY_SECONDS
            )


LEFT_BEHIND = (
    "Beim ersten Versuch wurde das Konto womöglich schon angelegt. Bitte in der Benutzerverwaltung prüfen und erst "
    "danach das Formular zurücksetzen und erneut senden."
)


def _request_failed(slot, account_left):
    """Nothing was created (or the half-created account was removed): the same form may be sent again. If an
    account may be left in AD (rollback failed, error after creating it), a retry would create NAME2 - refused."""
    with _requests_lock:
        if account_left and slot in _requests:
            _requests[slot].update(state="left", expires=time.time() + REQUEST_KEY_SECONDS)
        else:
            _requests.pop(slot, None)


@router.post("/api/onboard")
def execute_onboard(data: OnboardModel, background: BackgroundTasks, user: dict = Depends(get_current_user)):
    key = str(getattr(data, "requestKey", "") or "").strip()
    if not key:
        return _create_account(data, background, user)
    if not _REQUEST_KEY_RE.fullmatch(key):
        raise HTTPException(status_code=400, detail="Ungültiger Anfrage-Schlüssel.")
    fingerprint = (
        data.templateId,
        data.firstName.strip(),
        data.lastName.strip(),
        data.customMail.strip().lower(),
    )
    slot, response = _request_slot(user, key, fingerprint)
    if response is not None:
        return response
    state = {"created": False}
    try:
        response = _create_account(data, background, user, state)
    except BaseException:
        _request_failed(slot, state["created"])
        raise
    _request_done(slot, user, response)
    return response


def _create_account(data, background, user, state=None):
    state = state if state is not None else {}
    first_name, last_name, custom_mail = data.firstName.strip(), data.lastName.strip(), data.customMail.strip()
    if not first_name or not last_name:
        raise HTTPException(status_code=400, detail="Vorname und Nachname sind Pflichtfelder.")
    if not valid_person_name(first_name) or not valid_person_name(last_name):
        raise HTTPException(
            status_code=400, detail="Vor- und Nachname dürfen höchstens 64 Zeichen und keine Steuerzeichen enthalten."
        )
    if custom_mail and not valid_mail(custom_mail):
        raise HTTPException(status_code=400, detail="Die E-Mail-Adresse ist ungültig.")

    cfg = load_json(CONFIG_FILE, default_config)
    tmpls = load_json(TEMPLATES_FILE, [])
    tmpl = next((t for t in tmpls if isinstance(t, dict) and t.get("id") == data.templateId), None)
    if not tmpl:
        raise HTTPException(status_code=400, detail="Template nicht gefunden.")
    if not tmpl.get("ouDn"):
        raise HTTPException(status_code=400, detail="Das Template hat keine Ziel-OU.")

    mail_mode = template_mail_mode(tmpl)
    if mail_mode in ("exchange", "cloud"):
        custom_mail = ""  # the address is created with the mailbox (Exchange / Microsoft 365)
    elif mail_mode == "required" and not custom_mail:
        raise HTTPException(status_code=400, detail="Vorname, Nachname und E-Mail-Adresse sind Pflichtfelder.")

    base_sam = sanitize_sam(apply_macro(tmpl.get("naming") or DEFAULT_NAMING_MACRO, first_name, last_name))
    if not base_sam:
        raise HTTPException(status_code=400, detail="Aus dem Namensschema ergibt sich kein gültiger Benutzername.")

    if tmpl.get("pwdMode", "random") == "random":
        password = generate_secure_password()
    else:
        password = tmpl.get("staticPwd") or ""
        if not password:
            raise HTTPException(
                status_code=400, detail="Das Template verwendet ein festes Passwort, aber es ist keines hinterlegt."
            )

    flags = 65536 if tmpl.get("pwdNeverExpires", False) else 0
    warnings = []

    with audited(user, "onboard", f"{first_name} {last_name}", template=tmpl.get("name")) as info:
        with ad_session(user) as conn:
            search_base = base_dn(cfg["domain"])
            sam = unique_sam(conn, search_base, base_sam, cfg["domain"])
            cn_val = unique_cn(conn, search_base, f"{first_name} {last_name}")
            upn = f"{sam}@{cfg['domain']}"
            user_dn = f"CN={escape_rdn_value(cn_val)},{tmpl['ouDn']}"
            info.update(sam=sam, dn=user_dn)

            def clean_val(val):
                if not val or not str(val).strip():
                    return None
                # as when deleting: %username% case-insensitive (%USERNAME% from RSAT)
                return re.sub(r"%username%", lambda _m: sam, str(val), flags=re.IGNORECASE).strip()

            final_display_name = clean_val(tmpl.get("displayName")) or cn_val
            country_val = clean_val(tmpl.get("country"))

            home_dir = clean_val(tmpl.get("homeDirectory"))
            try:
                home_drive = normalize_home_drive(clean_val(tmpl.get("homeDrive"))) or None
            except ValueError:
                home_drive = None
                warnings.append("Das Laufwerk des Basisordners im Template ist ungültig und wurde nicht gesetzt.")
            if home_drive and not (home_dir or "").startswith("\\\\"):
                home_drive = None
                warnings.append("Ein Laufwerk wurde nicht gesetzt, weil der Basisordner kein Netzwerkpfad ist.")

            attributes = {
                "objectClass": ["top", "person", "organizationalPerson", "user"],
                "sAMAccountName": sam,
                "userPrincipalName": upn,
                "givenName": first_name,
                "sn": last_name,
                "cn": cn_val,
                # Create the account disabled first; it is enabled only once the password is set.
                "userAccountControl": 514 | flags,
            }
            if custom_mail:
                attributes["mail"] = custom_mail
            potential_attributes = {
                "initials": clean_val(tmpl.get("initials")),
                "displayName": final_display_name,
                "description": clean_val(tmpl.get("description")),
                "physicalDeliveryOfficeName": clean_val(tmpl.get("office")),
                "telephoneNumber": clean_val(tmpl.get("telephone")),
                "wWWHomePage": clean_val(tmpl.get("website")),
                "streetAddress": clean_val(tmpl.get("street")),
                "postOfficeBox": clean_val(tmpl.get("pobox")),
                "l": clean_val(tmpl.get("city")),
                "st": clean_val(tmpl.get("state")),
                "postalCode": clean_val(tmpl.get("postalCode")),
                "co": country_val,
                "c": country_code(country_val),
                "homePhone": clean_val(tmpl.get("homePhone")),
                "pager": clean_val(tmpl.get("pager")),
                "mobile": clean_val(tmpl.get("mobile")),
                "facsimileTelephoneNumber": clean_val(tmpl.get("fax")),
                "ipPhone": clean_val(tmpl.get("ipPhone")),
                "info": clean_val(tmpl.get("notes")),
                "title": clean_val(tmpl.get("title")),
                "department": clean_val(tmpl.get("department")),
                "company": clean_val(tmpl.get("company")),
                "manager": clean_val(tmpl.get("manager")),
                "profilePath": clean_val(tmpl.get("profilePath")),
                "scriptPath": clean_val(tmpl.get("scriptPath")),
                "homeDirectory": home_dir,
                "homeDrive": home_drive,
            }
            for attr, val in potential_attributes.items():
                if val is not None:
                    attributes[attr] = val

            if not is_admin(user):
                # Code audit 2026-11b: an operator must not get a new account into a privileged group via a template
                # (user management refuses the same group) - checked before anything is created
                for group_dn in tmpl.get("groups", []):
                    special = privileged_group(conn, group_dn) if group_dn else ""
                    if special:
                        raise HTTPException(
                            status_code=403,
                            detail=(
                                f"Das Template enthält die privilegierte Gruppe „{special}“ - "
                                "nur Administratoren dürfen damit Konten anlegen."
                            ),
                        )

            ensure(conn, conn.add(user_dn, attributes=attributes), "Benutzer anlegen")
            state["created"] = True  # from here on, the account exists in AD

            result = {}
            try:
                raw_pwd = f'"{password}"'.encode("utf-16-le")
                ensure(
                    conn,
                    conn.modify(user_dn, {"unicodePwd": [(ldap3.MODIFY_REPLACE, [raw_pwd])]}),
                    "Passwort setzen",
                    PWD_HINT,
                )
                ensure(
                    conn,
                    conn.modify(user_dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [512 | flags])]}),
                    "Konto aktivieren",
                )
                _finish_new_account(conn, user_dn, tmpl, home_dir, warnings, result)
            except Exception as e:
                # Remove the half-finished account so that a retry starts cleanly - also after a dropped
                # connection (then via a new connection). Code audit 2026-11b: this covers every step up to the
                # group memberships, so a lost connection never leaves an enabled account with a password nobody
                # knows, without "change at next logon" and with only some of its groups.
                if _rollback_new_account(conn, user, user_dn):
                    state["created"] = False
                else:
                    log.error("Rollback fehlgeschlagen, Konto %s muss manuell entfernt werden", user_dn)
                detail = e.detail if isinstance(e, AdError) else str(e)
                raise AdError(f"Benutzer wurde nicht angelegt. {detail}") from e
            home_sid = result.get("home_sid")
        if home_sid:
            info["homeFolder"] = create_home(user, home_dir, home_sid, warnings)
        if mail_mode == "exchange":
            mailbox = create_mailbox(user, user_dn, warnings)
            info["mailbox"] = mailbox
        else:
            mailbox = "off"
        if mailbox == "created" and not custom_mail:
            custom_mail = read_mail(user, user_dn)
        info["warnings"] = warnings

    creator_mail = user.get("email")
    if creator_mail:
        background.add_task(
            send_onboarding_mail,
            creator_mail,
            {"fullname": final_display_name, "sam": sam, "upn": upn, "mail": custom_mail, "pwd": password},
        )

    return {
        "status": "success",
        "samAccountName": sam,
        "upn": upn,
        "mail": custom_mail,
        "generatedPassword": password,
        "warnings": warnings,
        "message": "User created successfully!",
    }

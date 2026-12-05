# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Offboarding: disable the account, remove it from groups and move it to the target OU."""

import logging
import time

import ldap3
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from .. import listcache, offboard_store
from ..adguid import read_guid
from ..audit import actor_name, audited
from ..config import OFFBOARDING_CONFIG_FILE, SMTP_CONFIG_FILE, default_offboarding_config, default_smtp_config
from ..dn import dn_in_any, dn_norm, parent_dn, rdn_label, split_dn
from ..errors import AdError
from ..ldap_client import (
    ad_session,
    collect_users,
    ensure,
    get_object,
    ldap_error_text,
    member_change_ok,
    row_display_name,
    row_filetime,
    row_uac,
)
from ..mailer import render_mail, send_notification_email
from ..models import OffboardActionModel, OffboardBatchModel
from ..permissions import resolve_account
from ..protection import mark_protected, privileged_reason, protected_message
from ..sessions import get_current_user
from ..storage import load_json
from .dashboard import counts_as_inactive

log = logging.getLogger(__name__)
router = APIRouter()


@router.get("/api/offboarding/users")
def get_offboarding_users(user: dict = Depends(get_current_user), frisch: bool = False):
    """List cached briefly (listcache); frisch=1 always reads fresh from the DC."""
    return listcache.cached(user, "offboarding-users", lambda: _get_offboarding_users(user), frisch)


def _get_offboarding_users(user):
    off_cfg = load_json(OFFBOARDING_CONFIG_FILE, default_offboarding_config)
    source_ous = off_cfg.get("sourceOus", [])
    if not source_ous:
        return {"status": "success", "users": [], "warning": "Keine Quell-OUs für das Offboarding konfiguriert."}

    def build(row, ou):
        return {
            "dn": row.dn,
            "name": row_display_name(row),
            "sam": row.text("sAMAccountName"),
            "mail": row.text("mail"),
            "disabled": bool(row_uac(row) & 2),
            # replicated to every DC, but only updated every 9-14 days (msDS-LogonTimeSyncInterval): an
            # approximate value; None = never logged on. Only displayed, never stored or logged.
            "lastLogon": row_filetime(row, "lastLogonTimestamp"),
            # counted on the start page as "no logon for 90 days" (the card opens this list filtered to them)
            "inactive": counts_as_inactive(row, now),
            "ou": ou,
            "_adminCount": row.text("adminCount") == "1",
        }

    now = time.time()
    with ad_session(user) as conn:
        users = collect_users(
            conn,
            source_ous,
            [
                "sAMAccountName",
                "displayName",
                "cn",
                "userAccountControl",
                "mail",
                "adminCount",
                "lastLogonTimestamp",
                "whenCreated",
            ],
            build,
        )
        mark_protected(conn, users, user)
    return {"status": "success", "users": users}


MAX_BATCH = 25


def remember_state(conn, user, entry, sam, name):
    """Save OU, groups and account status before offboarding. Errors do not prevent the offboarding.
    Returns (record id or None, created now?) - an entry kept from an earlier offboarding is never removed here."""
    try:
        groups = [
            {"dn": g, "guid": read_guid(conn, g, "(objectClass=group)"), "name": rdn_label(g)}
            for g in entry.list("memberOf")
        ]
        return offboard_store.record_entry(
            user_guid=read_guid(conn, entry.dn, "(objectClass=user)"),
            sam=sam,
            name=name,
            original_dn=entry.dn,
            original_ou=parent_dn(entry.dn),
            was_enabled=not (row_uac(entry) & 2),
            groups=groups,
            actor=actor_name(user),
        )
    except Exception as e:
        log.error("Offboarding-Zustand fuer %s nicht gespeichert (Wiederherstellung nicht moeglich): %s", entry.dn, e)
        return None, False


def forget_record(record_id):
    try:
        offboard_store.remove(record_id)
    except Exception as e:
        log.warning("Offboarding-Eintrag %s nicht entfernt: %s", record_id, e)


def note_current_dn(record_id, dn):
    try:
        offboard_store.update_current_dn(record_id, dn)
    except Exception as e:
        log.warning("Offboarding-Eintrag %s nicht aktualisiert: %s", record_id, e)


def require_target_outside_sources(off_cfg):
    """Code logic 2026-12: the rule of the settings page (the OU for offboarded accounts must not lie in a source OU)
    also at runtime - the settings file may have been changed elsewhere (e.g. "fix references"). Checked before
    anything is changed."""
    target_ou = off_cfg.get("targetOu") or ""
    if target_ou and dn_in_any(target_ou, [o for o in off_cfg.get("sourceOus", []) if o]):
        raise HTTPException(
            status_code=400,
            detail="Die OU für offgeboardete Konten liegt in einer Quell-OU - bitte in den Einstellungen anpassen. "
            "Es wurde nichts verändert.",
        )


def offboard_account(user, off_cfg, user_dn):
    """Disable an account, remove it from all groups and move it to the target OU (with an audit entry).
    Returns {'sam', 'name', 'removed', 'failed'}; errors are raised as HTTPException/AdError."""
    target_ou = off_cfg.get("targetOu")
    if not target_ou:
        raise HTTPException(status_code=400, detail="Keine Ziel-OU für deaktivierte Benutzer konfiguriert.")
    require_target_outside_sources(off_cfg)

    with audited(user, "offboarding", user_dn, targetOu=target_ou) as info:
        removed_groups, failed_groups = [], []
        with ad_session(user) as conn:
            entry = resolve_account(
                conn,
                user_dn,
                off_cfg.get("sourceOus", []),
                "das Offboarding",
                ["sAMAccountName", "displayName", "cn", "userAccountControl", "memberOf"],
            )
            user_dn = entry.dn  # from here on, only the DN returned by the DC

            target_sam = entry.text("sAMAccountName").lower()
            target_name = row_display_name(entry) or target_sam
            info["sam"] = target_sam
            operator_sam = user["username"].lower().split("\\")[-1].split("@")[0]
            if target_sam == operator_sam:
                raise HTTPException(
                    status_code=400, detail="Sicherheitsfehler: Sie können Ihr eigenes Benutzerkonto nicht offboarden!"
                )

            reason = privileged_reason(conn, user_dn)
            if reason:
                info["protected"] = reason
                raise HTTPException(status_code=403, detail=protected_message(reason, "offgeboardet"))

            # Code audit 2026-12: the target OU must exist (renamed or deleted in RSAT?) - otherwise the account would
            # be disabled and lose its groups, but stay where it is
            if not get_object(conn, target_ou, ["objectClass"], "(objectClass=*)"):
                raise HTTPException(
                    status_code=400,
                    detail="Die Ziel-OU für offgeboardete Konten gibt es im AD nicht mehr - bitte in den Einstellungen "
                    "anpassen. Es wurde nichts verändert.",
                )
            # Check beforehand whether the move can succeed: if the target OU already holds an object with the same
            # name (e.g. a namesake), change nothing - otherwise the account would be left half offboarded
            new_dn = split_dn(user_dn)[0] + "," + target_ou
            if dn_norm(new_dn) != dn_norm(user_dn) and get_object(conn, new_dn, ["cn"], "(objectClass=*)"):
                raise HTTPException(
                    status_code=409,
                    detail=f"In der Ziel-OU gibt es schon ein Objekt mit dem Namen „{rdn_label(user_dn)}“. "
                    "Bitte das Konto zuerst umbenennen (z. B. in RSAT) - es wurde nichts verändert.",
                )

            # Record beforehand where the account was - for a later restore
            record_id, record_new = remember_state(conn, user, entry, target_sam, target_name)
            info["restorable"] = bool(record_id)

            new_uac = row_uac(entry) | 2
            try:
                ensure(
                    conn,
                    conn.modify(user_dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [new_uac])]}),
                    "Konto deaktivieren",
                )
            except Exception:
                if record_id and record_new:
                    forget_record(record_id)  # nothing was changed (a kept earlier entry stays)
                raise

            for group_dn in entry.list("memberOf"):
                ok = conn.modify(group_dn, {"member": [(ldap3.MODIFY_DELETE, [user_dn])]})
                if member_change_ok(conn, ok):
                    removed_groups.append(rdn_label(group_dn))
                else:
                    failed_groups.append(f"{rdn_label(group_dn)} ({ldap_error_text(conn)})")

            if dn_norm(new_dn) == dn_norm(user_dn):
                pass  # already in the target OU
            elif not conn.modify_dn(user_dn, split_dn(user_dn)[0], new_superior=target_ou):
                raise AdError(
                    "Das Konto wurde deaktiviert, konnte aber nicht in die Ziel-OU verschoben werden: "
                    + ldap_error_text(conn)
                )
            if record_id:
                note_current_dn(record_id, split_dn(user_dn)[0] + "," + target_ou)
        info.update(removedGroups=removed_groups, failedGroups=failed_groups)
    return {"sam": target_sam, "name": target_name, "dn": user_dn, "removed": removed_groups, "failed": failed_groups}


def _single_mail(user, off_cfg, result):
    body_text, body_html = render_mail(
        user["username"],
        "Mitarbeiter Offboarding",
        "#e11d48",
        f"Das Konto von {result['name']} ({result['sam']}) wurde erfolgreich deaktiviert und verschoben.",
        [
            ("Mitarbeiter:", f"{result['name']} ({result['sam']})", "bold"),
            ("Benutzer-DN:", result["dn"], "mono"),
            ("Ziel-OU:", off_cfg.get("targetOu", ""), "mono"),
            ("Entfernte Gruppen:", ", ".join(result["removed"]) if result["removed"] else "Keine", "mono"),
        ],
    )
    return (
        f"SAMONBOARDING - Offboarding für {result['name']} ({result['sam']})",
        body_text,
        body_html,
    )


def _batch_mail(user, off_cfg, done, failed):
    lines = [(f"{r['name']} ({r['sam']}):", "offgeboardet", "bold") for r in done]
    lines += [(f"{f['name']}:", f"NICHT offgeboardet - {f['error']}", "mono") for f in failed]
    body_text, body_html = render_mail(
        user["username"],
        "Mitarbeiter Offboarding (mehrere)",
        "#e11d48",
        f"{len(done)} von {len(done) + len(failed)} Konten wurden deaktiviert und in die Ziel-OU verschoben.",
        [*lines, ("Ziel-OU:", off_cfg.get("targetOu", ""), "mono")],
    )
    return f"SAMONBOARDING - Offboarding von {len(done)} Konten", body_text, body_html


def _queue_mail(background, user, subject_text_html):
    subject, body_text, body_html = subject_text_html
    background.add_task(send_notification_email, user["email"], subject, body_text, body_html)


@router.post("/api/offboarding/execute")
def execute_offboarding(data: OffboardActionModel, background: BackgroundTasks, user: dict = Depends(get_current_user)):
    off_cfg = load_json(OFFBOARDING_CONFIG_FILE, default_offboarding_config)
    result = offboard_account(user, off_cfg, data.userDn)

    smtp_cfg = load_json(SMTP_CONFIG_FILE, default_smtp_config)
    if smtp_cfg.get("notifyOffboarding", False) and user.get("email"):
        _queue_mail(background, user, _single_mail(user, off_cfg, result))

    message = "Benutzer erfolgreich deaktiviert, aus Gruppen entfernt und in Ziel-OU verschoben!"
    if result["failed"]:
        message += " Hinweis: Aus folgenden Gruppen konnte der Benutzer nicht entfernt werden: " + "; ".join(
            result["failed"]
        )
    return {"status": "success", "message": message}


@router.post("/api/offboarding/execute-batch")
def execute_offboarding_batch(
    data: OffboardBatchModel, background: BackgroundTasks, user: dict = Depends(get_current_user)
):
    """Offboard several accounts one after another. An error (e.g. a protected account) does not stop the others."""
    # the same account twice (another spelling of the DN) is offboarded once
    dns, seen = [], set()
    for dn in data.userDns:
        key = dn_norm(dn)
        if dn and key not in seen:
            seen.add(key)
            dns.append(dn)
    if not dns:
        raise HTTPException(status_code=400, detail="Keine Konten ausgewählt.")
    if len(dns) > MAX_BATCH:
        raise HTTPException(status_code=400, detail=f"Maximal {MAX_BATCH} Konten gleichzeitig.")
    off_cfg = load_json(OFFBOARDING_CONFIG_FILE, default_offboarding_config)
    if not off_cfg.get("targetOu"):
        raise HTTPException(status_code=400, detail="Keine Ziel-OU für deaktivierte Benutzer konfiguriert.")
    require_target_outside_sources(off_cfg)

    done, failed = [], []
    for dn in dns:
        try:
            done.append(offboard_account(user, off_cfg, dn))
        except HTTPException as e:
            failed.append({"dn": dn, "name": rdn_label(dn), "error": str(e.detail)})
        except Exception as e:
            log.warning("Offboarding %s fehlgeschlagen: %s", dn, e)
            failed.append({"dn": dn, "name": rdn_label(dn), "error": str(e)})

    smtp_cfg = load_json(SMTP_CONFIG_FILE, default_smtp_config)
    if done and smtp_cfg.get("notifyOffboarding", False) and user.get("email"):
        _queue_mail(background, user, _batch_mail(user, off_cfg, done, failed))
    return {
        "status": "success" if done else "error",
        "done": [{"dn": r["dn"], "name": r["name"], "sam": r["sam"], "failedGroups": r["failed"]} for r in done],
        "failed": failed,
    }

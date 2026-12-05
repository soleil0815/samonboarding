# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Undo an offboarding: account back into its old OU, back into its old groups, enabled again.

It is based on the state saved during offboarding (offboard_store). The account and groups are looked up by their
stable identifier (objectGUID) so they are found even after being renamed or moved. As with deletion, there is
first a preview, then the execution. Whoever may offboard may also restore (same source OUs).
"""

import logging

import ldap3
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from .. import offboard_store
from ..adguid import guid_filter, read_guid
from ..audit import actor_name, audit, audited
from ..config import (
    CONFIG_FILE,
    OFFBOARD_RETENTION_DAYS,
    OFFBOARDING_CONFIG_FILE,
    SMTP_CONFIG_FILE,
    USERMGMT_CONFIG_FILE,
    default_config,
    default_offboarding_config,
    default_smtp_config,
    default_usermgmt_config,
)
from ..dn import base_dn, dn_in_any, dn_norm, parent_dn, rdn_label, split_dn
from ..errors import AdError
from ..ldap_client import (
    ad_session,
    ensure,
    get_object,
    ldap_error_text,
    ldap_search,
    member_change_ok,
    row_uac,
)
from ..mailer import render_mail, send_notification_email
from ..models import RestoreModel
from ..permissions import is_admin, reject_special_dn, require_admin, require_not_protected_for_operator
from ..protection import privileged_group
from ..sessions import get_current_user
from ..storage import load_json

log = logging.getLogger(__name__)
router = APIRouter()

USER_ATTRS = ["sAMAccountName", "displayName", "cn", "userAccountControl", "memberOf"]
CONTAINER_FILTER = "(|(objectClass=organizationalUnit)(objectClass=container))"


def _record_or_404(record_id):
    rec = offboard_store.get(record_id)
    if rec and rec["state"] == "restoring":
        raise HTTPException(status_code=409, detail="Dieses Konto wird gerade schon wiederhergestellt.")
    if not rec or rec["state"] != "open":
        raise HTTPException(
            status_code=404, detail="Kein offener Eintrag gefunden (bereits wiederhergestellt oder verworfen)."
        )
    return rec


def _search_base():
    return base_dn(load_json(CONFIG_FILE, default_config)["domain"])


def locate_account(conn, rec):
    """Find the account: first at its last known location, then by GUID, finally by logon name."""
    entry = get_object(conn, rec["current_dn"], USER_ATTRS)
    if entry and entry.text("sAMAccountName").lower() == rec["sam"].lower():
        guid = read_guid(conn, entry.dn, "(objectClass=user)")
        if not rec["user_guid"] or not guid or guid == rec["user_guid"]:
            return entry
    # Moved or renamed: only via the stable identifier (GUID). An account with the same logon name may be a
    # different, newer account - it would otherwise receive the old account's groups.
    if rec["user_guid"]:
        rows = ldap_search(conn, _search_base(), f"(&(objectClass=user){guid_filter(rec['user_guid'])})", USER_ATTRS)
        if rows:
            return rows[0]
    return None


def locate_group(conn, group):
    """Return the current DN of a saved group, or '' (deleted)."""
    found = get_object(conn, group["dn"], ["cn"], flt="(objectClass=group)")
    if found:
        guid = read_guid(conn, found.dn, "(objectClass=group)")
        if not group.get("guid") or not guid or guid == group["guid"]:
            return found.dn
    if group.get("guid"):
        rows = ldap_search(conn, _search_base(), f"(&(objectClass=group){guid_filter(group['guid'])})", ["cn"])
        if rows:
            return rows[0].dn
    return ""


def operator_group_scope():
    """OUs whose groups an operator may assign (the same rule as in user management)."""
    mgmt_cfg = load_json(USERMGMT_CONFIG_FILE, default_usermgmt_config)
    return [o for o in mgmt_cfg.get("groupOus", []) if o] or [_search_base()]


def operator_may_see(rec, off_cfg):
    """Code audit 2026-11b: an operator may only restore accounts that come from a current source OU - if an
    administrator has since removed that OU from the offboarding, the account is no longer theirs to bring back."""
    return dn_in_any(rec["original_ou"], [o for o in off_cfg.get("sourceOus", []) if o])


def build_plan(conn, rec, off_cfg, target_ou=None, admin=True, group_scope=None):
    """What the restore would do. Changes nothing. `group_scope` (operators): groups outside it are skipped."""
    sources = [o for o in off_cfg.get("sourceOus", []) if o]
    entry = locate_account(conn, rec)
    partial = rec.get("partial") or {}
    # partially restored: the account is already back where the operator put it - stay there unless chosen otherwise
    default_target = (entry and partial and parent_dn(entry.dn)) or rec["original_ou"].strip()
    target = reject_special_dn(target_ou) if target_ou else default_target
    blockers, notes = [], []

    ou_entry = get_object(conn, target, ["ou"], flt=CONTAINER_FILTER) if target else None
    if ou_entry:
        target = ou_entry.dn  # the DN returned by the DC is checked and used
    ou_exists = bool(ou_entry)
    ou_allowed = dn_in_any(target, sources)
    if not admin and not operator_may_see(rec, off_cfg):
        blockers.append(
            "Das Konto stammt aus einer OU, die nicht mehr zu den Quell-OUs des Offboardings gehört. "
            "Nur Administratoren können es wiederherstellen."
        )
    in_target_ou = bool(entry) and bool(off_cfg.get("targetOu")) and dn_in_any(entry.dn, [off_cfg["targetOu"]])
    enabled_now = bool(entry) and not (row_uac(entry) & 2)
    # Already active again and no longer in the OU of offboarded accounts: someone brought it back by hand (or an old
    # data backup was restored) - the entry is stale, its groups may no longer be wanted
    stale = bool(entry) and enabled_now and not in_target_ou and not partial
    if not entry:
        blockers.append("Das Konto wurde im AD nicht gefunden (gelöscht?). Es kann nicht wiederhergestellt werden.")
    elif partial and not admin:
        blockers.append(
            "Das Konto wurde bereits wiederhergestellt. Die restlichen Gruppen kann nur ein Administrator zuweisen."
        )
    elif stale and not admin:
        blockers.append(
            "Das Konto ist bereits wieder aktiv und liegt nicht mehr in der OU der offgeboardeten Konten - der "
            "Eintrag ist veraltet. Nur Administratoren können ihn wiederherstellen oder verwerfen."
        )
    elif not admin and not in_target_ou and not dn_in_any(entry.dn, sources):
        # Operators: only from the OU of offboarded accounts (or an aborted attempt that already moved the account back
        # into a source OU). If it is somewhere else, an administrator moved it there (e.g. for deletion) - do not
        # override that. The same applies when no target OU is configured.
        blockers.append(
            "Das Konto liegt nicht mehr in der OU der offgeboardeten Konten. Nur Administratoren können es "
            "von dort wiederherstellen."
        )
    if not ou_exists:
        blockers.append(f"Die OU {target} gibt es nicht mehr. Bitte eine andere OU wählen.")
    elif not ou_allowed:
        blockers.append(f"Die OU {target} gehört nicht zu den Quell-OUs des Offboardings. Bitte eine andere OU wählen.")

    groups = []
    current_groups = {dn_norm(g) for g in (entry.list("memberOf") if entry else [])}
    for g in rec["groups"]:
        dn = locate_group(conn, g) if entry else g["dn"]
        status = "missing" if not dn else ("member" if dn_norm(dn) in current_groups else "add")
        if status == "add" and group_scope is not None and not dn_in_any(dn, group_scope):
            status = "outside"  # operators: the same group-OU rule as in user management
        groups.append({"name": g.get("name") or rdn_label(g["dn"]), "dn": dn or g["dn"], "status": status})
    missing = [g["name"] for g in groups if g["status"] == "missing"]
    if missing:
        notes.append("Nicht mehr vorhanden, wird übersprungen: " + ", ".join(missing))
    outside = [g["name"] for g in groups if g["status"] == "outside"]
    if outside:
        notes.append("Nicht in einer freigegebenen Gruppen-OU, nur Administratoren: " + ", ".join(outside))

    if partial:
        notes.append(
            "Teilweise wiederhergestellt: Das Konto ist schon zurück, es fehlen nur noch Gruppen, "
            "die ein Administrator zuweisen muss."
        )
    elif stale:
        notes.append(
            "Achtung: Das Konto ist bereits wieder aktiv und liegt nicht mehr in der OU der offgeboardeten Konten - "
            "der Eintrag ist vermutlich veraltet. Bitte prüfen, ob die alten Gruppen noch gewünscht sind."
        )
    elif entry and enabled_now:
        notes.append("Das Konto ist bereits wieder aktiv.")
    gone = rec.get("folders_deleted") or {}
    if gone.get("paths") and gone.get("interrupted"):
        notes.append(
            "Achtung: Ein Löschvorgang für dieses Konto wurde unterbrochen - diese Ordner wurden möglicherweise "
            "schon (teilweise) gelöscht: " + ", ".join(gone["paths"])
        )
    elif gone.get("paths"):
        notes.append(
            "Achtung: Ein Löschversuch hat bereits Ordner dieses Kontos gelöscht - sie kommen nicht zurück: "
            + ", ".join(gone["paths"])
        )
    if entry and not rec["was_enabled"]:
        notes.append("Das Konto war schon vor dem Offboarding deaktiviert und bleibt deaktiviert.")
    return {
        "id": rec["id"],
        "sam": rec["sam"],
        "name": rec["name"],
        "offboardedAt": rec["offboarded_at"],
        "offboardedBy": rec["offboarded_by"],
        "currentDn": entry.dn if entry else rec["current_dn"],
        "originalOu": rec["original_ou"],
        "targetOu": target,
        "move": bool(entry) and dn_norm(parent_dn(entry.dn)) != dn_norm(target),
        "enable": bool(entry) and rec["was_enabled"] and not enabled_now,
        "groups": groups,
        "partial": partial or None,
        "ouOptions": sources,
        "blockers": blockers,
        "notes": notes,
        "_entry": entry,
    }


def _public(plan):
    return {k: v for k, v in plan.items() if not k.startswith("_")}


@router.get("/api/offboarding/records")
def list_records(user: dict = Depends(get_current_user)):
    out = []
    off_cfg = load_json(OFFBOARDING_CONFIG_FILE, default_offboarding_config)
    admin = is_admin(user)
    for rec in offboard_store.list_open():
        if not admin and not operator_may_see(rec, off_cfg):
            continue
        out.append(
            {
                "id": rec["id"],
                "sam": rec["sam"],
                "name": rec["name"],
                "originalOu": rec["original_ou"],
                "groupCount": len(rec["groups"]),
                "groups": [g.get("name") or rdn_label(g["dn"]) for g in rec["groups"]],
                "offboardedAt": rec["offboarded_at"],
                "offboardedBy": rec["offboarded_by"],
                "wasEnabled": rec["was_enabled"],
                # an operator restored it, only groups for an administrator are left (state stays "open")
                "partial": rec.get("partial"),
            }
        )
    return {"status": "success", "records": out, "retentionDays": OFFBOARD_RETENTION_DAYS}


@router.get("/api/offboarding/records/{record_id}/preview")
def preview_restore(record_id: int, targetOu: str = "", user: dict = Depends(get_current_user)):
    rec = _record_or_404(record_id)
    off_cfg = load_json(OFFBOARDING_CONFIG_FILE, default_offboarding_config)
    admin = is_admin(user)
    _require_visible(rec, off_cfg, admin)
    with ad_session(user) as conn:
        plan = build_plan(conn, rec, off_cfg, targetOu or None, admin, None if admin else operator_group_scope())
        return {"status": "success", **_public(plan)}


def _require_visible(rec, off_cfg, admin):
    """Code audit 2026-12: an entry the list hides from an operator is also not shown in the preview (names, groups
    and who offboarded it) - the same 404 as for an unknown entry."""
    if not admin and not operator_may_see(rec, off_cfg):
        raise HTTPException(
            status_code=404, detail="Kein offener Eintrag gefunden (bereits wiederhergestellt oder verworfen)."
        )


def _mail(background, user, plan, warnings, added):
    smtp_cfg = load_json(SMTP_CONFIG_FILE, default_smtp_config)
    if not (smtp_cfg.get("notifyOffboarding", False) and user.get("email")):
        return
    body_text, body_html = render_mail(
        user["username"],
        "Konto wiederhergestellt",
        "#059669",
        f"Das Offboarding von {plan['name']} ({plan['sam']}) wurde rückgängig gemacht.",
        [
            ("Mitarbeiter:", f"{plan['name']} ({plan['sam']})", "bold"),
            ("OU:", plan["targetOu"], "mono"),
            ("Gruppen:", ", ".join(added) or "Keine", "mono"),
            *([("Hinweise:", "; ".join(warnings), "bad")] if warnings else []),
        ],
    )
    background.add_task(
        send_notification_email,
        user["email"],
        f"SAMONBOARDING - Konto wiederhergestellt: {plan['name']} ({plan['sam']})",
        body_text,
        body_html,
    )


@router.post("/api/offboarding/records/{record_id}/restore")
def restore_account(
    record_id: int, data: RestoreModel, background: BackgroundTasks, user: dict = Depends(get_current_user)
):
    rec = _record_or_404(record_id)
    _require_visible(rec, load_json(OFFBOARDING_CONFIG_FILE, default_offboarding_config), is_admin(user))
    if not offboard_store.claim(record_id):
        raise HTTPException(status_code=409, detail="Dieses Konto wird gerade schon wiederhergestellt.")
    off_cfg = load_json(OFFBOARDING_CONFIG_FILE, default_offboarding_config)
    done = partial = False
    admin_only, dn, plan = [], "", {}
    try:
        with audited(user, "offboarding-restore", rec["current_dn"], sam=rec["sam"]) as info:
            warnings = []
            with ad_session(user) as conn:
                admin = is_admin(user)
                scope = None if admin else operator_group_scope()
                plan = build_plan(conn, rec, off_cfg, (data.targetOu or "").strip() or None, admin, scope)
                info["targetOu"] = plan["targetOu"]
                if plan["blockers"]:
                    raise HTTPException(status_code=400, detail=" ".join(plan["blockers"]))
                entry = plan["_entry"]
                dn = entry.dn
                require_not_protected_for_operator(conn, user, dn, "wiederhergestellt")

                # 1. back into the OU (afterwards the new DN applies to the groups)
                if plan["move"]:
                    rdn = split_dn(dn)[0]
                    if not conn.modify_dn(dn, rdn, new_superior=plan["targetOu"]):
                        raise AdError("Das Konto konnte nicht verschoben werden: " + ldap_error_text(conn))
                    dn = rdn + "," + plan["targetOu"]
                    try:  # if a later step fails, a new attempt finds the account at its new location
                        offboard_store.update_current_dn(record_id, dn)
                    except Exception as e:
                        log.warning("Neuer Ort von %s nicht gespeichert: %s", dn, e)

                # 2. groups
                added, failed, admin_only = [], [], []
                for saved, g in zip(rec["groups"], plan["groups"], strict=True):
                    if g["status"] == "outside":
                        admin_only.append(dict(saved, dn=g["dn"]))  # listed in the notes
                        continue
                    if g["status"] == "missing":
                        continue
                    special = "" if is_admin(user) else privileged_group(conn, g["dn"])
                    if special:
                        failed.append(f"{g['name']} (privilegierte Gruppe - nur Administratoren)")
                        admin_only.append(dict(saved, dn=g["dn"]))
                        continue
                    ok = conn.modify(g["dn"], {"member": [(ldap3.MODIFY_ADD, [dn])]})
                    if member_change_ok(conn, ok):
                        added.append(g["name"])
                    else:
                        failed.append(f"{g['name']} ({ldap_error_text(conn)})")
                if failed:
                    warnings.append("Nicht wieder zugewiesen: " + "; ".join(failed))
                warnings.extend(plan["notes"])

                # 3. enable again (only if the account was enabled before offboarding)
                if plan["enable"]:
                    fresh = get_object(conn, dn, ["userAccountControl"])
                    uac = row_uac(fresh) if fresh else row_uac(entry)
                    ensure(
                        conn,
                        conn.modify(dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [uac & ~2])]}),
                        "Konto aktivieren",
                    )
            skipped = [g["name"] for g in plan["groups"] if g["status"] == "outside"]
            partial = bool(admin_only) and not admin
            if partial:
                warnings.append(
                    "Einige Gruppen kann nur ein Administrator zuweisen - der Eintrag bleibt dafür als "
                    "„teilweise wiederhergestellt“ offen."
                )
            info.update(dn=dn, groupsAdded=added, groupsFailed=failed, groupsSkipped=skipped, partial=partial)
        done = True
    finally:
        if done and partial:
            # Code logic 2026-12: keep the entry with only the groups an administrator still has to assign
            offboard_store.mark_partial(
                record_id, groups=admin_only, dn=dn, target_ou=plan["targetOu"], actor=actor_name(user)
            )
        elif done:
            offboard_store.remove(record_id)
        else:
            offboard_store.release(record_id)

    _mail(background, user, plan, warnings, added)
    message = f"{plan['name'] or plan['sam']} wurde wiederhergestellt"
    message += " und ist wieder aktiv." if plan["enable"] else "."
    return {"status": "success", "message": message, "dn": dn, "groupsAdded": added, "warnings": warnings}


@router.post("/api/offboarding/records/{record_id}/dismiss")
def dismiss_record(record_id: int, user: dict = Depends(get_current_user)):
    """Discard an entry (e.g. the account was brought back by hand). Administrators only."""
    require_admin(user, "Nur Administratoren dürfen Einträge verwerfen.")
    rec = _record_or_404(record_id)
    offboard_store.remove(record_id)
    audit(actor_name(user), "offboarding-record-dismiss", rec["current_dn"], sam=rec["sam"])
    return {"status": "success"}

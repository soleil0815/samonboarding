# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Deletion feature (administrators only), step 1: settings, connection test and simulation.

Everything here is read-only: nothing is changed in AD or on the file servers.
The shares are accessed with the credentials of the logged-on administrator.
"""

import contextvars
import copy
import hmac
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from .. import config, listcache, offboard_store
from ..adguid import read_guid
from ..audit import actor_name, audit, audited
from ..config import (
    CONFIG_FILE,
    DELETION_CONFIG_FILE,
    SMTP_CONFIG_FILE,
    USER_FILTER,
    default_config,
    default_deletion_config,
    default_smtp_config,
)
from ..dn import base_dn, ldap_escape, rdn_label
from ..errors import AdError
from ..fileshare import (
    LOCATION_LABELS,
    FsError,
    build_targets,
    canonical,
    delete_tree,
    expand_username,
    is_strictly_below,
    normalize_unc,
    open_backend,
    parse_unc,
    scan_tree,
    valid_suffix,
)
from ..ldap_client import ad_session, collect_users, ensure, ldap_search, row_display_name, row_uac
from ..mailer import render_mail, send_notification_email
from ..models import (
    DeletionBatchExecuteModel,
    DeletionBatchSimulateModel,
    DeletionConfigModel,
    DeletionExecuteModel,
    DeletionSimulateModel,
)
from ..permissions import RoleCheckError, check_user_role, require_admin, resolve_account
from ..protection import mark_protected, privileged_reason, protected_message
from ..sessions import get_current_user
from ..storage import load_json, save_json

log = logging.getLogger(__name__)
router = APIRouter()

ADMIN_MSG = "Nur Administratoren dürfen die Löschfunktion nutzen."
KINDS = ("profile", "folderRedirection", "home")
# AD attribute a storage location's path can come from (folder redirection is only stored in the GPO)
ATTR_OF_KIND = {"profile": "profilePath", "home": "homeDirectory"}


def make_backend(user):
    """SMB access on behalf of the logged-on administrator (replaceable in tests)."""
    try:
        return open_backend(user)
    except FsError as e:
        raise AdError(e.message) from e


class _NoBackend:
    """Placeholder without file access: if no storage location is enabled, only the AD account is deleted."""

    def close(self):
        pass


def backend_for(user, cfg):
    """Open file access only if any storage location (profile, folder redirection, home folder) is enabled at all."""
    if not any(cfg[kind]["enabled"] for kind in KINDS):
        return _NoBackend()
    return make_backend(user)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
def load_deletion_config():
    """Saved configuration; missing keys are filled in with defaults."""
    stored = load_json(DELETION_CONFIG_FILE, default_deletion_config)
    cfg = copy.deepcopy(default_deletion_config)
    cfg["enabled"] = bool(stored.get("enabled", False))
    cfg["disabledOu"] = str(stored.get("disabledOu", "") or "")
    for kind in KINDS:
        if isinstance(stored.get(kind), dict):
            cfg[kind].update({k: v for k, v in stored[kind].items() if k in cfg[kind]})
    return cfg


def _clean_location(kind, loc):
    label = LOCATION_LABELS[kind]
    roots, seen = [], set()
    for raw in loc.roots:
        raw = str(raw).strip()
        if not raw:
            continue
        try:
            root = normalize_unc(raw)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"{label}: Basispfad '{raw}' ungültig. {e}") from e
        if root.lower() not in seen:
            seen.add(root.lower())
            roots.append(root)
    out = {"enabled": bool(loc.enabled), "roots": roots, "takeOwnership": bool(loc.takeOwnership)}
    if kind in ATTR_OF_KIND:
        out["useAdAttr"] = bool(loc.useAdAttr)
    if kind == "profile":
        suffixes = []
        for raw in loc.suffixes:
            suffix = str(raw).strip().lstrip(".")
            if not suffix:
                continue
            if not valid_suffix(suffix):
                raise HTTPException(
                    status_code=400, detail=f"{label}: Endung '{raw}' ungültig (nur Buchstaben/Ziffern)."
                )
            if suffix.lower() not in [s.lower() for s in suffixes]:
                suffixes.append(suffix)
        out["suffixes"] = suffixes
    if out["enabled"] and not roots:
        raise HTTPException(status_code=400, detail=f"{label}: Bitte mindestens einen Basispfad angeben.")
    if kind == "profile" and out["enabled"] and not out["suffixes"]:
        raise HTTPException(status_code=400, detail=f"{label}: Bitte mindestens eine Endung angeben (z. B. V2).")
    return out


@router.get("/api/deletion-config")
def get_deletion_config(user: dict = Depends(get_current_user)):
    require_admin(user, ADMIN_MSG)
    return load_deletion_config()


@router.post("/api/deletion-config")
def save_deletion_config(data: DeletionConfigModel, user: dict = Depends(get_current_user)):
    require_admin(user, ADMIN_MSG)
    cfg = {"enabled": bool(data.enabled), "disabledOu": data.disabledOu.strip()}
    for kind in KINDS:
        cfg[kind] = _clean_location(kind, getattr(data, kind))
    if cfg["enabled"] and not cfg["disabledOu"]:
        raise HTTPException(status_code=400, detail="Bitte die OU der deaktivierten Konten angeben.")
    save_json(DELETION_CONFIG_FILE, cfg)
    audit(
        actor_name(user),
        "config-deletion",
        enabled=cfg["enabled"],
        disabledOu=cfg["disabledOu"],
        profile=cfg["profile"],
        folderRedirection=cfg["folderRedirection"],
        home=cfg["home"],
    )
    return {"status": "success"}


def _require_enabled(cfg):
    if not cfg["enabled"] or not cfg["disabledOu"]:
        raise HTTPException(status_code=400, detail="Die Löschfunktion ist nicht aktiviert (Einstellungen prüfen).")


# ---------------------------------------------------------------------------
# Candidate list
# ---------------------------------------------------------------------------
@router.get("/api/deletion/users")
def get_deletion_users(user: dict = Depends(get_current_user), frisch: bool = False):
    """List cached briefly (listcache); frisch=1 always reads fresh from the DC."""
    require_admin(user, ADMIN_MSG)
    return listcache.cached(user, "deletion-users", lambda: _get_deletion_users(user), frisch)


def _get_deletion_users(user):
    require_admin(user, ADMIN_MSG)
    cfg = load_deletion_config()
    if not cfg["enabled"] or not cfg["disabledOu"]:
        return {"status": "success", "users": [], "warning": "Die Löschfunktion ist nicht aktiviert."}

    operator_sam = user["username"].lower().split("\\")[-1].split("@")[0]

    def build(row, ou):
        sam = row.text("sAMAccountName")
        return {
            "dn": row.dn,
            "name": row_display_name(row),
            "sam": sam,
            "mail": row.text("mail"),
            "disabled": bool(row_uac(row) & 2),
            "self": sam.lower() == operator_sam,
            "_adminCount": row.text("adminCount") == "1",
        }

    with ad_session(user) as conn:
        users = collect_users(
            conn,
            [cfg["disabledOu"]],
            ["sAMAccountName", "displayName", "cn", "userAccountControl", "mail", "adminCount"],
            build,
        )
        mark_protected(conn, users, user)
    return {"status": "success", "users": users}


# ---------------------------------------------------------------------------
# Connection test
# ---------------------------------------------------------------------------
def probe_root(backend, kind, root, server_errors):
    row = {"kind": kind, "label": LOCATION_LABELS[kind], "root": root, "ok": False, "message": "", "entries": 0}
    server = parse_unc(root)[0].lower()
    if server in server_errors:
        row["message"] = server_errors[server]
        return row
    try:
        st = backend.stat(root)
        if not st.is_dir:
            row["message"] = "Der Pfad ist kein Ordner."
            return row
        row["entries"] = len(backend.listdir(root))
        row["ok"] = True
        row["message"] = "Erreichbar, Inhalt lesbar."
    except FsError as e:
        if e.kind in ("auth", "unreachable"):
            server_errors[server] = e.message
        row["message"] = {"notfound": "Pfad nicht gefunden."}.get(e.kind, e.message)
    return row


def _form_roots(data):
    """Base paths entered in the form (not yet saved), checked like when saving."""
    roots = []
    for kind in KINDS:
        label, seen = LOCATION_LABELS[kind], set()
        for raw in getattr(data, kind).roots:
            raw = str(raw).strip()
            if not raw:
                continue
            try:
                root = normalize_unc(raw)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=f"{label}: Basispfad '{raw}' ungültig. {e}") from e
            if root.lower() not in seen:
                seen.add(root.lower())
                roots.append((kind, root))
    return roots


@router.post("/api/deletion/test")
def test_deletion_paths(user: dict = Depends(get_current_user), data: DeletionConfigModel | None = None):
    """Connection test of the base paths: those in the form if sent (the button sits next to it), else the saved."""
    require_admin(user, ADMIN_MSG)
    if data is not None:
        roots = _form_roots(data)
    else:
        cfg = load_deletion_config()
        roots = [(kind, root) for kind in KINDS for root in cfg[kind]["roots"]]
    if not roots:
        raise HTTPException(status_code=400, detail="Es sind keine Basispfade konfiguriert.")
    backend = make_backend(user)
    server_errors = {}
    try:
        results = [probe_root(backend, kind, root, server_errors) for kind, root in roots]
    finally:
        backend.close()
    audit(actor_name(user), "deletion-test", ok=all(r["ok"] for r in results), roots=len(results))
    return {"status": "success", "results": results}


# ---------------------------------------------------------------------------
# Simulation
# ---------------------------------------------------------------------------
def _path_key(path, strip_suffix=False):
    """Comparison key of a UNC path: server without domain (fs = fs.firma.local), all lowercase, optionally without
    the profile suffix (profilePath is stored in AD without .V6)."""
    server, share, parts = parse_unc(path)
    parts = [p.lower() for p in parts]
    if strip_suffix and parts and "." in parts[-1]:
        parts[-1] = parts[-1].rsplit(".", 1)[0]
    return (server.lower().split(".")[0], share.lower(), tuple(parts))


def _others_using(conn, search_base, attr, target_path, own_dn, kind):
    """Other accounts whose AD attribute (homeDirectory/profilePath) points to this folder - regardless of whether the
    folder comes from the AD attribute or from the base path. The comparison is tolerant (case, server with or without
    domain, trailing backslash, profile suffix)."""
    profile = kind == "profile"
    want = {_path_key(target_path), _path_key(target_path, strip_suffix=profile)}
    # If the folder lies INSIDE another account's folder (e.g. \\fs\home$\chef\mueller), it does not belong to
    # this account alone - do not delete it in that case either
    server, share, parts = parse_unc(target_path)
    ancestors = {_path_key(canonical(server, share, parts[:i])) for i in range(1, len(parts))}
    last = parts[-1]
    names = {last, *parts[:-1]}
    if profile and "." in last:
        names.add(last.rsplit(".", 1)[0])
    clauses = "".join(
        f"({attr}=*{ldap_escape(chr(92) + n)})({attr}=*{ldap_escape(chr(92) + n + chr(92))})" for n in names
    )
    # Code audit 2026-11: also accounts whose folder lies INSIDE this folder (\\fs\home$\azubis\mueller),
    # and values that literally contain %username% (comparable only after substitution)
    clauses += f"({attr}=*{ldap_escape(chr(92) + last + chr(92))}*)({attr}=*%username%*)"
    rows = ldap_search(conn, search_base, f"(&{USER_FILTER}(|{clauses}))", ["sAMAccountName", attr])
    others = []
    for r in rows:
        if r.dn.lower() == own_dn.lower():
            continue
        try:
            other = normalize_unc(expand_username(r.text(attr), r.text("sAMAccountName")))
        except ValueError:
            continue
        keys = {_path_key(other), _path_key(other, strip_suffix=profile)}
        inside = any(k[:2] == w[:2] and len(k[2]) > len(w[2]) and k[2][: len(w[2])] == w[2] for k in keys for w in want)
        if keys & (want | ancestors) or inside:
            others.append(r.text("sAMAccountName"))
    return sorted(others)


def _inside_other_account_folder(conn, search_base, target_path, own_dn):
    """Accounts whose user name is an intermediate folder of the path (\\\\fs\\home$\\chef\\anna -> 'chef').

    Code audit 2026-11b: the other-account check above only sees AD attributes; an account that uses its folder
    in the base path without homeDirectory/profilePath would not be noticed, so its folder name is checked too."""
    names = [p for p in parse_unc(target_path)[2][:-1] if p]
    if not names:
        return []
    clauses = "".join(f"(sAMAccountName={ldap_escape(n)})" for n in names)
    rows = ldap_search(conn, search_base, f"(&{USER_FILTER}(|{clauses}))", ["sAMAccountName"])
    return sorted(r.text("sAMAccountName") for r in rows if r.dn.lower() != own_dn.lower())


def plan_targets(conn, cfg, entry, sam, search_base):
    """All possible folders of the account; folders that also belong to other accounts are excluded."""
    targets, shared = [], {}
    # Code audit 2026-12: base paths may lie inside each other (\\fs\home$ and \\fs\home$\azubis). A folder that
    # is itself a configured base path, or contains one, holds other people's folders: never a target.
    root_keys = set()
    for kind in KINDS:
        for root in (cfg.get(kind) or {}).get("roots", []):
            try:
                root_keys.add(_path_key(normalize_unc(root)))
            except ValueError:
                continue
    for kind in KINDS:
        attr = ATTR_OF_KIND.get(kind)
        raw = entry.text(attr) if attr else ""
        for target in build_targets(kind, cfg[kind], sam, raw):
            if target["path"] and not target["skip"]:
                key = _path_key(target["path"])
                if any(r[:2] == key[:2] and r[2][: len(key[2])] == key[2] for r in root_keys):
                    target["skip"] = "Ist selbst ein Basispfad oder enthält einen - enthält die Ordner anderer Konten."
                    targets.append(target)
                    continue
                # Code audit 2026-11b: compare every folder (also folder redirection, which has no AD attribute of
                # its own) with BOTH attributes of all other accounts - a profile can lie in a home share and vice versa
                others = sorted(
                    {
                        name
                        for other_attr, other_kind in (("homeDirectory", "home"), ("profilePath", "profile"))
                        for name in _others_using(conn, search_base, other_attr, target["path"], entry.dn, other_kind)
                    }
                )
                others = sorted({*others, *_inside_other_account_folder(conn, search_base, target["path"], entry.dn)})
                if others:
                    shown = ", ".join(others[:5]) + (" …" if len(others) > 5 else "")
                    target["skip"] = f"Wird auch von anderen Konten verwendet ({shown}) - würde deren Daten löschen."
                    shared.setdefault(_path_key(target["path"]), target["skip"])
            targets.append(target)
    # The same folder for several storage locations (e.g. folder redirection into the home folder): include it only
    # once - and not at all if it belongs to another account for any of the storage locations (code audit 2026-11)
    result, seen = [], set()
    for target in targets:
        if target["path"] and not target["skip"]:
            key = _path_key(target["path"])
            if key in shared:
                target["skip"] = shared[key]
            elif key in seen:
                continue
            else:
                seen.add(key)
        result.append(target)
    return result


MAX_OWNERSHIP_CHECKS = 50


def inspect_target(backend, target, server_errors, takeover=False):
    """Check a folder read-only. status: found, takeover, missing, denied, error, skipped.

    takeover=True: missing permissions do not count as an obstacle if ownership could be taken over
    (status 'takeover' or takeoverNeeded > 0). Nothing is changed in the process.
    """
    res: dict[str, Any] = dict(
        target,
        status="skipped",
        message=target["skip"],
        files=0,
        dirs=0,
        size=0,
        truncated=False,
        warnings=[],
        deletable=False,
        links=0,
        takeoverNeeded=0,
    )
    if target["skip"]:
        return res
    server = parse_unc(target["path"])[0].lower()
    if server in server_errors:
        res.update(status="error", message=server_errors[server])
        return res
    try:
        st = backend.stat(target["path"])
    except FsError as e:
        if e.kind == "notfound":
            res.update(status="missing", message="Nicht vorhanden.")
        elif e.kind == "denied":
            if takeover and backend.can_take_ownership(target["path"], True):
                res.update(
                    status="takeover",
                    message="Kein Zugriff - der Besitz würde übernommen. Inhalt vorab nicht zählbar.",
                    takeoverNeeded=1,
                    deletable=True,
                )
            else:
                res.update(
                    status="denied", message="Kein Zugriff (Berechtigung für den angemeldeten Administrator fehlt)."
                )
        else:
            if e.kind in ("auth", "unreachable"):
                server_errors[server] = e.message
            res.update(status="error", message=e.message)
        return res
    if not st.is_dir:
        res.update(message="Ist kein Ordner - wird übersprungen.")
        return res
    if st.reparse:
        res.update(message="Ist eine Verknüpfung (Junction/Symlink) - wird nicht verfolgt und übersprungen.")
        return res

    scan = scan_tree(backend, target["path"])
    res.update(
        status="found", message="Vorhanden.", files=scan.files, dirs=scan.dirs, size=scan.size, truncated=scan.truncated
    )
    if scan.truncated:
        res["warnings"].append("Der Scan wurde wegen der Größe abgebrochen - die Zahlen sind Mindestwerte.")
    res["links"] = scan.reparse
    if scan.reparse:
        res["warnings"].append(
            f"{scan.reparse} Verknüpfung(en) enthalten - nur die Verknüpfung selbst wird entfernt, "
            "das Ziel bleibt unberührt."
        )
    blocked = list(scan.denied)
    if scan.denied and takeover:
        checked = scan.denied[:MAX_OWNERSHIP_CHECKS]
        blocked = [p for p in checked if not backend.can_take_ownership(p, True)] + scan.denied[MAX_OWNERSHIP_CHECKS:]
        res["takeoverNeeded"] = len(scan.denied) - len(blocked)
        if res["takeoverNeeded"]:
            res["warnings"].append(
                f"{res['takeoverNeeded']} Unterordner ohne Zugriff - der Besitz würde übernommen. "
                "Deren Inhalt ist in den Zahlen nicht enthalten."
            )
    if blocked:
        res["warnings"].append(f"{len(blocked)} Unterordner ohne Zugriff - Löschen wäre unvollständig.")
    if scan.errors:
        res["warnings"].append(f"{len(scan.errors)} Unterordner mit Fehler, z. B. {scan.errors[0]}")
    res["deletable"] = not blocked and not scan.errors
    return res


def _missing_warnings(cfg, results, sam):
    out = []
    for kind in KINDS:
        if cfg[kind]["enabled"] and not any(r["kind"] == kind and r["status"] in FOUND for r in results):
            expected = f"{sam}." + "/".join(cfg[kind].get("suffixes", [])) if kind == "profile" else sam
            out.append(f"{LOCATION_LABELS[kind]}: kein Ordner gefunden (erwartet: {expected}).")
    return out


# ---------------------------------------------------------------------------
# Plans (simulation -> deletion): short-lived, bound to session and account, single use
# ---------------------------------------------------------------------------
PLAN_TTL_SECONDS = 600
_plans = {}
_plans_lock = threading.Lock()
_running = set()
_running_lock = threading.Lock()


def _counts(found):
    """Simulated contents per folder (code audit 2026-12): the deletion refuses folders that grew since then."""
    return {r["path"].lower(): [r.get("files", 0), r.get("dirs", 0)] for r in found}


def store_plan(user, user_dn, sam, paths, counts=None):
    token = secrets.token_urlsafe(24)
    expires = time.time() + PLAN_TTL_SECONDS
    with _plans_lock:
        for key in [k for k, v in _plans.items() if v["expires"] <= time.time()]:
            del _plans[key]
        for key in [k for k, v in _plans.items() if v["sid"] == user.get("sid") and v["dn"].lower() == user_dn.lower()]:
            del _plans[key]  # only the newest plan per session and account is valid
        _plans[token] = {
            "sid": user.get("sid"),
            "dn": user_dn,
            "sam": sam,
            "paths": list(paths),
            "counts": dict(counts or {}),
            "expires": expires,
        }
    return token, expires


def _prune_plans():
    """Remove expired plans (otherwise they would stay in memory until the next simulation)."""
    now = time.time()
    for store in (_plans, _batch_plans):
        for key in [k for k, v in store.items() if v["expires"] <= now]:
            del store[key]


def get_plan(user, token, user_dn):
    with _plans_lock:
        _prune_plans()
        plan = _plans.get(token)
    if (
        not plan
        or plan["expires"] <= time.time()
        or plan["sid"] != user.get("sid")
        or plan["dn"].lower() != user_dn.lower()
    ):
        raise HTTPException(
            status_code=400, detail="Der Plan ist abgelaufen oder ungültig - bitte die Simulation wiederholen."
        )
    return plan


def drop_plan(token):
    with _plans_lock:
        _plans.pop(token, None)


def consume_plan(token, store=None):
    """Consume the plan (under the lock). Whoever comes second - e.g. a request submitted twice - gets
    an error instead of a second deletion run with the same plan."""
    with _plans_lock:
        plan = (store if store is not None else _plans).pop(token, None)
    if plan is None:
        raise HTTPException(
            status_code=409, detail="Dieser Plan wurde bereits verwendet - bitte die Simulation wiederholen."
        )
    return plan


BATCH_MAX = 25
_batch_plans = {}
JOB_KEEP_SECONDS = 3600
_jobs = {}
_jobs_lock = threading.Lock()


def store_batch_plan(user, items):
    token = secrets.token_urlsafe(24)
    expires = time.time() + PLAN_TTL_SECONDS
    with _plans_lock:
        for key in [k for k, v in _batch_plans.items() if v["expires"] <= time.time() or v["sid"] == user.get("sid")]:
            del _batch_plans[key]  # only the newest batch plan per session is valid
        _batch_plans[token] = {"sid": user.get("sid"), "items": list(items), "expires": expires}
    return token, expires


def take_batch_plan(user, token):
    """Return the batch plan without consuming it."""
    with _plans_lock:
        plan = _batch_plans.get(token)
    if not plan or plan["expires"] <= time.time() or plan["sid"] != user.get("sid"):
        raise HTTPException(
            status_code=400, detail="Der Plan ist abgelaufen oder ungültig - bitte die Simulation wiederholen."
        )
    return plan


def drop_batch_plan(token):
    with _plans_lock:
        _batch_plans.pop(token, None)


# ---------------------------------------------------------------------------
# Password confirmation: the logged-on administrator must re-enter their password
# ---------------------------------------------------------------------------
PW_MAX_FAILS = 5
PW_LOCK_SECONDS = 300
_pw_failures = {}
_pw_lock = threading.Lock()


def verify_admin_password(user, password, action="deletion"):
    """Check the password against the session's and then the role live in AD. After too many failed attempts, a short
    lockout (per session). `action` names the report entries (e.g. deletion, reports-delete)."""
    sid = user.get("sid")
    now = time.time()
    with _pw_lock:
        for key in [k for k, v in _pw_failures.items() if not v or now - v[-1] >= PW_LOCK_SECONDS]:
            del _pw_failures[key]  # do not keep old failed attempts in memory forever
        recent = [t for t in _pw_failures.get(sid, []) if now - t < PW_LOCK_SECONDS]
        if len(recent) >= PW_MAX_FAILS:
            raise HTTPException(
                status_code=429,
                detail="Zu viele falsche Passwörter. Diese Aktion ist für diese Sitzung kurz gesperrt (ca. 5 Minuten).",
            )
        if not password:
            raise HTTPException(status_code=400, detail="Bitte das Passwort zur Bestätigung eingeben.")
        # Code audit 2026-11b: count the attempt before comparing (like the login throttle), so that parallel
        # guesses cannot all pass the check above and then overwrite each other's failures
        _pw_failures[sid] = recent + [now]
    expected = str(user.get("password") or "").encode("utf-8")
    if not expected or not hmac.compare_digest(str(password).encode("utf-8"), expected):
        audit(actor_name(user), f"{action}-password-fail")
        raise HTTPException(status_code=403, detail="Das Passwort ist falsch.")
    with _pw_lock:
        _pw_failures.pop(sid, None)
    recheck_admin(user, action)


def recheck_admin(user, action="deletion"):
    """Before final deletion: is the person still an administrator according to AD (now, not at logon) and is
    their password still valid? Otherwise someone who has since been removed from Domain Admins could keep deleting."""
    search_base = base_dn(load_json(CONFIG_FILE, default_config)["domain"])
    try:
        with ad_session(user) as conn:  # raises 401 if the password is no longer valid
            role = check_user_role(
                conn, search_base, user.get("username", ""), user.get("bind_user", ""), raise_errors=True
            )[0]
    except RoleCheckError:
        raise HTTPException(
            status_code=503,
            detail="Die Rolle konnte gerade nicht im Active Directory geprüft werden. Bitte erneut versuchen.",
        ) from None
    if role != "Administrator":
        audit(actor_name(user), f"{action}-role-lost", ok=False)
        raise HTTPException(status_code=403, detail="Sie sind laut Active Directory kein Administrator mehr.")


# ---------------------------------------------------------------------------
# Common pre-check
# ---------------------------------------------------------------------------
def load_account_and_targets(user, cfg, user_dn):
    """Check the account (OU, disabled, not oneself) and return (entry, sAMAccountName, target folders, objectGUID)."""
    search_base = base_dn(load_json(CONFIG_FILE, default_config)["domain"])
    with ad_session(user) as conn:
        entry = resolve_account(
            conn,
            user_dn,
            [cfg["disabledOu"]],
            "das Löschen",
            [
                "sAMAccountName",
                "displayName",
                "cn",
                "mail",
                "userAccountControl",
                "memberOf",
                "homeDirectory",
                "profilePath",
            ],
        )
        user_dn = entry.dn  # only the DN returned by the DC
        sam = entry.text("sAMAccountName")
        operator_sam = user["username"].lower().split("\\")[-1].split("@")[0]
        if sam.lower() == operator_sam:
            raise HTTPException(
                status_code=400, detail="Sicherheitsfehler: Das eigene Konto kann nicht gelöscht werden!"
            )
        reason = privileged_reason(conn, user_dn)
        if reason:
            raise HTTPException(status_code=403, detail=protected_message(reason, "gelöscht"))
        if not row_uac(entry) & 2:
            raise HTTPException(
                status_code=400, detail="Das Konto ist nicht deaktiviert - bitte zuerst das Offboarding durchführen."
            )
        # the objectGUID finds the restore entry even if the logon name changed after the offboarding
        guid = read_guid(conn, user_dn, "(objectClass=user)")
        return entry, sam, plan_targets(conn, cfg, entry, sam, search_base), guid


FOUND = ("found", "takeover")


def _takeover(cfg, target):
    """Is ownership takeover allowed for this storage location?"""
    return bool(cfg[target["kind"]].get("takeOwnership"))


def _blockers(results):
    """Reasons why deletion is not allowed (state not unambiguous or not completely deletable)."""
    out = []
    for r in results:
        if r["status"] in ("denied", "error"):
            out.append(f"{r['label']} {r['path']}: {r['message']}")
        elif r["status"] in FOUND and not r["deletable"]:
            out.append(f"{r['label']} {r['path']}: nicht vollständig löschbar ({'; '.join(r['warnings'])})")
    return out


def inspect_account(user, cfg, user_dn, backend, server_errors):
    """Read the account and target folders (read-only). Returns a dict with account, results and obstacles."""
    entry, sam, targets, _guid = load_account_and_targets(user, cfg, user_dn)
    results = [inspect_target(backend, t, server_errors, _takeover(cfg, t)) for t in targets]
    found = [r for r in results if r["status"] in FOUND]
    return {"entry": entry, "sam": sam, "results": results, "found": found, "blockers": _blockers(results)}


def simulation_payload(cfg, info):
    """Displayable data of a simulation (without the plan)."""
    entry, sam, results, found = info["entry"], info["sam"], info["results"], info["found"]
    return {
        "account": {
            "dn": entry.dn,
            "name": row_display_name(entry),
            "sam": sam,
            "mail": entry.text("mail"),
            "groups": sorted(rdn_label(g) for g in entry.list("memberOf")),
            "profilePath": entry.text("profilePath"),
            "homeDirectory": entry.text("homeDirectory"),
        },
        "targets": results,
        "summary": {
            "folders": len(found),
            "files": sum(r["files"] for r in found),
            "size": sum(r["size"] for r in found),
            "allDeletable": all(r["deletable"] for r in found),
            "takeovers": sum(r["takeoverNeeded"] for r in found),
            "links": sum(r["links"] for r in found),
        },
        "warnings": _missing_warnings(cfg, results, sam),
        "blockers": info["blockers"],
    }


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds") if ts else None


@router.post("/api/deletion/simulate")
def simulate_deletion(data: DeletionSimulateModel, user: dict = Depends(get_current_user)):
    require_admin(user, ADMIN_MSG)
    cfg = load_deletion_config()
    _require_enabled(cfg)

    with audited(user, "deletion-simulate", data.userDn) as info_log:
        backend = backend_for(user, cfg)
        try:
            info = inspect_account(user, cfg, data.userDn, backend, {})
        finally:
            backend.close()
        info_log["sam"] = info["sam"]
        found = info["found"]
        plan_id, expires = (None, None)
        if not info["blockers"]:
            plan_id, expires = store_plan(
                user, info["entry"].dn, info["sam"], [r["path"] for r in found], _counts(found)
            )
        info_log.update(found=len(found), files=sum(r["files"] for r in found), size=sum(r["size"] for r in found))

    return {
        "status": "success",
        "simulatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **simulation_payload(cfg, info),
        "planId": plan_id,
        "planExpiresAt": _iso(expires),
    }


@router.post("/api/deletion/simulate-batch")
def simulate_deletion_batch(data: DeletionBatchSimulateModel, user: dict = Depends(get_current_user)):
    require_admin(user, ADMIN_MSG)
    cfg = load_deletion_config()
    _require_enabled(cfg)
    dns, seen = [], set()
    for dn in data.userDns:
        if dn and dn.lower() not in seen:
            seen.add(dn.lower())
            dns.append(dn)
    if not dns:
        raise HTTPException(status_code=400, detail="Bitte mindestens ein Konto auswählen.")
    if len(dns) > BATCH_MAX:
        raise HTTPException(status_code=400, detail=f"Pro Durchlauf sind höchstens {BATCH_MAX} Konten erlaubt.")

    with audited(user, "deletion-simulate-batch", f"{len(dns)} Konten") as info_log:
        items, ready = [], []
        backend = backend_for(user, cfg)
        server_errors = {}
        try:
            for dn in dns:
                item = {"dn": dn, "state": "blocked", "error": ""}
                try:
                    info = inspect_account(user, cfg, dn, backend, server_errors)
                except HTTPException as e:  # also AdError (subclass)
                    item["error"] = str(e.detail)
                else:
                    item.update(simulation_payload(cfg, info))
                    item["name"], item["sam"] = item["account"]["name"], info["sam"]
                    if info["blockers"]:
                        item["error"] = "Nicht löschbar, siehe Hindernisse."
                    else:
                        item["state"] = "ready"
                        ready.append(
                            {
                                "dn": info["entry"].dn,
                                "sam": info["sam"],
                                "name": item["name"],
                                "paths": [r["path"] for r in info["found"]],
                                "counts": _counts(info["found"]),
                            }
                        )
                items.append(item)
        finally:
            backend.close()
        plan_id, expires = (None, None)
        if ready:
            plan_id, expires = store_batch_plan(user, ready)
        info_log.update(requested=len(dns), ready=len(ready), blocked=len(dns) - len(ready))

    return {
        "status": "success",
        "simulatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "items": items,
        "readyCount": len(ready),
        "max": BATCH_MAX,
        "planId": plan_id,
        "planExpiresAt": _iso(expires),
    }


# ---------------------------------------------------------------------------
# Deletion
# ---------------------------------------------------------------------------
def _verify_unchanged(cfg, plan, fresh):
    """Compare the current state with the simulated plan. Returns deviations (empty = unchanged)."""
    problems = []
    planned = {p.lower() for p in plan["paths"]}
    seen = set()
    for r in fresh:
        key = r["path"].lower()
        seen.add(key)
        if key in planned:
            if r["status"] in ("denied", "error") or (r["status"] in FOUND and not r["deletable"]):
                problems.append(f"{r['path']}: {r['message']}")
            elif r["status"] not in (*FOUND, "missing"):
                problems.append(f"{r['path']}: {r['message'] or r['status']}")
            elif not any(is_strictly_below(r["path"], root) for root in cfg[r["kind"]]["roots"]):
                problems.append(f"{r['path']}: liegt nicht mehr unter einem freigegebenen Basispfad")
            elif r["status"] in FOUND and key in plan.get("counts", {}):
                files, dirs = plan["counts"][key]
                if r.get("files", 0) > files or r.get("dirs", 0) > dirs:
                    problems.append(
                        f"{r['path']}: enthält jetzt mehr als bei der Simulation "
                        f"({r.get('files', 0)} statt {files} Dateien, {r.get('dirs', 0)} statt {dirs} Ordner)"
                    )
        elif r["status"] in FOUND:
            problems.append(f"{r['path']}: neu hinzugekommen")
    problems.extend(f"{p}: nicht mehr Teil des Ergebnisses" for p in plan["paths"] if p.lower() not in seen)
    return problems


def _notify_enabled(user):
    smtp_cfg = load_json(SMTP_CONFIG_FILE, default_smtp_config)
    return bool(smtp_cfg.get("notifyDeletion", False) and user.get("email"))


def _queue_mail(background, user, name, sam, results, account_deleted, ad_error=None):
    """Queue the notification to the logged-on administrator (if enabled)."""
    if not _notify_enabled(user):
        return
    failed = [r for r in results if r["status"] == "failed"]
    if account_deleted:
        title, accent = "Konto gelöscht", "#e11d48"
        if any(r["status"] == "deleted" for r in results):
            outcome = "Konto und Ordner wurden gelöscht."
        elif results:  # every planned folder had vanished since the simulation
            outcome = "Das AD-Konto wurde gelöscht (die Ordner waren nicht mehr vorhanden)."
        else:
            outcome = "Das AD-Konto wurde gelöscht (keine Ordner)."
        intro = f"Das Konto von {name} ({sam}) wurde endgültig gelöscht."
    else:
        title, accent = "Löschen unvollständig", "#d97706"
        outcome = (
            "Ordner gelöscht, AD-Konto konnte nicht gelöscht werden."
            if ad_error
            else "Nicht alle Ordner konnten gelöscht werden - das AD-Konto besteht weiter."
        )
        intro = f"Das Löschen des Kontos von {name} ({sam}) wurde nicht vollständig durchgeführt."
    folders = [f"{r['label']}: {r['path']}" for r in results if r["status"] in ("deleted", "failed")]
    rows = [
        ("Mitarbeiter:", f"{name} ({sam})", "bold"),
        ("Ergebnis:", outcome, "bad" if not account_deleted else "good"),
        ("Ordner:", "; ".join(folders) if folders else "Keine vorhanden", "mono"),
        ("Dateien gelöscht:", sum(r["files"] for r in results), "mono"),
        ("Besitzübernahmen:", sum(r["takeovers"] for r in results), "mono"),
    ]
    if failed:
        rows.append(("Fehlerhafte Ordner:", "; ".join(r["path"] for r in failed), "bad"))
    if ad_error:
        rows.append(("AD-Fehler:", str(ad_error), "bad"))
    body_text, body_html = render_mail(user["username"], title, accent, intro, rows)
    args = (user["email"], f"SAMONBOARDING - {title}: {name} ({sam})", body_text, body_html)
    if ad_error:
        # An error (AdError) follows - background tasks of the response would then never run. This mail in
        # particular (folders gone, account still there) must arrive: separate thread, in the request's language.
        ctx = contextvars.copy_context()
        threading.Thread(target=ctx.run, args=(send_notification_email, *args), daemon=True).start()
    else:
        background.add_task(send_notification_email, *args)


def _forget_offboarding(sam, dn, guid=""):
    """A deleted account can no longer be restored: remove the saved offboarding state."""
    try:
        offboard_store.forget_account(user_guid=guid, sam=sam, dn=dn)
    except Exception as e:
        log.warning("Offboarding-Eintrag fuer %s nicht entfernt: %s", sam, e)


def _remember_deleted_folders(sam, dn, results, guid=""):
    """Folders are gone but the account stays: a later restore must say so (code audit 2026-11b)."""
    paths = [r["path"] for r in results if r["status"] == "deleted" or r.get("files") or r.get("dirs")]
    if not paths:
        return
    try:
        offboard_store.mark_folders_deleted(sam=sam, dn=dn, paths=paths, user_guid=guid)
    except Exception as e:
        log.warning("Offboarding-Eintrag fuer %s nicht markiert: %s", dn, e)


TREE_DELETE_OID = "1.2.840.113556.1.4.805"


def run_deletion(user, cfg, plan, mail=None, on_locked=None):
    """Delete an account including its folders according to the plan (re-check, folders first, then AD account, audit).

    Returns the result (status success/partial). Errors as HTTPException/AdError. mail(name, sam, results,
    account_deleted, ad_error) is called on success and on a partial result. on_locked() runs as soon as
    the lock for the account is held (the caller consumes the plan there). Right before the first change, the
    running job (if any) notes on disk that deleting has begun (see _note_deleting).
    """
    lock_key = plan["dn"].lower()
    with _running_lock:
        if lock_key in _running:
            raise HTTPException(status_code=409, detail="Für dieses Konto läuft bereits ein Löschvorgang.")
        _running.add(lock_key)
    if on_locked:
        on_locked()

    details = {"sam": plan["sam"]}
    ok = False
    try:
        entry, sam, targets, guid = load_account_and_targets(user, cfg, plan["dn"])
        if sam.lower() != plan["sam"].lower():
            raise HTTPException(status_code=409, detail="Das Konto hat sich seit der Simulation geändert.")
        name = row_display_name(entry)

        backend = backend_for(user, cfg)
        try:
            server_errors = {}
            fresh = [inspect_target(backend, t, server_errors, _takeover(cfg, t)) for t in targets]
            problems = _verify_unchanged(cfg, plan, fresh)
            if problems:
                details["error"] = "Zustand hat sich geändert"
                details["problems"] = problems[:10]
                raise HTTPException(
                    status_code=409,
                    detail="Seit der Simulation hat sich etwas geändert, es wurde nichts gelöscht. "
                    "Bitte die Simulation wiederholen. Abweichungen: " + " | ".join(problems[:5]),
                )

            planned = {p.lower() for p in plan["paths"]}
            # Code logic 2026-12: before the first removal - if the program stops in the middle, the reports still
            # say what was about to be deleted (and the job file lets the next start mark it as interrupted)
            audit(actor_name(user), "deletion-started", entry.dn, sam=sam, paths=list(plan["paths"]))
            _note_deleting(guid, list(plan["paths"]))
            results = []
            for r in fresh:
                if r["path"].lower() not in planned:
                    continue
                row = {
                    "kind": r["kind"],
                    "label": r["label"],
                    "path": r["path"],
                    "files": 0,
                    "dirs": 0,
                    "links": 0,
                    "takeovers": 0,
                    "takeoverPaths": [],
                    "errors": [],
                    "errorCount": 0,
                }
                if r["status"] == "missing":
                    row["status"] = "missing"
                else:
                    outcome = delete_tree(backend, r["path"], takeover=_takeover(cfg, r))
                    row.update(
                        files=outcome.files,
                        dirs=outcome.dirs,
                        links=outcome.links,
                        takeovers=outcome.takeover_count,
                        takeoverPaths=outcome.takeovers,
                        errors=outcome.errors,
                        errorCount=outcome.error_count,
                    )
                    row["status"] = "failed" if outcome.error_count else "deleted"
                results.append(row)
        finally:
            backend.close()

        failed = [r for r in results if r["status"] == "failed"]
        details["folders"] = [
            {
                "path": r["path"],
                "status": r["status"],
                "files": r["files"],
                "dirs": r["dirs"],
                "links": r["links"],
                "takeovers": r["takeovers"],
                "takeoverPaths": r["takeoverPaths"][:5],
                "errors": r["errorCount"],
            }
            for r in results
        ]
        if failed:
            details["error"] = f"{len(failed)} Ordner nicht vollständig gelöscht - AD-Konto bleibt bestehen"
            _remember_deleted_folders(sam, entry.dn, results, guid)
            if mail:
                mail(name, sam, results, False, None)
            return {
                "status": "partial",
                "accountDeleted": False,
                "name": name,
                "sam": sam,
                "results": results,
                "message": "Nicht alle Ordner konnten gelöscht werden. Das AD-Konto wurde NICHT gelöscht. "
                "Ursachen beheben und die Simulation wiederholen.",
            }

        with ad_session(user) as conn:
            try:
                deleted = conn.delete(entry.dn)
                if not deleted and (conn.result or {}).get("result") == 66:
                    # notAllowedOnNonLeaf: the account has child objects (e.g. Exchange ActiveSync devices) -
                    # with the tree delete control they are removed together with the account
                    deleted = conn.delete(entry.dn, controls=[(TREE_DELETE_OID, True, None)])
                ensure(conn, deleted, "AD-Konto löschen")
            except HTTPException as e:
                details["error"] = f"Ordner gelöscht, aber AD-Konto nicht: {e.detail}"
                _remember_deleted_folders(sam, entry.dn, results, guid)
                if mail:
                    mail(name, sam, results, False, e.detail)
                raise AdError(f"Die Ordner wurden gelöscht, das AD-Konto aber nicht: {e.detail}") from e
        ok = True
        _forget_offboarding(sam, entry.dn, guid)
        if mail:
            mail(name, sam, results, True, None)
        return {
            "status": "success",
            "accountDeleted": True,
            "name": name,
            "sam": sam,
            "results": results,
            # only folders that really were deleted (a folder that vanished since the simulation is "missing")
            "message": f"Konto {sam} und {sum(1 for r in results if r['status'] == 'deleted')} Ordner wurden gelöscht."
            if results
            else f"Konto {sam} wurde gelöscht.",
        }
    except HTTPException as e:
        details.setdefault("error", str(e.detail))
        raise
    except Exception as e:
        details.setdefault("error", str(e))
        raise
    finally:
        with _running_lock:
            _running.discard(lock_key)
        audit(actor_name(user), "deletion-execute", plan["dn"], ok=ok, **details)


@router.post("/api/deletion/execute")
def execute_deletion(data: DeletionExecuteModel, user: dict = Depends(get_current_user)):
    require_admin(user, ADMIN_MSG)
    cfg = load_deletion_config()
    _require_enabled(cfg)
    plan = get_plan(user, data.planId, data.userDn)
    if data.confirmSam.strip().lower() != plan["sam"].lower():
        raise HTTPException(status_code=400, detail="Die Bestätigung stimmt nicht mit dem Benutzernamen überein.")
    verify_admin_password(user, data.password)  # only after this is the single-use plan consumed
    consume_plan(data.planId)
    with _running_lock:
        if plan["dn"].lower() in _running:
            raise HTTPException(status_code=409, detail="Für dieses Konto läuft bereits ein Löschvorgang.")
    # Runs on the server as a job (like the batch deletion): closing the page or a proxy timeout does not matter,
    # the page finds the job again (GET /api/deletion/jobs) and the mail is sent in any case
    job = _new_job(user, "single", [plan])
    _start_job(run_single_job, job["id"], user, cfg, plan, data.planId)
    return {"status": "started", "jobId": job["id"], "kind": "single", "total": 1}


class _SendNow:
    """Stands in for BackgroundTasks in a job: the request is long over, so a mail is sent right away."""

    @staticmethod
    def add_task(func, *args, **kwargs):
        func(*args, **kwargs)


def run_single_job(job_id, user, cfg, plan, plan_id):
    """One account in the background. The plan is single use - every outcome requires a new simulation."""
    job = _jobs[job_id]
    entry = job["items"][0]
    entry["status"] = "running"
    job["current"] = plan["sam"]
    _persist_item(job_id, 0, status="running")
    token = _current_item.set((job_id, 0))

    mails = []  # sent only when the job is finished: a slow mail server must not keep it (and the account) running

    def mail(name, sam, results, account_deleted, ad_error):
        mails.append((name, sam, results, account_deleted, ad_error))

    try:
        result = run_deletion(user, cfg, plan, mail, on_locked=lambda: drop_plan(plan_id))
        entry.update(
            status=result["status"],
            message=result["message"],
            results=result["results"],
            accountDeleted=result["accountDeleted"],
        )
    except HTTPException as e:  # also AdError (subclass): e.g. folders deleted, AD account not
        entry.update(status="error", message=str(e.detail), code=e.status_code)
    except Exception as e:
        log.exception("Loeschauftrag: Fehler bei %s", plan["sam"])
        entry.update(status="error", message=f"Unerwarteter Fehler: {e}")
    finally:
        _current_item.reset(token)
        drop_plan(plan_id)
        job["done"] = 1
        job["current"] = ""
        job["finished"] = True
        job["finishedAt"] = time.time()
        _persist_done(job_id)
    for args in mails:
        try:
            _queue_mail(_SendNow, user, *args)
        except Exception:
            log.exception("Loeschauftrag: Mail zu %s nicht gesendet", plan["sam"])


# ---------------------------------------------------------------------------
# Batch deletion as a background job
# ---------------------------------------------------------------------------
def _batch_mail(user, job):
    """One summary per run instead of one mail per account."""
    items = job["items"]
    deleted = [i for i in items if i["status"] == "success"]
    problem = [i for i in items if i["status"] != "success"]
    title = "Sammellöschung abgeschlossen" if not problem else "Sammellöschung mit Problemen"
    intro = f"{len(deleted)} von {len(items)} Konten wurden gelöscht."
    rows = [("Gelöscht:", f"{len(deleted)} von {len(items)}", "good" if not problem else "bold")]
    for i in items:
        folders = sum(1 for r in i.get("results", []) if r["status"] in ("deleted", "failed"))
        files = sum(r["files"] for r in i.get("results", []))
        if i["status"] == "success":
            text, style = f"gelöscht ({folders} Ordner, {files} Dateien)", "good"
        elif i["status"] == "partial":
            text, style = "Ordner unvollständig gelöscht, Konto besteht weiter", "bad"
        else:
            text, style = f"nicht gelöscht: {i['message']}", "bad"
        rows.append((f"{i['sam']}:", text, style))
    body_text, body_html = render_mail(user["username"], title, "#e11d48" if not problem else "#d97706", intro, rows)
    return f"SAMONBOARDING - {title} ({len(deleted)}/{len(items)})", body_text, body_html


def run_batch_job(job_id, user, cfg, items):
    """Process the accounts one after another. Each account goes through the same flow as a single deletion."""
    job = _jobs[job_id]
    try:
        for index, plan in enumerate(items):
            entry = job["items"][index]
            entry["status"] = "running"
            job["current"] = plan["sam"]
            _persist_item(job_id, index, status="running")
            token = _current_item.set((job_id, index))
            try:
                result = run_deletion(user, cfg, plan)
                entry.update(status=result["status"], message=result["message"], results=result["results"])
            except HTTPException as e:  # also AdError (subclass)
                entry.update(status="error", message=str(e.detail))
            except Exception as e:  # one account must not block the rest
                log.exception("Sammellöschung: Fehler bei %s", plan["sam"])
                entry.update(status="error", message=f"Unerwarteter Fehler: {e}")
            finally:
                _current_item.reset(token)
            # finished (whatever the outcome): no longer "deleting" if the program stops later in the batch
            _persist_item(job_id, index, status=entry["status"], message=entry["message"], deleting=False)
            job["done"] = index + 1
    finally:
        job["current"] = ""
        job["finished"] = True
        job["finishedAt"] = time.time()
        _persist_done(job_id)
        counts = {k: sum(1 for i in job["items"] if i["status"] == k) for k in ("success", "partial", "error")}
        audit(
            actor_name(user),
            "deletion-batch",
            f"{len(items)} Konten",
            success=counts["success"],
            partial=counts["partial"],
            error=counts["error"],
            accounts=[i["sam"] for i in items],
        )
        if _notify_enabled(user):
            subject, text, html = _batch_mail(user, job)
            send_notification_email(user["email"], subject, text, html)


@router.post("/api/deletion/execute-batch")
def execute_deletion_batch(data: DeletionBatchExecuteModel, user: dict = Depends(get_current_user)):
    require_admin(user, ADMIN_MSG)
    cfg = load_deletion_config()
    _require_enabled(cfg)
    plan = take_batch_plan(user, data.planId)
    if data.confirmCount != len(plan["items"]):
        raise HTTPException(
            status_code=400,
            detail=f"Die eingegebene Anzahl stimmt nicht. Es würden {len(plan['items'])} Konten gelöscht.",
        )
    verify_admin_password(user, data.password)
    consume_plan(data.planId, _batch_plans)

    job = _new_job(user, "batch", plan["items"])
    _start_job(run_batch_job, job["id"], user, cfg, plan["items"])
    return {"status": "started", "jobId": job["id"], "kind": "batch", "total": job["total"]}


def _owner(user):
    """Jobs belong to the administrator (not to the browser session): after signing in again - e.g. the browser was
    closed - the page finds the job again."""
    return str((user or {}).get("username") or "").strip().lower()


def _new_job(user, kind, items):
    now = time.time()
    job = {
        "id": secrets.token_urlsafe(16),
        "owner": _owner(user),
        "kind": kind,
        "total": len(items),
        "done": 0,
        "current": "",
        "finished": False,
        "startedAt": now,
        "finishedAt": None,
        "items": [
            {
                "dn": i["dn"],
                "sam": i["sam"],
                "name": i.get("name") or i["sam"],
                "status": "pending",
                "message": "",
                "results": [],
            }
            for i in items
        ],  # fmt: skip
    }
    with _jobs_lock:
        _prune_jobs(now)
        _jobs[job["id"]] = job
    _persist_new(job, items)
    return job


def _prune_jobs(now=None):
    """Remove jobs finished more than JOB_KEEP_SECONDS ago (call with _jobs_lock held). Running jobs stay; an
    interrupted job stays until its owner hides it (at most INTERRUPTED_KEEP_SECONDS)."""
    now = time.time() if now is None else now
    for key, v in list(_jobs.items()):
        keep = INTERRUPTED_KEEP_SECONDS if v.get("interrupted") else JOB_KEEP_SECONDS
        if v["finished"] and now - (v["finishedAt"] or now) > keep:
            del _jobs[key]


# ---------------------------------------------------------------------------
# Running jobs on disk (data/loeschauftraege.json, code logic 2026-12): the jobs themselves live in memory, so a
# restart or stop during a deletion would leave no trace. The file holds only the running jobs (account, planned
# folders, whether deleting has begun); a finished job is removed again. At the next start, recover_interrupted_jobs()
# marks what is left as interrupted: an audit entry, a note on the restore entry and a notice for the owner.
# ---------------------------------------------------------------------------
INTERRUPTED_KEEP_SECONDS = 14 * 86400
INTERRUPTED_MSG = "Unterbrochen (das Programm wurde während des Löschens beendet) – bitte die Simulation wiederholen."
_job_file_lock = threading.RLock()
_current_item: contextvars.ContextVar = contextvars.ContextVar("deletion_job_item", default=None)


def _update_job_file(change):
    """Read the job list, let change(jobs) return the new list, write it back (an empty list removes the file).
    Never raises: the deletion must not fail because of this file - the audit entries stay the record."""
    path = config.DELETION_JOBS_FILE
    with _job_file_lock:
        try:
            data = load_json(path, {"jobs": []})
            jobs = data.get("jobs") if isinstance(data, dict) else None
            jobs = change([j for j in jobs if isinstance(j, dict)] if isinstance(jobs, list) else [])
            if jobs:
                save_json(path, {"jobs": jobs}, invalidate=False)
            elif os.path.exists(path):
                os.remove(path)
        except Exception as e:
            log.warning("Loeschauftraege-Datei nicht aktualisiert: %s", e)


def _persist_new(job, plans):
    record = {
        "id": job["id"],
        "owner": job["owner"],
        "kind": job["kind"],
        "startedAt": job["startedAt"],
        "state": "running",
        "items": [
            {
                "dn": p["dn"],
                "sam": p["sam"],
                "name": p.get("name") or p["sam"],
                "status": "pending",
                "deleting": False,
                "guid": "",
                "paths": list(p.get("paths") or []),
            }
            for p in plans
        ],
    }
    _update_job_file(lambda jobs: [*jobs, record])


def _persist_item(job_id, index, **fields):
    def change(jobs):
        for j in jobs:
            items = j.get("items")
            if j.get("id") == job_id and isinstance(items, list) and index < len(items):
                items[index].update(fields)
        return jobs

    _update_job_file(change)


def _persist_done(job_id):
    _update_job_file(lambda jobs: [j for j in jobs if j.get("id") != job_id])


def _note_deleting(guid, paths):
    """Called by run_deletion right before the first removal: the job item is now 'deleting'."""
    current = _current_item.get()
    if current:
        _persist_item(current[0], current[1], deleting=True, guid=guid or "", paths=list(paths))


def recover_interrupted_jobs(now=None):
    """At startup: jobs still marked as running were interrupted by a restart or stop. Write an audit entry, note on
    the restore entries that folders were possibly deleted, and keep the job for its owner (deletion page) until it is
    hidden. Returns the count of interrupted jobs found now."""
    now = time.time() if now is None else now
    found = []

    def change(jobs):
        kept = []
        for j in jobs:
            if j.get("state") == "interrupted":
                if now - float(j.get("interruptedAt") or 0) <= INTERRUPTED_KEEP_SECONDS:
                    kept.append(j)
                continue
            j["state"], j["interruptedAt"] = "interrupted", now
            for item in j.get("items") or []:
                if isinstance(item, dict) and item.get("status") in ("pending", "running"):
                    item["interruptedWhileDeleting"] = bool(item.get("deleting"))
                    item["status"], item["message"] = "interrupted", INTERRUPTED_MSG
            found.append(j)
            kept.append(j)
        return kept

    _update_job_file(change)
    for j in found:
        items = [i for i in j.get("items") or [] if isinstance(i, dict)]
        hit = [i for i in items if i.get("interruptedWhileDeleting")]
        for item in hit:
            try:
                offboard_store.mark_folders_deleted(
                    sam=item.get("sam", ""),
                    dn=item.get("dn", ""),
                    paths=item.get("paths") or [],
                    user_guid=item.get("guid", ""),
                    interrupted=True,
                )
            except Exception as e:
                log.warning("Offboarding-Eintrag fuer %s nicht markiert: %s", item.get("dn"), e)
        audit(
            j.get("owner") or "-",
            "deletion-interrupted",
            items[0].get("dn", "") if len(items) == 1 else f"{len(items)} Konten",
            ok=False,
            accounts=[i.get("sam") for i in items if i.get("status") == "interrupted"],
            deleting=[i.get("sam") for i in hit],
            paths=[p for i in hit for p in i.get("paths") or []],
        )
        log.warning("Loeschauftrag %s wurde unterbrochen (Neustart waehrend des Loeschens)", j.get("id"))
    _load_interrupted()
    return len(found)


def _load_interrupted():
    """Show the interrupted jobs on the deletion page of their owner (as finished jobs)."""
    with _job_file_lock:
        data = load_json(config.DELETION_JOBS_FILE, {"jobs": []})
    jobs = data.get("jobs") if isinstance(data, dict) else None
    with _jobs_lock:
        for j in jobs if isinstance(jobs, list) else []:
            if not isinstance(j, dict) or j.get("state") != "interrupted" or not j.get("id"):
                continue
            items = [i for i in j.get("items") or [] if isinstance(i, dict)]
            _jobs[j["id"]] = {
                "id": j["id"],
                "owner": str(j.get("owner") or ""),
                "kind": j.get("kind") if j.get("kind") in ("single", "batch") else "batch",
                "total": len(items),
                "done": len(items),
                "current": "",
                "finished": True,
                "interrupted": True,
                "startedAt": float(j.get("startedAt") or 0),
                "finishedAt": float(j.get("interruptedAt") or time.time()),
                "items": [
                    {
                        "dn": i.get("dn", ""),
                        "sam": i.get("sam", ""),
                        "name": i.get("name") or i.get("sam", ""),
                        "status": i.get("status") or "interrupted",
                        "message": i.get("message") or "",
                        "results": [],
                    }
                    for i in items
                ],
            }


def _start_job(target, *args):
    """Own thread, not a background task of the request: it must not depend on the browser or the connection.
    The context (language of the mails) is taken along."""
    ctx = contextvars.copy_context()
    threading.Thread(target=ctx.run, args=(target, *args), daemon=True, name="samonboarding-delete").start()


def _public(job):
    return {k: v for k, v in job.items() if k != "owner"}


def _own_job(job_id, user):
    with _jobs_lock:
        _prune_jobs()
        job = _jobs.get(job_id)
    if not job or job["owner"] != _owner(user):
        raise HTTPException(status_code=404, detail="Auftrag nicht gefunden.")
    return job


@router.get("/api/deletion/job/{job_id}")
def get_deletion_job(job_id: str, user: dict = Depends(get_current_user)):
    require_admin(user, ADMIN_MSG)
    return _public(_own_job(job_id, user))


@router.get("/api/deletion/jobs")
def list_deletion_jobs(user: dict = Depends(get_current_user)):
    """The administrator's running and recently finished deletions (newest first) - for the page after reloading."""
    require_admin(user, ADMIN_MSG)
    with _jobs_lock:
        _prune_jobs()
        jobs = [j for j in _jobs.values() if j["owner"] == _owner(user)]
    jobs.sort(key=lambda j: j["startedAt"], reverse=True)
    return {"status": "success", "jobs": [_public(j) for j in jobs]}


@router.post("/api/deletion/job/{job_id}/dismiss")
def dismiss_deletion_job(job_id: str, user: dict = Depends(get_current_user)):
    """Hide a finished job's result: it is removed from memory together with the administrator's older finished
    jobs, so that hiding the newest does not bring back the one before (every deletion stays in the reports)."""
    require_admin(user, ADMIN_MSG)
    job = _own_job(job_id, user)
    if not job["finished"]:
        raise HTTPException(status_code=409, detail="Der Löschauftrag läuft noch.")
    with _jobs_lock:
        gone = [
            k
            for k, v in _jobs.items()
            if v["owner"] == job["owner"] and v["finished"] and v["startedAt"] <= job["startedAt"]
        ]
        for key in gone:
            del _jobs[key]
    _update_job_file(lambda jobs: [j for j in jobs if j.get("id") not in gone])  # interrupted jobs on disk
    return {"status": "success"}

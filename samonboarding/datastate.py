# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Data state: backup before a version change, migrations and protection against an older program version.

data/datenstand.json records which program version last used the data and which data state
(format of the files and databases) it has:  {"datenstand": 1, "version": "2.0.0", "seit": "..."}

At startup (before the server):
  - new installation (data/ empty): record the data state, nothing else
  - different program version than last time: first back up data/ to data/backups/vor-<version>-<timestamp>.tar.gz,
    then run the migrations up to the current data state
  - data from a NEWER version (higher data state): abort startup with a message saying which backup to
    restore - instead of carrying on with follow-up errors
Security updates (<version>-s<counter>) are the same program: VERSION stays the same, so no backup.
"""

import datetime as dt
import json
import logging
import os
import re
import tarfile
from pathlib import Path

from .config import DATA_DIR, VERSION

log = logging.getLogger(__name__)

DATA_STATE = 1  # current data state; increase on a format change and register a migration
# Migrations: {n: function(data_dir)} brings the data from state n-1 to state n
MIGRATIONS = {}
STATE_NAME = "datenstand.json"
BACKUP_DIR_NAME = "backups"
KEEP_BACKUPS = 10
PENDING_NAME = ".wechsel-laeuft"  # version change started (backup created), migrations not yet finished
_BACKUP_RE = re.compile(r"^vor-(.+)-(\d{8}-\d{6})\.tar\.gz$")


class DataRefused(Exception):
    """The data must not be used by this program version as it is - abort startup (message in German for the log)."""


class DataTooNew(DataRefused):
    """The data comes from a newer program version - abort startup."""


class DataStateUnreadable(DataRefused):
    """datenstand.json exists but is empty or unreadable - the protection against newer data cannot work."""


class SwitchUnfinished(DataRefused):
    """A switch to another version was started but not finished (half-migrated data)."""


def _version_key(text):
    parts = re.findall(r"\d+", str(text).split("-s")[0])[:3]
    return tuple(int(p) for p in parts) if parts else (0,)


def read_state(data_dir=DATA_DIR):
    path = Path(data_dir) / STATE_NAME
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(state, dict) or not isinstance(state.get("datenstand"), int):
        return None
    return state


def write_state(data_dir, version, data_state, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    path = Path(data_dir) / STATE_NAME
    tmp = path.with_suffix(".tmp")
    text = json.dumps({"datenstand": data_state, "version": version, "seit": now.isoformat(timespec="seconds")})
    # on disk before the rename, and the rename itself on disk afterwards: after a power cut the file is either the
    # old or the new one - never empty (an empty file stops the start, see prepare)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def _fsync_dir(folder):
    try:
        fd = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass  # not every file system can sync a folder
    finally:
        os.close(fd)


def _has_data(data_dir):
    """Is there existing data (including from a version before 2.0 that had no data state yet)?"""
    skip = {BACKUP_DIR_NAME, ".schreibtest", PENDING_NAME}
    return any(p.name not in skip for p in Path(data_dir).iterdir())


def _release_key(version):
    """'2.12.0-s1' -> (2, 12, 0, 1); unknown parts count as 0."""
    main, _, sec = str(version).partition("-s")
    parts = [int(p) if p.isdigit() else 0 for p in main.split(".")[:3]]
    return (*parts, *[0] * (3 - len(parts)), int(sec) if sec.isdigit() else 0)


def backup(data_dir, version, now=None, keep=KEEP_BACKUPS):
    """Back up data/ (except the backups themselves) to data/backups/vor-<version>-<time>.tar.gz; prune old ones."""
    now = now or dt.datetime.now()
    data_dir = Path(data_dir)
    target_dir = data_dir / BACKUP_DIR_NAME
    target_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(target_dir, 0o700)
    name = f"vor-{version}-{now.strftime('%Y%m%d-%H%M%S')}.tar.gz"
    target = target_dir / name
    tmp = target_dir / (name + ".tmp")
    # Code audit 2026-12: a half-written copy (disk full ...) holds the same data as a backup (SMTP password, reports)
    # but no retention ever removed it - remove it on failure, and leftovers of earlier attempts as well
    for stale in target_dir.glob("vor-*.tar.gz.tmp"):
        if stale.is_file() and not stale.is_symlink():
            stale.unlink()
    try:
        with tarfile.open(tmp, "w:gz") as tar:
            for item in sorted(data_dir.iterdir()):
                if item.name in (BACKUP_DIR_NAME, ".schreibtest", PENDING_NAME):
                    continue
                tar.add(item, arcname=item.name)
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    backups = sorted((p for p in target_dir.iterdir() if _BACKUP_RE.match(p.name)), key=lambda p: p.name[-22:])
    for old in backups[:-keep] if keep > 0 else []:
        old.unlink()
    return target


def _newest_backup(data_dir):
    folder = Path(data_dir) / BACKUP_DIR_NAME
    if not folder.is_dir():
        return None
    return max((p for p in folder.iterdir() if _BACKUP_RE.match(p.name)), key=lambda p: p.name[-22:], default=None)


def find_backup(data_dir, version):
    """Newest backup created when switching to <version> (the data state before it)."""
    folder = Path(data_dir) / BACKUP_DIR_NAME
    if not folder.is_dir():
        return None
    matches = [p for p in folder.iterdir() if (m := _BACKUP_RE.match(p.name)) and m.group(1) == version]
    return max(matches, key=lambda p: p.name[-22:], default=None)


def prepare(data_dir=DATA_DIR, version=VERSION, data_state=DATA_STATE, migrations=None, now=None):
    """Call at startup. Returns a short description; raises DataTooNew for data from a newer version."""
    migrations = MIGRATIONS if migrations is None else migrations
    data_dir = Path(data_dir)
    state = read_state(data_dir)
    state_file = data_dir / STATE_NAME
    if state is None and (state_file.exists() or state_file.is_symlink()):
        # Only a MISSING file means "data from before 2.0". An empty or broken one (power cut, disk full, edited by
        # hand) must not be overwritten: the data may come from a newer version - the protection would be skipped.
        newest = _newest_backup(data_dir)
        restore = (
            f"sh update.sh --restore data/{BACKUP_DIR_NAME}/{newest.name}"
            if newest
            else f"sh update.sh --restore data/{BACKUP_DIR_NAME}/<Sicherung>"
        )
        raise DataStateUnreadable(
            f"data/{STATE_NAME} ist leer oder nicht lesbar. Diese Version {version} startet deshalb nicht: ohne den "
            "Datenstand ist nicht zu erkennen, ob die Daten von einer neueren Version stammen, und sie würden "
            f"überschrieben. Entweder eine Sicherung zurückspielen ({restore}) oder - nur wenn sicher ist, dass die "
            f"Daten zu dieser Version passen - die Datei data/{STATE_NAME} löschen; sie wird beim nächsten Start neu "
            "angelegt (vorher wird data/ gesichert)."
        )
    # A switch to ANOTHER version was started and not finished (migration crashed): the data may be half-migrated.
    # Neither back it up as a clean state nor run on it.
    pending = data_dir / PENDING_NAME
    try:
        pending_version = pending.read_text(encoding="utf-8").strip() or "?"  # empty: started, version unknown
    except FileNotFoundError:
        pending_version = ""
    except (OSError, ValueError):
        pending_version = "?"
    # A NEWER version may finish the switch (e.g. a hotfix for the migration that crashed): it runs the same
    # migrations from the stored data state and keeps the backup made before the crashed switch.
    newer = pending_version not in ("", "?") and _release_key(version) > _release_key(pending_version)
    if pending_version and pending_version != version and not newer:
        found = find_backup(data_dir, pending_version)
        where = f"data/{BACKUP_DIR_NAME}"
        restore = (
            f"die Sicherung von vor dem Wechsel zurückspielen: sh update.sh --restore {where}/{found.name}"
            if found
            else f"eine Sicherung aus {where} von vor dem Wechsel zurückspielen (sh update.sh --restore)"
        )
        log.critical(
            "Der Wechsel auf Version %s wurde nicht abgeschlossen (Migration abgebrochen) - die Daten sind womöglich "
            "nur zum Teil umgestellt. Version %s startet deshalb nicht.",
            pending_version,
            version,
        )
        raise SwitchUnfinished(
            f"Der Wechsel auf Version {pending_version} wurde nicht abgeschlossen (data/{PENDING_NAME} ist noch da), "
            f"die Daten sind womöglich nur zum Teil umgestellt. Diese Version {version} startet deshalb nicht. "
            f"Entweder wieder {pending_version} verwenden (SAMONBOARDING_VERSION in der .env), damit der Wechsel "
            f"abgeschlossen wird, oder {restore}. Nur wenn sicher ist, dass die Daten in Ordnung sind: "
            f"data/{PENDING_NAME} löschen."
        )
    if state is None:
        if not _has_data(data_dir):
            write_state(data_dir, version, data_state, now)
            return "neue Installation"
        state = {"datenstand": 1, "version": "vor 2.0"}  # data from a version without data state (up to 1.48)
    stored, stored_version = state["datenstand"], str(state.get("version") or "?")
    if stored > data_state:
        found = find_backup(data_dir, stored_version)
        restore = (
            f"die Sicherung zurückspielen, die beim Umstieg auf {stored_version} angelegt wurde: "
            f"data/{BACKUP_DIR_NAME}/{found.name} (sh update.sh --restore data/{BACKUP_DIR_NAME}/{found.name})"
            if found
            else f"eine Sicherung aus data/{BACKUP_DIR_NAME} von vor {stored_version} zurückspielen"
        )
        raise DataTooNew(
            f"Die Daten stammen von SAMONBOARDING {stored_version} (Datenstand {stored}). Diese Version {version} "
            f"kennt nur Datenstand {data_state} und startet deshalb nicht, um nichts zu beschädigen. Entweder wieder "
            f"{stored_version} oder neuer verwenden (SAMONBOARDING_VERSION in der .env) oder {restore}."
        )
    if stored_version == version and stored == data_state:
        # finished (only the marker was left, e.g. a crash right after the last step)
        pending.unlink(missing_ok=True)
        return "unverändert"
    # If a switch to this version was started but never finished (migration crashed, restart loop), keep the
    # backup from back then: otherwise half-migrated data would be backed up and, after KEEP_BACKUPS restarts,
    # the clean backup would be pruned
    found = find_backup(data_dir, pending_version) if pending_version == version or newer else None
    if found:
        saved = found
        log.warning("Wechsel auf %s war nicht abgeschlossen - es bleibt bei der Sicherung %s", version, saved.name)
    else:
        saved = backup(data_dir, version, now)
        pending.write_text(version + "\n", encoding="utf-8")
        os.chmod(pending, 0o600)
        log.info("Versionswechsel %s -> %s: Daten gesichert nach %s", stored_version, version, saved)
    for step in range(stored + 1, data_state + 1):
        migrations[step](data_dir)
        write_state(data_dir, version, step, now)
        log.info("Daten auf Datenstand %s gebracht", step)
    write_state(data_dir, version, data_state, now)
    pending.unlink(missing_ok=True)
    if _version_key(version) < _version_key(stored_version):
        log.warning(
            "Aeltere Programmversion %s auf Daten von %s (gleicher Datenstand) gestartet", version, stored_version
        )
    return f"{stored_version} -> {version}, gesichert: {saved.name}"


# ---------------------------------------------------------------------------------------------------------------------
# Revision of docker-compose.yml: the file sets SAMONBOARDING_COMPOSE. If it is older than required here, the UI
# shows administrators a notice (defaults live in the program, the file changes only rarely).
# ---------------------------------------------------------------------------------------------------------------------
COMPOSE_REQUIRED = 2


def compose_notice(env=None):
    """None if docker-compose.yml is up to date; otherwise {"have": n, "need": m}."""
    env = os.environ if env is None else env
    raw = str(env.get("SAMONBOARDING_COMPOSE", "")).strip()
    have = int(raw) if raw.isdigit() else 0
    if have >= COMPOSE_REQUIRED:
        return None
    return {"have": have, "need": COMPOSE_REQUIRED}

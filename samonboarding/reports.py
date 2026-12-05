# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Reports in SQLite (data/reports.db): changes (audit) and log (program messages).

  audit   who did what and when (without passwords)       -> AUDIT_RETENTION_DAYS (default 365)
  applog  program messages from level INFO upwards        -> LOG_RETENTION_DAYS   (default 90)

Deleted entries are overwritten in the file (PRAGMA secure_delete) so they cannot be recovered.
"""

import json
import logging
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config
from .storage import restrict, set_aside_corrupt_sqlite

log = logging.getLogger(__name__)
_lock = threading.RLock()
_state = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    ts_utc   TEXT NOT NULL,
    actor    TEXT NOT NULL DEFAULT '',
    action   TEXT NOT NULL DEFAULT '',
    target   TEXT NOT NULL DEFAULT '',
    ok       INTEGER NOT NULL DEFAULT 1,
    details  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts_utc);
CREATE TABLE IF NOT EXISTS applog (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    ts_utc   TEXT NOT NULL,
    level    TEXT NOT NULL,
    source   TEXT NOT NULL DEFAULT '',
    message  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS applog_ts ON applog (ts_utc);
"""

TABLES = ("audit", "applog")
LEVELS = ("INFO", "WARNING", "ERROR", "CRITICAL")
MAX_MESSAGE = 4000


@contextmanager
def _db():
    with _lock:
        outer_busy = getattr(_state, "busy", False)
        _state.busy = True  # do not write messages raised during a database access back into the database
        conn = sqlite3.connect(config.REPORTS_DB_FILE, timeout=10)
        restrict(config.REPORTS_DB_FILE)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA secure_delete = ON")
            conn.executescript(SCHEMA)
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
            _state.busy = outer_busy


def check_databases():
    """At startup: a damaged reports.db or offboarding.db ("file is not a database") made every audit entry fail
    silently and the reports page answer with an error. The damaged file is set aside as <name>.corrupt-<time> and a
    new, empty one is created. Returns [(file, set aside as), ...]; the caller logs them (after the log handler is
    attached, so the message also lands in the new database)."""
    from . import offboard_store  # late: offboard_store is not needed for the rest of this module

    out = []
    for path, create in ((config.REPORTS_DB_FILE, _create), (config.OFFBOARD_DB_FILE, offboard_store.create)):
        moved = set_aside_corrupt_sqlite(path)
        if moved:
            create()
            out.append((path, moved))
    return out


def _create():
    with _db():
        pass


def _stamp(ts=None):
    """(Local time with time zone for display, UTC for retention periods and sorting)."""
    ts = ts or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone().isoformat(timespec="seconds"), ts.astimezone(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------
MAX_FIELD = 2048  # code audit 2026-12: actor/action/target are names and DNs - never megabytes


def write_audit(actor, action, target="", ok=True, details=None, ts=None):
    local, utc = _stamp(ts)
    with _db() as conn:
        conn.execute(
            "INSERT INTO audit (ts, ts_utc, actor, action, target, ok, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                local,
                utc,
                str(actor or "")[:MAX_FIELD],
                str(action or "")[:MAX_FIELD],
                str(target or "")[:MAX_FIELD],
                1 if ok else 0,
                json.dumps(details or {}, ensure_ascii=False, default=str),
            ),
        )


def _shorten(message):
    """Shorten long messages (tracebacks); start and end are kept, since the actual cause is at the end."""
    message = str(message)
    if len(message) <= MAX_MESSAGE:
        return message
    head = MAX_MESSAGE // 4
    return message[:head] + "\n[...]\n" + message[-(MAX_MESSAGE - head - 7) :]


def write_log(level, source, message, ts=None):
    local, utc = _stamp(ts)
    with _db() as conn:
        conn.execute(
            "INSERT INTO applog (ts, ts_utc, level, source, message) VALUES (?, ?, ?, ?, ?)",
            (local, utc, level, source, _shorten(message)),
        )


class DbLogHandler(logging.Handler):
    """Writes program messages (INFO and above) to the applog table. Errors here never end up in an endless loop."""

    def __init__(self, level=logging.INFO):
        super().__init__(level)

    def emit(self, record):
        if getattr(_state, "busy", False):  # during a database access (prevents endless loops)
            return
        _state.busy = True
        try:
            message = record.getMessage()
            if record.exc_info:
                message += "\n" + _FORMATTER.formatException(record.exc_info)
            ts = datetime.fromtimestamp(record.created, timezone.utc)
            write_log(record.levelname, record.name, message, ts=ts)
        except Exception:  # noqa: S110 - logging must never disrupt the program (no logging inside the log handler)
            pass
        finally:
            _state.busy = False


_handler = None
_FORMATTER = logging.Formatter()


def install_log_handler():
    """Attaches the database handler to the root logger (once)."""
    global _handler
    if _handler is None:
        _handler = DbLogHandler()
        logging.getLogger().addHandler(_handler)
        # uvicorn reports unexpected errors (HTTP 500) via its own logger, which does not propagate to the root logger
        logging.getLogger("uvicorn.error").addHandler(DbLogHandler(logging.WARNING))
    return _handler


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------
def _audit_row(r):
    try:
        details = json.loads(r["details"] or "{}")
    except ValueError:
        details = {"raw": r["details"]}
    return {
        "id": r["id"],
        "ts": r["ts"],
        "actor": r["actor"],
        "action": r["action"],
        "target": r["target"],
        "ok": bool(r["ok"]),
        "details": details,
    }


def _log_row(r):
    return {"id": r["id"], "ts": r["ts"], "level": r["level"], "source": r["source"], "message": r["message"]}


def _like(q):
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def query_audit(q="", result="all", before=None, limit=100):
    """Newest first. `before` = id for 'load more'. Returns (entries, next before or None)."""
    where, args = [], []
    if q:
        where.append(
            "(actor LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' "
            "OR details LIKE ? ESCAPE '\\')"
        )
        args += [_like(q)] * 4
    if result in ("ok", "fail"):
        where.append("ok = ?")
        args.append(1 if result == "ok" else 0)
    return _page("audit", where, args, before, limit, _audit_row)


def query_log(q="", level="all", before=None, limit=100):
    where, args = [], []
    if q:
        where.append("(message LIKE ? ESCAPE '\\' OR source LIKE ? ESCAPE '\\')")
        args += [_like(q)] * 2
    if level == "warning":
        where.append("level IN ('WARNING', 'ERROR', 'CRITICAL')")
    elif level == "error":
        where.append("level IN ('ERROR', 'CRITICAL')")
    return _page("applog", where, args, before, limit, _log_row)


def _page(table, where, args, before, limit, convert):
    if table not in TABLES:
        raise ValueError(table)
    limit = max(1, min(int(limit or 100), 500))
    if before:
        where = where + ["id < ?"]
        args = args + [int(before)]
    # Table only from TABLES, conditions only fixed texts with "?" - all values are passed as parameters
    sql = f"SELECT * FROM {table}"  # noqa: S608
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    with _db() as conn:
        rows = conn.execute(sql, args + [limit + 1]).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    return [convert(r) for r in rows], (rows[-1]["id"] if more and rows else None)


def counts():
    with _db() as conn:
        out = {}
        for table in TABLES:
            count = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]  # noqa: S608 - TABLES
            # the oldest by UTC: ts is local time text with its offset, which does not sort across a change of the
            # time zone (summer/winter time, another TZ) - code logic 2026-12
            first = conn.execute(f"SELECT ts FROM {table} ORDER BY ts_utc, id LIMIT 1").fetchone()  # noqa: S608
            out[table] = {"count": count, "oldest": first["ts"] if first else None}
        return out


def _mention_re(sam):
    """The account name as a whole word: 'max' matches 'max', 'MAX@firma.local', '\\\\fs\\home$\\max' and 'max.V6',
    but not 'maximilian' or 'max.mustermann' (a data access report must not contain other people's data)."""
    word = re.escape(sam.strip())
    return re.compile(rf"(?<![A-Za-z0-9._-]){word}(?![A-Za-z0-9_-])(?!\.(?!V\d)[A-Za-z0-9])", re.IGNORECASE)


def _account_dns(rows, sam):
    """DNs under which the account appears in the changes (entries with sam in the details and a DN as target)."""
    key = sam.strip().casefold()
    dns = set()
    for r in rows:
        target = str(r["target"] or "")
        if not target.lower().startswith("cn="):
            continue
        try:
            details = json.loads(r["details"] or "{}")
        except ValueError:
            continue
        if isinstance(details, dict) and str(details.get("sam", "")).casefold() == key:
            dns.add(target.casefold())
    return dns


def _audit_matches(r, word, sam, dns):
    target = str(r["target"] or "")
    if target.casefold() in dns or target.casefold() == sam.casefold():
        return True
    # A DN as target contains the display name, not the account name - do not search in it ('muster' would
    # otherwise match 'CN=Erika Muster', i.e. a different person)
    if not target.lower().startswith("cn=") and word.search(target):
        return True
    return bool(word.search(str(r["actor"] or "")) or word.search(str(r["details"] or "")))


def audit_for_account(sam):
    """All changes concerning an account (data access request under Art. 15 GDPR), oldest first: as actor, as target
    (account name or one of its DNs) or in the details. Compared in Python so that umlauts also match
    case-insensitively (SQLite compares case-insensitively only for ASCII)."""
    with _db() as conn:
        rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    word = _mention_re(sam)
    dns = _account_dns(rows, sam)
    return [_audit_row(r) for r in rows if _audit_matches(r, word, sam, dns)]


def account_dns(sam):
    with _db() as conn:
        return _account_dns(conn.execute("SELECT target, details FROM audit").fetchall(), sam)


def log_for_account(sam, dns=None):
    """Log entries mentioning the account name or one of its DNs (data access report), oldest first."""
    dns = account_dns(sam) if dns is None else dns
    with _db() as conn:
        rows = conn.execute("SELECT * FROM applog ORDER BY id").fetchall()
    word = _mention_re(sam)
    out = []
    for r in rows:
        message = str(r["message"] or "")
        folded = message.casefold()
        if word.search(message) or any(dn in folded for dn in dns):
            out.append(_log_row(r))
    return out


def audit_jsonl():
    """All changes as JSON lines like in the former audit.log (for tests and export)."""
    with _db() as conn:
        rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    lines = []
    for r in rows:
        e = _audit_row(r)
        entry = {"ts": e["ts"], "actor": e["actor"], "action": e["action"], "target": e["target"], "ok": e["ok"]}
        entry.update(e["details"])
        lines.append(json.dumps(entry, ensure_ascii=False, default=str))
    return "\n".join(lines) + ("\n" if lines else "")


# ---------------------------------------------------------------------------
# Deleting
# ---------------------------------------------------------------------------
def delete_older_than(table, cutoff_utc_iso):
    if table not in TABLES:
        raise ValueError(table)
    with _db() as conn:
        return conn.execute(f"DELETE FROM {table} WHERE ts_utc < ?", (cutoff_utc_iso,)).rowcount  # noqa: S608 - TABLES


def delete_all(table):
    if table not in TABLES:
        raise ValueError(table)
    with _db() as conn:
        return conn.execute(f"DELETE FROM {table}").rowcount  # noqa: S608 - TABLES


# ---------------------------------------------------------------------------
# Import of the old audit.log (up to version 1.22)
# ---------------------------------------------------------------------------
def _legacy_files():
    base = config.AUDIT_LOG_FILE
    rotated = [f"{base}.{n}" for n in range(9, 0, -1)]  # oldest first
    return [p for p in [*rotated, base] if os.path.isfile(p)]


IMPORTED_SUFFIX = ".uebernommen"  # renamed BEFORE the insert: a file that cannot be removed is never imported twice


def _import_committed():
    """Was the legacy import written to the database? A marker row is committed in the same transaction as the
    entries - a crash between setting the files aside and the commit leaves no marker (review 2026-12)."""
    with _db() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS legacy_import (done_utc TEXT)")
        return conn.execute("SELECT 1 FROM legacy_import LIMIT 1").fetchone() is not None


def _remove_imported():
    """Files set aside by an earlier import: removed if the import was committed, otherwise put back so that this
    start imports them (never lost, never imported twice)."""
    base = config.AUDIT_LOG_FILE
    committed = None
    for path in [f"{base}.{n}{IMPORTED_SUFFIX}" for n in range(9, 0, -1)] + [base + IMPORTED_SUFFIX]:
        if os.path.isfile(path) and not os.path.islink(path):
            if committed is None:
                committed = _import_committed()
            if not committed:
                original = path[: -len(IMPORTED_SUFFIX)]
                if not os.path.exists(original):
                    os.replace(path, original)
                continue
            try:
                os.remove(path)
            except OSError as e:
                log.warning("Uebernommenes altes Audit-Log %s konnte nicht entfernt werden: %s", path, e)


def import_legacy_audit():
    """Imports audit.log (+ .1 ... ) into the database and removes the files afterwards. Returns the count."""
    _remove_imported()
    files = _legacy_files()
    if not files:
        return 0
    rows = []
    for path in files:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):  # a JSON value that is not an entry (number, text, list): skipped
                    continue
                try:
                    ts = datetime.fromisoformat(str(entry.pop("ts")))
                except (ValueError, KeyError, TypeError):
                    continue
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                actor, action = entry.pop("actor", ""), entry.pop("action", "")
                target, ok = entry.pop("target", ""), entry.pop("ok", True)
                local, utc = ts.isoformat(timespec="seconds"), ts.astimezone(timezone.utc).isoformat(timespec="seconds")
                rows.append((local, utc, actor, action, target, 1 if ok else 0, json.dumps(entry, ensure_ascii=False)))
    # set the files aside first: if removing them fails later, the next start does not import them a second time
    moved = []
    try:
        for path in files:
            os.replace(path, path + IMPORTED_SUFFIX)
            moved.append(path)
    except OSError:
        for path in moved:
            os.replace(path + IMPORTED_SUFFIX, path)
        raise
    try:
        with _db() as conn:
            conn.executemany(
                "INSERT INTO audit (ts, ts_utc, actor, action, target, ok, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            conn.execute("CREATE TABLE IF NOT EXISTS legacy_import (done_utc TEXT)")
            conn.execute("INSERT INTO legacy_import VALUES (?)", (datetime.now(timezone.utc).isoformat(),))
    except Exception:
        for path in moved:  # nothing was written: next start tries again
            os.replace(path + IMPORTED_SUFFIX, path)
        raise
    _remove_imported()
    log.info("Altes Audit-Log uebernommen: %s Eintraege aus %s Datei(en), Dateien entfernt", len(rows), len(files))
    return len(rows)

"""Operations hardening 2026-12: data state on disk, damaged databases, leftovers, legacy import, SMTP mode and the
health check port. Each test fails on the state before these fixes. Only in temporary folders."""

import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import _paths

try:
    import fastapi  # noqa: F401
except ImportError:  # without installed packages: use the scenario stub modules
    sys.path.insert(0, os.path.join(_paths.TESTS, "scenarios", "stubs"))

from samonboarding import config, diagnose, mailer, offboard_store, privacy, reports, storage  # noqa: E402

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


class TempData(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = Path(self.tmp.name)
        self.log_file = str(self.data / "audit.log")
        for name, value in (
            ("DATA_DIR", self.data),
            ("AUDIT_LOG_FILE", self.log_file),
            ("REPORTS_DB_FILE", str(self.data / "reports.db")),
            ("OFFBOARD_DB_FILE", str(self.data / "offboarding.db")),
        ):
            patch = mock.patch.object(config, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self):
        self.tmp.cleanup()


class DamagedDatabaseTests(TempData):
    def test_damaged_databases_are_set_aside_and_replaced(self):
        reports.write_audit("admin", "vorher")
        (self.data / "reports.db").write_bytes(b"kein SQLite " * 500)
        (self.data / "offboarding.db").write_bytes(b"\x00garbage" * 300)
        with self.assertRaises(sqlite3.DatabaseError):  # what every audit() ran into before
            reports.query_audit()
        (self.data / "reports.db-journal").write_bytes(b"journal")
        damaged = reports.check_databases()
        self.assertEqual(sorted(os.path.basename(p) for p, _ in damaged), ["offboarding.db", "reports.db"])
        names = sorted(p.name for p in self.data.iterdir())
        self.assertEqual(len([n for n in names if n.startswith("reports.db.corrupt-")]), 1)
        self.assertEqual(len([n for n in names if n.startswith("offboarding.db.corrupt-")]), 1)
        self.assertNotIn("reports.db-journal", names)  # never applied to the new database
        moved = next(self.data.glob("reports.db.corrupt-*"))
        self.assertEqual(moved.read_bytes()[:12], b"kein SQLite ")  # kept for the administrator
        # the program works again
        reports.write_audit("admin", "nachher")
        self.assertEqual([e["action"] for e in reports.query_audit()[0]], ["nachher"])
        self.assertEqual(offboard_store.list_all(), [])

    def test_healthy_missing_or_locked_databases_are_left_alone(self):
        self.assertEqual(reports.check_databases(), [])  # missing: nothing to do
        reports.write_audit("admin", "da")
        offboard_store.create()
        self.assertEqual(reports.check_databases(), [])
        self.assertEqual([e["action"] for e in reports.query_audit()[0]], ["da"])
        locker = sqlite3.connect(config.REPORTS_DB_FILE)
        self.addCleanup(locker.close)
        locker.execute("PRAGMA locking_mode = EXCLUSIVE")
        locker.execute("BEGIN EXCLUSIVE")
        real_connect = sqlite3.connect
        with mock.patch.object(
            storage.sqlite3, "connect", side_effect=lambda *a, **k: real_connect(*a, uri=True, timeout=0)
        ):
            self.assertIsNone(storage.set_aside_corrupt_sqlite(config.REPORTS_DB_FILE))
        locker.rollback()
        self.assertTrue((self.data / "reports.db").exists())

    def test_startup_checks_before_the_log_handler_and_logs_critical(self):
        main = (Path(_paths.ROOT) / "samonboarding" / "main.py").read_text(encoding="utf-8")
        start = main[main.index("async def _lifespan") :]
        self.assertLess(start.index("reports.check_databases()"), start.index("reports.install_log_handler()"))
        self.assertIn("log.critical(", start[: start.index("_restrict_data_files()")])

    def test_diagnose_hints_for_damaged_files_and_unreadable_databases(self):
        hints = diagnose.hints({"datenordner": {"dateien": [{"name": "reports.db.corrupt-1764936000"}]}})
        self.assertTrue(any("reports.db.corrupt-1764936000" in h and "beiseitegelegt" in h for h in hints), hints)
        hints = diagnose.hints(
            {
                "protokoll": {"fehler": "DatabaseError"},
                "aenderungen": {"fehler": "DatabaseError"},
                "wiederherstellung": {"fehler": "DatabaseError"},
            }
        )
        self.assertEqual(len([h for h in hints if "Die Datenbank reports.db ist nicht lesbar" in h]), 1)
        self.assertEqual(len([h for h in hints if "Die Datenbank offboarding.db ist nicht lesbar" in h]), 1)
        self.assertFalse([h for h in diagnose.hints({}) if "Datenbank" in h or "beiseitegelegt" in h])


class LeftoverRetentionTests(TempData):
    def _file(self, name, days_old):
        path = self.data / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("personenbezogen", encoding="utf-8")
        stamp = (NOW - timedelta(days=days_old)).timestamp()
        os.utime(path, (stamp, stamp))
        return path

    def test_set_aside_and_temporary_files_follow_the_backup_rule(self):
        old = [
            self._file("reports.db.corrupt-1700000000", 400),
            self._file("smtp_config.json.corrupt-1700000000", 400),
            self._file("reports.db-journal.corrupt-1700000000", 400),
            self._file("config.json.tmp", 400),
            self._file("datenstand.tmp", 400),
            self._file("backups/vor-2.0.0-20250101-000000.tar.gz.tmp", 400),
        ]
        young = self._file("offboarding.db.corrupt-1764900000", 10)
        keep = [self._file("config.json", 400), self._file("reports.db", 400), self._file("tmp-notiz.txt", 400)]
        outside = Path(self.tmp.name + "-aussen")
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside)
        (outside / "x.tmp").write_text("x", encoding="utf-8")
        os.symlink(outside / "x.tmp", self.data / "link.tmp")
        self.assertEqual(privacy.purge_leftovers([365, 90, 180], NOW), len(old))
        for path in old:
            self.assertFalse(path.exists(), path.name)
        for path in [young, *keep]:
            self.assertTrue(path.exists(), path.name)
        self.assertTrue((outside / "x.tmp").exists())  # links are never followed
        # a period of 0 (keep indefinitely) keeps them, like the backups
        again = self._file("reports.db.corrupt-1600000000", 4000)
        self.assertEqual(privacy.purge_leftovers([365, 0, 180], NOW), 0)
        self.assertTrue(again.exists())

    def test_run_retention_includes_them(self):
        self._file("templates.json.corrupt-1600000000", 4000)
        with (
            mock.patch.object(config, "AUDIT_RETENTION_DAYS", 365),
            mock.patch.object(config, "LOG_RETENTION_DAYS", 90),
            mock.patch.object(config, "OFFBOARD_RETENTION_DAYS", 180),
        ):
            result = privacy.run_retention(NOW)
        self.assertEqual(result["reste"], 1)
        self.assertFalse((self.data / "templates.json.corrupt-1600000000").exists())


class LegacyImportTests(TempData):
    def _line(self, **extra):
        return json.dumps({"ts": "2026-01-01T10:00:00+00:00", "actor": "admin", "action": "test", **extra}) + "\n"

    def test_json_lines_that_are_not_entries_are_skipped(self):
        with open(self.log_file, "w", encoding="utf-8") as f:
            f.write(self._line(target="a") + "42\n" + '"text"\n' + "[1, 2]\n" + "null\n" + self._line(target="b"))
        self.assertEqual(reports.import_legacy_audit(), 2)
        self.assertEqual(sorted(e["target"] for e in reports.query_audit()[0]), ["a", "b"])
        self.assertFalse(os.path.exists(self.log_file))

    def test_no_duplicates_when_removing_the_file_fails(self):
        with open(self.log_file, "w", encoding="utf-8") as f:
            f.write(self._line(target="einmal"))
        real_remove = os.remove
        with mock.patch.object(reports.os, "remove", side_effect=PermissionError("nur lesen")):
            reports.import_legacy_audit()
        self.assertEqual(reports.import_legacy_audit(), 0)  # next start: not imported again
        self.assertEqual([e["target"] for e in reports.query_audit()[0]], ["einmal"])
        self.assertFalse(os.path.exists(self.log_file + reports.IMPORTED_SUFFIX))  # removed now
        self.assertIs(os.remove, real_remove)

    def test_failed_insert_keeps_the_file_for_the_next_start(self):
        with open(self.log_file, "w", encoding="utf-8") as f:
            f.write(self._line(target="spaeter"))
        with mock.patch.object(reports, "_db", side_effect=sqlite3.DatabaseError("file is not a database")):
            with self.assertRaises(sqlite3.DatabaseError):
                reports.import_legacy_audit()
        self.assertTrue(os.path.exists(self.log_file))
        self.assertEqual(reports.import_legacy_audit(), 1)

    def test_files_set_aside_before_a_crash_are_imported_not_deleted(self):
        # the process died after setting the file aside and before the commit: no marker in the database
        with open(self.log_file + reports.IMPORTED_SUFFIX, "w", encoding="utf-8") as f:
            f.write(self._line(target="gerettet"))
        self.assertEqual(reports.import_legacy_audit(), 1)
        self.assertEqual([e["target"] for e in reports.query_audit()[0]], ["gerettet"])
        self.assertEqual(reports.import_legacy_audit(), 0)
        self.assertFalse(os.path.exists(self.log_file + reports.IMPORTED_SUFFIX))


class SmtpModeTests(unittest.TestCase):
    def _send(self, mode, starttls):
        import smtplib

        server = mock.Mock()
        server.has_extn.return_value = starttls
        cfg = {"host": "h", "port": 25, "tlsMode": mode, "username": "u", "password": "p", "fromEmail": "a@b.c"}
        with mock.patch.object(smtplib, "SMTP", return_value=server):
            try:
                mailer.smtp_send(cfg, "x@y.z", "s", "t")
                error = None
            except smtplib.SMTPException as e:
                error = e
        return server, error

    def test_unknown_mode_is_auto(self):
        for mode in ("starttls", "TLS", "None", "keine", ["Auto"]):
            with self.assertLogs("samonboarding.mailer", logging.WARNING):
                server, error = self._send(mode, starttls=False)
            self.assertIsNotNone(error, mode)  # no STARTTLS offered: nothing in plain text, no password
            server.login.assert_not_called()
            server.send_message.assert_not_called()
            server, error = self._send(mode, starttls=True)
            self.assertIsNone(error, mode)
            server.starttls.assert_called_once()
            self.assertLess(
                [c[0] for c in server.method_calls].index("starttls"),
                [c[0] for c in server.method_calls].index("login"),
            )


@unittest.skipIf(os.name != "posix" or not shutil.which("sh"), "nur unter Linux mit sh")
class HealthcheckPortTests(unittest.TestCase):
    def run_check(self, port_value):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp)
            log = bin_dir / "calls.log"
            for name in ("python", "setpriv"):
                tool = bin_dir / name
                tool.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\n', encoding="utf-8")
                tool.chmod(0o755)
            env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}", HTTPS_PORT=port_value)
            entry = Path(_paths.ROOT) / "docker-entrypoint.sh"
            done = subprocess.run(
                ["sh", str(entry), "healthcheck"], env=env, capture_output=True, text=True, check=False
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            return log.read_text(encoding="utf-8")

    def test_port_with_spaces_or_carriage_return(self):
        # .env saved on Windows ("9443\r") or with a trailing space: the program uses 9443, the check must too
        for value in ("9443\r", "9443 ", " 9443", "\t9443\r\n"):
            self.assertIn("https://localhost:9443/api/public-config", self.run_check(value), repr(value))
        self.assertIn("https://localhost:9500/api/public-config", self.run_check("94 43"))
        self.assertIn("https://localhost:9500/api/public-config", self.run_check("x9443"))


if __name__ == "__main__":
    unittest.main()

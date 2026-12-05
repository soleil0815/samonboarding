"""Review of the 2026-12 suggestions: the stored SMTP password is only reused for the same server, port, encryption
and user name (a switch to "unencrypted" on the same host must not send it in clear text)."""

import os
import sys
import unittest
from unittest import mock

import _paths

try:
    import fastapi  # noqa: F401
except ImportError:  # without installed packages: use the scenario stub modules
    sys.path.insert(0, os.path.join(_paths.TESTS, "scenarios", "stubs"))

from fastapi import HTTPException  # noqa: E402

from samonboarding.routers import settings  # noqa: E402

STORED = {"host": "smtp.firma.local", "port": 587, "tlsMode": "STARTTLS", "username": "it", "password": "geheim"}


class StoredSmtpPasswordTests(unittest.TestCase):
    def _form(self, **changes):
        data = dict(
            enabled=True,
            displayName="IT",
            host="smtp.firma.local",
            port=587,
            username="it",
            password="",
            fromEmail="it@firma.local",
            tlsMode="STARTTLS",
        )
        data.update(changes)
        return mock.Mock(
            **data,
            ccRecipients="",
            notifyOnboarding=False,
            notifyOffboarding=False,
            notifyPwdReset=False,
            notifyDeletion=False,
        )

    def test_same_server_keeps_the_stored_password(self):
        cfg = settings._smtp_from_form(self._form(), dict(STORED))
        self.assertEqual(cfg["password"], "geheim")

    def test_other_port_or_encryption_needs_the_password_again(self):
        for change in ({"port": 25}, {"tlsMode": "Ohne Verschlüsselung"}):
            with self.assertRaises(HTTPException, msg=str(change)) as ctx:
                settings._smtp_from_form(self._form(**change), dict(STORED))
            self.assertEqual(ctx.exception.status_code, 400)


class LinearCheckTests(unittest.TestCase):
    """CodeQL: no regular expression with polynomial run time on user input (sender address, translator)."""

    def test_sender_check_is_fast_and_correct(self):
        import time

        self.assertTrue(settings.valid_sender("it@firma.local"))
        for bad in ("", "kein", "a@b@c", "it@test.local, x@y", "<it@firma.local>", "a b@c"):
            self.assertFalse(settings.valid_sender(bad), bad)
        start = time.monotonic()
        self.assertFalse(settings.valid_sender("!" * 200_000))
        self.assertLess(time.monotonic() - start, 0.5)

    def test_translation_keeps_surrounding_whitespace(self):
        import time

        from samonboarding import i18n

        self.assertEqual(i18n.tr("  Speichern \t", "en"), "  Save \t")
        start = time.monotonic()
        i18n.tr("Speichern" + " " * 100_000 + "x", "en")
        self.assertLess(time.monotonic() - start, 2)


class HomeFolderWarningTests(unittest.TestCase):
    """The browser gets a fixed reason per kind of file-server error, the server's own text goes to the log."""

    def test_fixed_reason(self):
        from samonboarding.fileshare import FsError
        from samonboarding.routers import onboarding

        warnings = []
        with (
            mock.patch.object(onboarding, "make_backend", side_effect=FsError("denied", "STATUS_ACCESS_DENIED at x:1")),
            self.assertLogs("samonboarding", "WARNING"),
        ):
            self.assertEqual(onboarding.create_home({}, "\\\\fs01\\home$\\tim", "S-1-5-21-1", warnings), "failed")
        self.assertEqual(len(warnings), 1)
        self.assertIn("Zugriff verweigert.", warnings[0])
        self.assertNotIn("STATUS_ACCESS_DENIED", warnings[0])


if __name__ == "__main__":
    unittest.main()

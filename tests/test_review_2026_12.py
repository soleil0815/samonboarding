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


if __name__ == "__main__":
    unittest.main()

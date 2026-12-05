"""Usability review 2026-12 with the dummy AD: the test mail uses the values of the form (same checks as saving, the
stored password only for the same server), notifications need a server and a sender, the base-path test uses the
paths of the form, and the error without an administrator address says how to fix it."""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
exec(compile(open(os.path.join(HERE, "harness.py"), encoding="utf-8").read(), "harness.py", "exec"))

import samonboarding.routers.deletion as dele  # noqa: E402
import samonboarding.routers.settings as st  # noqa: E402
from samonboarding.fileshare import FsStat  # noqa: E402

reset()
_, adm, _ = login("admin", "Pass1", ip="10.13.0.1")
adm["email"] = "admin@test.local"
_, op, _ = login("op", "Pass2", ip="10.13.0.2")
SM = M["SmtpConfigModel"]
FORM = dict(enabled=True, displayName="IT", host="mail.test.local", port=587, username="svc", password="Geheim!",
            fromEmail="it@test.local", ccRecipients="", tlsMode="Auto", notifyOffboarding=False, notifyPwdReset=False,
            notifyUserMgmt=False)

# ---- Saving: with notifications on, a server and a valid sender are required
ok, _ = raises(lambda: st.save_smtp_config(SM(**dict(FORM, host=" ")), adm), 400, "SMTP-Server eintragen")
check("notifications on without a server -> 400", ok)
for bad in ("", "kein-absender", "a@b@c", "it@test.local, x@y"):
    ok, _ = raises(lambda bad=bad: st.save_smtp_config(SM(**dict(FORM, fromEmail=bad)), adm), 400, "Absender-Adresse")
    check(f"notifications on with sender {bad!r} -> 400", ok)
st.save_smtp_config(SM(**dict(FORM, enabled=False, host="", fromEmail="")), adm)
check("notifications off: server and sender may be empty", M["load_json"]("data/smtp_config.json", {})["enabled"] is False)
st.save_smtp_config(SM(**FORM), adm)
check("valid settings saved", M["load_json"]("data/smtp_config.json", {})["password"] == "Geheim!")

# ---- Test mail with the values of the form
sent = []
st.smtp_send = lambda cfg, to, subject, text, html=None: sent.append((dict(cfg), to))
r = st.test_smtp(adm, SM(**dict(FORM, password="", displayName="Neu im Formular", tlsMode="STARTTLS")))
check("test mail uses the values of the form", sent and sent[-1][0]["displayName"] == "Neu im Formular" and sent[-1][0]["tlsMode"] == "STARTTLS", sent)
check("empty password field = stored password (same server)", sent[-1][0]["password"] == "Geheim!" and sent[-1][1] == "admin@test.local")
check("test mail message names the recipient", "admin@test.local" in r["message"])
check("the test saves nothing", M["load_json"]("data/smtp_config.json", {})["displayName"] == "IT")
sent.clear()
ok, _ = raises(lambda: st.test_smtp(adm, SM(**dict(FORM, host="evil.example", password="••••••••••••"))), 400, "neu eingeben")
check("other server without a new password -> 400, nothing sent", ok and not sent)
st.test_smtp(adm, SM(**dict(FORM, host="mail2.test.local", password="Anderes!")))
check("other server with the entered password", sent and sent[-1][0]["host"] == "mail2.test.local" and sent[-1][0]["password"] == "Anderes!")
sent.clear()
ok, _ = raises(lambda: st.test_smtp(adm, SM(**dict(FORM, enabled=False, host=""))), 400, "SMTP-Server eintragen")
check("test mail always needs a server (also with notifications off)", ok and not sent)
ok, _ = raises(lambda: st.test_smtp(adm, SM(**dict(FORM, displayName="IT\r\nBcc: x@evil"))), 400, "Zeilenumbr")
check("test mail: same check for line breaks", ok and not sent)
ok, _ = raises(lambda: st.test_smtp(op, SM(**FORM)), 403)
check("test mail for administrators only", ok and not sent)
st.test_smtp(adm)
check("without a form: the saved settings", sent and sent[-1][0]["displayName"] == "IT")
adm_no_mail = dict(adm, email="")
ok, e = raises(lambda: st.test_smtp(adm_no_mail, SM(**FORM)), 400)
check("no own address: the message says what to do", ok and "„mail“" in e.detail and "neu anmelden" in e.detail, getattr(e, "detail", e))


# ---- Base-path test with the paths of the form
class Backend:
    def __init__(self):
        self.calls, self.closed = [], False

    def stat(self, path):
        self.calls.append(path)
        return FsStat(is_dir=True, size=0, reparse=False)

    def listdir(self, path):
        return []

    def close(self):
        self.closed = True


backend = Backend()
dele.make_backend = lambda user: backend
loc = M["DeletionLocationModel"]
form = M["DeletionConfigModel"](enabled=False, disabledOu="", profile=loc(), folderRedirection=loc(),
                                home=loc(roots=["\\\\fs9\\home$", "\\\\FS9\\home$\\", " "]))
r = dele.test_deletion_paths(adm, form)["results"]
check("base-path test with the paths of the form (normalised, deduplicated)",
      [x["root"] for x in r] == ["\\\\fs9\\home$"] and backend.calls == ["\\\\fs9\\home$"] and backend.closed, r)
bad = M["DeletionConfigModel"](enabled=False, disabledOu="", profile=loc(roots=["C:\\lokal"]), folderRedirection=loc(), home=loc())
ok, e = raises(lambda: dele.test_deletion_paths(adm, bad), 400, "ungültig")
check("invalid base path in the form -> 400 naming the location", ok and e.detail.startswith("Roamingprofil:"), getattr(e, "detail", e))
empty = M["DeletionConfigModel"](enabled=False, disabledOu="", profile=loc(), folderRedirection=loc(), home=loc())
ok, _ = raises(lambda: dele.test_deletion_paths(adm, empty), 400, "keine Basispfade")
check("form without base paths -> 400", ok)
ok, _ = raises(lambda: dele.test_deletion_paths(op, form), 403)
check("base-path test for administrators only", ok)

print(f"\n{PASS} checks passed")

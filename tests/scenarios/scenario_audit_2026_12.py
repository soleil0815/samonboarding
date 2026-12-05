"""Code audit 2026-12 with the dummy AD: offboarding into a target OU that no longer exists, and the password reset
mail that must say what really happened."""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
exec(compile(open(os.path.join(HERE, "harness.py"), encoding="utf-8").read(), "harness.py", "exec"))

from samonboarding import config as C  # noqa: E402
from samonboarding.storage import save_json  # noqa: E402

reset()
_, adm, _ = login("admin", "Pass1", ip="10.12.0.1")
adm["email"] = "admin@test.local"
MM = "CN=Mustermann\\, Max,OU=Staff," + B

# ---- Offboarding: the target OU was renamed or deleted in RSAT -> nothing is changed
M["save_offboarding_config"](M["OffboardingConfigModel"](sourceOus=["OU=Staff," + B], targetOu="OU=Archive," + B), adm)
archive = D.pop("OU=Archive," + B)
groups_before = [g for g, attrs in D.items() if MM in attrs.get("member", [])]
ok, e = raises(lambda: M["execute_offboarding"](M["OffboardActionModel"](userDn=MM), BackgroundTasks(), adm), 400)
check("Offboarding ohne Ziel-OU -> 400 mit Hinweis", ok and "Ziel-OU" in e.detail, getattr(e, "detail", e))
check("Offboarding ohne Ziel-OU: Konto bleibt aktiv", D[MM]["userAccountControl"] == ["512"], D[MM]["userAccountControl"])
check("Offboarding ohne Ziel-OU: Gruppen bleiben",
      [g for g, attrs in D.items() if MM in attrs.get("member", [])] == groups_before)
D["OU=Archive," + B] = archive

# ---- Password reset: unlock and "change at next logon" denied -> the mail must not say "Ja"
save_json(C.SMTP_CONFIG_FILE, dict(C.default_smtp_config, enabled=True, notifyPwdReset=True))
save_json(C.PWDRESET_CONFIG_FILE, {"sourceOus": ["OU=Staff," + B]})
D[MM]["lockoutTime"] = ["133000000000000000"]
STATE["deny"] = {"lockoutTime", "pwdLastSet"}
bg = BackgroundTasks()
r = M["execute_pwdreset"](
    M["PwdResetActionModel"](userDn=MM, mode="auto", newPassword="", forceChange=True, unlockAccount=True), bg, adm
)
STATE["deny"] = set()
body = bg.tasks[-1][1][2]
check("Passwort-Reset meldet die Fehlschläge", len(r["warnings"]) == 2, r["warnings"])
check("Mail behauptet keine aufgehobene Sperre", "Sperre aufgehoben: Ja" not in body and "Sperre aufgehoben: Nein" in body)
check("Mail behauptet keine erzwungene Änderung", "Änderung bei Login: Ja" not in body)
check("Mail nennt die Hinweise", "Kontensperre konnte nicht aufgehoben werden" in body)

print(f"\n{PASS} checks passed")

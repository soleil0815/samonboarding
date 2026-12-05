"""Logic fixes 2026-12 with the dummy AD: onboarding retry, partial restore by an operator, stale restore entries,
deletion after a rename, the offboarding target OU inside a source OU, locked accounts, inactive accounts, batch
duplicates."""

import os
import time
import types
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
exec(compile(open(os.path.join(HERE, "harness.py"), encoding="utf-8").read(), "harness.py", "exec"))

from samonboarding import config as C  # noqa: E402
from samonboarding import offboard_store as store  # noqa: E402
from samonboarding.routers import deletion as dele  # noqa: E402
from samonboarding.routers import onboarding as ON  # noqa: E402
from samonboarding.routers import restore as R  # noqa: E402
from samonboarding.storage import load_json, save_json  # noqa: E402

reset()
_, adm, _ = login("admin", "Pass1", ip="10.13.0.1")
_, adm2, _ = login("admin", "Pass1", ip="10.13.0.2")  # same administrator, another session
_, op, _ = login("op", "Pass2", ip="10.13.0.3")
for dn in ("OU=Staff," + B, "OU=Archive," + B):
    D[dn]["objectGUID"] = [uuid.uuid4().bytes_le]
M["save_offboarding_config"](M["OffboardingConfigModel"](sourceOus=["OU=Staff," + B], targetOu="OU=Archive," + B), adm)
M["save_usermgmt_config"](
    M["UserMgmtConfigModel"](sourceOus=["OU=Staff," + B], targetOus=["OU=Staff," + B], groupOus=["OU=Groups," + B]), adm
)
U = ["top", "person", "organizationalPerson", "user"]
OB, RM = M["OffboardActionModel"], M["RestoreModel"]
bg = BackgroundTasks()


def members(dn):
    return [g for g, attrs in D.items() if dn in attrs.get("member", [])]


# ---------------------------------------------------------------------------------------------------------------------
# 1. Onboarding: a repeated request with the same key gives the first result instead of a second account
M["save_template"]({"name": "Retry", "naming": "%FIRSTNAME%.%LASTNAME%", "ouDn": "OU=Staff," + B, "mailMode": "optional"}, adm)
tid = [t for t in M["get_templates"](adm) if t["name"] == "Retry"][0]["id"]
OBM = M["OnboardModel"]
KEY = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"


def tim_accounts():
    return sorted(e["sAMAccountName"][0] for e in D.values() if e.get("sn") == ["Test"] and e.get("givenName") == ["Tim"])


first = M["execute_onboard"](OBM(firstName="Tim", lastName="Test", templateId=tid, requestKey=KEY), BackgroundTasks(), adm)
again = M["execute_onboard"](OBM(firstName="Tim", lastName="Test", templateId=tid, requestKey=KEY), BackgroundTasks(), adm)
check("onboarding retry with the same key creates no second account", tim_accounts() == [first["samAccountName"]], tim_accounts())
check(
    "onboarding retry returns the first result incl. the password to the same session",
    again["samAccountName"] == first["samAccountName"] and again["generatedPassword"] == first["generatedPassword"]
    and again.get("repeated") is True,
    again,
)
other = M["execute_onboard"](OBM(firstName="Tim", lastName="Test", templateId=tid, requestKey=KEY), BackgroundTasks(), adm2)
check(
    "onboarding retry from another session: same account, no password",
    other["samAccountName"] == first["samAccountName"] and other["generatedPassword"] == "" and len(tim_accounts()) == 1,
    other,
)
ok, e = raises(
    lambda: M["execute_onboard"](OBM(firstName="Tom", lastName="Test", templateId=tid, requestKey=KEY), BackgroundTasks(), adm), 409
)
check("onboarding: the same key with other form data -> 409", ok and "zurücksetzen" in e.detail)
ON._requests[("admin", "running-key-0001")] = {"state": "running", "fingerprint": None, "expires": time.time() + 60}
ok, e = raises(
    lambda: M["execute_onboard"](
        OBM(firstName="Tim", lastName="Test", templateId=tid, requestKey="running-key-0001"), BackgroundTasks(), adm
    ),
    409,
)
check("onboarding: the same key while the first request runs -> 409", ok and len(tim_accounts()) == 1)
STATE["pwd_fail"] = True
ok, _ = raises(
    lambda: M["execute_onboard"](OBM(firstName="Uta", lastName="Fail", templateId=tid, requestKey="fail-key-0001"), BackgroundTasks(), adm)
)
STATE["pwd_fail"] = False
r = M["execute_onboard"](OBM(firstName="Uta", lastName="Fail", templateId=tid, requestKey="fail-key-0001"), BackgroundTasks(), adm)
check("onboarding: after a failed attempt the same key may try again", r["status"] == "success" and not r.get("repeated"), r)
# the half-created account could not be removed (rollback failed): a retry with the same key must not create NAME2
import samonboarding.routers.onboarding as ONB  # noqa: E402

_orig_rollback = ONB._rollback_new_account
ONB._rollback_new_account = lambda conn, user, dn: False
STATE["pwd_fail"] = True
ok, _ = raises(
    lambda: M["execute_onboard"](OBM(firstName="Ole", lastName="Rest", templateId=tid, requestKey="left-key-0001"), BackgroundTasks(), adm)
)
STATE["pwd_fail"] = False
ONB._rollback_new_account = _orig_rollback
ok, e = raises(
    lambda: M["execute_onboard"](OBM(firstName="Ole", lastName="Rest", templateId=tid, requestKey="left-key-0001"), BackgroundTasks(), adm), 409
)
ole = [dn for dn, a in D.items() if str(a.get("sAMAccountName", [""])[0]).lower().startswith("ole") or "Ole Rest" in dn]
check("onboarding: account left after a failed rollback -> retry refused, no second account", ok and len(ole) == 1, (ole, getattr(e, "detail", e)))
ok, _ = raises(
    lambda: M["execute_onboard"](OBM(firstName="Tim", lastName="Test", templateId=tid, requestKey="bad key!"), BackgroundTasks(), adm), 400
)
check("onboarding: an invalid key is refused", ok)
second = M["execute_onboard"](OBM(firstName="Tim", lastName="Test", templateId=tid), BackgroundTasks(), adm)
check("onboarding without a key works as before (second account)", len(tim_accounts()) == 2 and second["samAccountName"] != first["samAccountName"])

# ---------------------------------------------------------------------------------------------------------------------
# 2. Restore by an operator with a group only an administrator may assign -> partially restored, admin finishes
add("OU=Sales,OU=Staff," + B, objectClass=["top", "organizationalUnit"], name="Sales")
add("CN=Sales Team,OU=Groups," + B, objectClass=["top", "group"], sAMAccountName="Sales Team", objectGUID=uuid.uuid4().bytes_le, member=[])
D["CN=Secret,CN=Users," + B]["objectGUID"] = [uuid.uuid4().bytes_le]
ANNA = "CN=Anna Berg,OU=Sales,OU=Staff," + B
ARCH = "CN=Anna Berg,OU=Archive," + B
add(ANNA, objectClass=U, sAMAccountName="aberg", displayName="Anna Berg", userAccountControl="512", objectGUID=uuid.uuid4().bytes_le)
D["CN=Sales Team,OU=Groups," + B]["member"].append(ANNA)
D["CN=Secret,CN=Users," + B]["member"].append(ANNA)
M["execute_offboarding"](OB(userDn=ANNA), bg, adm)
rid = [x for x in R.list_records(op)["records"] if x["sam"] == "aberg"][0]["id"]
r = R.restore_account(rid, RM(), bg, op)
check("operator restore: account back, enabled, operator group added", ANNA in D and int(D[ANNA]["userAccountControl"][0]) == 512 and members(ANNA) == ["CN=Sales Team,OU=Groups," + B], (members(ANNA), D.get(ANNA)))
check("operator restore: the admin-only group is not added", "CN=Secret,CN=Users," + B not in members(ANNA))
rec = [x for x in R.list_records(adm)["records"] if x["sam"] == "aberg"]
check("operator restore: entry stays open as partially restored with only the remaining group", len(rec) == 1 and rec[0]["partial"] and rec[0]["groups"] == ["Secret"], rec)
check("operator restore: the answer says the entry stays open", any("teilweise wiederhergestellt" in w for w in r["warnings"]), r)
pv = R.preview_restore(rid, "", op)
check("partially restored: the operator cannot restore it again", any("nur ein Administrator" in b for b in pv["blockers"]), pv)
pv = R.preview_restore(rid, "", adm)
check(
    "partially restored: the administrator only adds the remaining group (no move, no enabling)",
    not pv["blockers"] and not pv["move"] and not pv["enable"] and [g["status"] for g in pv["groups"]] == ["add"]
    and pv["targetOu"] == "OU=Sales,OU=Staff," + B and pv["partial"],
    pv,
)
R.restore_account(rid, RM(), bg, adm)
check("administrator finishes: group added, entry removed", "CN=Secret,CN=Users," + B in members(ANNA) and not [x for x in R.list_records(adm)["records"] if x["sam"] == "aberg"])
check("administrator finishes: account stays where it is and enabled", ANNA in D and int(D[ANNA]["userAccountControl"][0]) == 512)

# a partially restored account that is offboarded again gets a fresh entry with its current groups
M["execute_offboarding"](OB(userDn=ANNA), bg, adm)
rid = [x for x in R.list_records(op)["records"] if x["sam"] == "aberg"][0]["id"]
R.restore_account(rid, RM(), bg, op)
M["execute_offboarding"](OB(userDn=ANNA), bg, adm)
rec = [x for x in R.list_records(adm)["records"] if x["sam"] == "aberg"]
check("offboarding a partially restored account records it anew", len(rec) == 1 and not rec[0]["partial"] and rec[0]["groups"] == ["Sales Team"], rec)
R.dismiss_record(rec[0]["id"], adm)

# ---------------------------------------------------------------------------------------------------------------------
# 3. Stale entry: the account is already active again and outside the OU of offboarded accounts
BOB = "CN=Bob Bauer,OU=Staff," + B
add(BOB, objectClass=U, sAMAccountName="bbauer", displayName="Bob Bauer", userAccountControl="512", objectGUID=uuid.uuid4().bytes_le)
D["CN=VPN,OU=Groups," + B]["member"].append(BOB)
M["execute_offboarding"](OB(userDn=BOB), bg, adm)
rid = [x for x in R.list_records(op)["records"] if x["sam"] == "bbauer"][0]["id"]
D[BOB] = D.pop("CN=Bob Bauer,OU=Archive," + B)  # brought back by hand (or an old data backup restored)
D[BOB]["userAccountControl"] = ["512"]
pv = R.preview_restore(rid, "", op)
check("stale entry: blocked for operators", any("veraltet" in b for b in pv["blockers"]), pv)
ok, _ = raises(lambda: R.restore_account(rid, RM(), bg, op), 400)
check("stale entry: operator restore refused, old groups not added", ok and BOB not in D["CN=VPN,OU=Groups," + B]["member"])
pv = R.preview_restore(rid, "", adm)
check("stale entry: administrators get a note, no blocker", not pv["blockers"] and any("veraltet" in n for n in pv["notes"]), pv)
R.dismiss_record(rid, adm)

# ---------------------------------------------------------------------------------------------------------------------
# 4. Deletion after the logon name and the name changed: the restore entry goes too (objectGUID)
CARL = "CN=Carl Cord,OU=Staff," + B
add(CARL, objectClass=U, sAMAccountName="ccord", displayName="Carl Cord", userAccountControl="512", objectGUID=uuid.uuid4().bytes_le)
M["execute_offboarding"](OB(userDn=CARL), bg, adm)
check("deletion: restore entry exists", [x["sam"] for x in R.list_records(adm)["records"]] == ["ccord"])
NEWDN = "CN=Carl Cord-Neu,OU=Archive," + B
D[NEWDN] = D.pop("CN=Carl Cord,OU=Archive," + B)
D[NEWDN]["sAMAccountName"] = ["ccord.neu"]
N = types.SimpleNamespace
loc = N(enabled=False, roots=[], useAdAttr=True, suffixes=[], takeOwnership=False)
dele.save_deletion_config(N(enabled=True, disabledOu="OU=Archive," + B, profile=loc, folderRedirection=loc, home=loc), adm)
dele._start_job = lambda target, *a: target(*a)  # run the job right here
sim = dele.simulate_deletion(N(userDn=NEWDN), adm)
started = dele.execute_deletion(N(userDn=NEWDN, planId=sim["planId"], confirmSam="ccord.neu", password="Pass1"), adm)
job = dele.get_deletion_job(started["jobId"], adm)
check("deletion: account deleted", job["items"][0]["status"] == "success" and NEWDN not in D, job)
check("deletion: the restore entry is removed via the objectGUID", R.list_records(adm)["records"] == [], R.list_records(adm)["records"])
check("deletion: audit entry before the first removal", '"deletion-started"' in M["audit_jsonl"]())
check("deletion: the job file is empty again", not os.path.exists(C.DELETION_JOBS_FILE))

# ---------------------------------------------------------------------------------------------------------------------
# 6. Locked accounts: lockoutTime stays > 0 after the lockout expired - the computed flag decides
save_json(C.PWDRESET_CONFIG_FILE, {"sourceOus": ["OU=Staff," + B]})
add("CN=Lisa Lock,OU=Staff," + B, objectClass=U, sAMAccountName="llock", userAccountControl="512", lockoutTime="133000000000000000", **{"msDS-User-Account-Control-Computed": "16"})
add("CN=Erna Expired,OU=Staff," + B, objectClass=U, sAMAccountName="eexp", userAccountControl="512", lockoutTime="133000000000000000", **{"msDS-User-Account-Control-Computed": "0"})
add("CN=Olaf Old,OU=Staff," + B, objectClass=U, sAMAccountName="oold", userAccountControl="512", lockoutTime="133000000000000000")
locked = {u["sam"]: u["locked"] for u in M["get_pwdreset_users"](adm, frisch=True)["users"]}
check("locked: really locked", locked["llock"] is True, locked)
check("locked: lockout duration expired (lockoutTime still set) -> not locked", locked["eexp"] is False, locked)
check("locked: without the computed attribute lockoutTime still counts", locked["oold"] is True, locked)

# ---------------------------------------------------------------------------------------------------------------------
# 9. Offboarding list marks the accounts the start page counts as inactive
now = time.time()
old = time.strftime("%Y%m%d%H%M%S.0Z", time.gmtime(now - 400 * 86400))
new = time.strftime("%Y%m%d%H%M%S.0Z", time.gmtime(now - 10 * 86400))
ft = lambda s: str(int((s + 11644473600) * 10_000_000))  # noqa: E731
add("CN=Ina Inaktiv,OU=Staff," + B, objectClass=U, sAMAccountName="iina", userAccountControl="512", whenCreated=old, lastLogonTimestamp=ft(now - 200 * 86400))
add("CN=Nina Neu,OU=Staff," + B, objectClass=U, sAMAccountName="nneu", userAccountControl="512", whenCreated=new)
add("CN=Dora Deakt,OU=Staff," + B, objectClass=U, sAMAccountName="ddeakt", userAccountControl="514", whenCreated=old)
add("CN=Alex Aktiv,OU=Staff," + B, objectClass=U, sAMAccountName="aaktiv", userAccountControl="512", whenCreated=old, lastLogonTimestamp=ft(now - 86400))
add("CN=Nie Angemeldet,OU=Staff," + B, objectClass=U, sAMAccountName="nnie", userAccountControl="512", whenCreated=old)
flags = {u["sam"]: u["inactive"] for u in M["get_offboarding_users"](adm, frisch=True)["users"]}
check(
    "offboarding list: inactive like the start page (old logon / never; not new, not disabled, not active)",
    flags["iina"] and flags["nnie"] and not flags["nneu"] and not flags["ddeakt"] and not flags["aaktiv"],
    flags,
)

# ---------------------------------------------------------------------------------------------------------------------
# 10. Batch offboarding: the same account in another spelling is offboarded once
DAN = "CN=Dan Dorn,OU=Staff," + B
add(DAN, objectClass=U, sAMAccountName="ddorn", displayName="Dan Dorn", userAccountControl="512")
r = M["execute_offboarding_batch"](M["OffboardBatchModel"](userDns=[DAN, "cn=Dan Dorn, ou=Staff, " + B.lower()]), bg, adm)
check("batch offboarding: duplicate DN spelling counted once", len(r["done"]) == 1 and r["failed"] == [], r)

# ---------------------------------------------------------------------------------------------------------------------
# 5. The OU for offboarded accounts inside a source OU: refused at runtime, and "fix references" does not create it
EVA = "CN=Eva Ernst,OU=Staff," + B
add(EVA, objectClass=U, sAMAccountName="eernst", displayName="Eva Ernst", userAccountControl="512")
D["CN=VPN,OU=Groups," + B]["member"].append(EVA)
good = load_json(C.OFFBOARDING_CONFIG_FILE, {})
add("OU=Old,OU=Staff," + B, objectClass=["top", "organizationalUnit"], name="Old")
save_json(C.OFFBOARDING_CONFIG_FILE, {"sourceOus": ["OU=Staff," + B], "targetOu": "OU=Old,OU=Staff," + B})
# older settings with this layout keep working after an update, administrators get a notice instead
from samonboarding.routers import auth as AUTH  # noqa: E402

kinds = [n["kind"] for n in AUTH.get_host_notices(adm)["notices"]]
check("target OU inside a source OU: notice for administrators", "offboarding-target-nested" in kinds, kinds)
M["execute_offboarding"](OB(userDn=EVA), bg, adm)
check("target OU inside a source OU: offboarding still works", "CN=Eva Ernst,OU=Old,OU=Staff," + B in D)
save_json(C.OFFBOARDING_CONFIG_FILE, good)
kinds = [n["kind"] for n in AUTH.get_host_notices(adm)["notices"]]
check("target OU outside the source OUs: no notice", "offboarding-target-nested" not in kinds, kinds)

get, repair = M["get_references"], M["repair_references"]
check("references: all found", get(adm, True)["problems"] == [])
D["OU=Archive,OU=Staff," + B] = D.pop("OU=Archive," + B)  # the archive OU was moved INTO the source OU in AD
probs = {p["dn"]: p for p in get(adm, True)["problems"]}
check("references: the move is noticed", probs.get("OU=Archive," + B, {}).get("newDn") == "OU=Archive,OU=Staff," + B, probs)
out = repair(adm)
cfg = load_json(C.OFFBOARDING_CONFIG_FILE, {})
check("references: offboarding target not changed into the source OU", cfg["targetOu"] == "OU=Archive," + B, cfg)
check("references: skipped with a reason", any(s["dn"] == "OU=Archive," + B and "Quell-OU" in s["skipped"] for s in out["skipped"]), out)
check(
    "references: other settings with the same OU are still updated",
    load_json(C.DELETION_CONFIG_FILE, {})["disabledOu"] == "OU=Archive,OU=Staff," + B,
)
check("references: still reported afterwards", "OU=Archive," + B in {p["dn"] for p in get(adm, True)["problems"]})

print(f"\n{PASS} checks passed")

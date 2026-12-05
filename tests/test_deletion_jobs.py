"""Deletion as a server job (2.11.0): runs without the request, belongs to the administrator, sends its mail."""

import contextvars
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

import _paths

try:
    import fastapi  # noqa: F401
except ImportError:  # without installed packages: use the scenario stub modules
    sys.path.insert(0, os.path.join(_paths.TESTS, "scenarios", "stubs"))

from fastapi import HTTPException  # noqa: E402

from samonboarding.routers import deletion  # noqa: E402

ADMIN = {"username": "Admin1", "role": "Administrator"}
PLAN = {"dn": "CN=Anna,OU=Disabled,DC=firma,DC=local", "sam": "anna", "name": "Anna Alt"}
MARK = contextvars.ContextVar("mark", default="")


class _JobFile(unittest.TestCase):
    """Running jobs are written to data/loeschauftraege.json - here into a temporary folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = os.path.join(self.tmp.name, "loeschauftraege.json")
        patcher = mock.patch.object(deletion.config, "DELETION_JOBS_FILE", self.file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        deletion._jobs.clear()

    def stored(self):
        if not os.path.exists(self.file):
            return []
        with open(self.file, encoding="utf-8") as fh:
            return json.load(fh)["jobs"]


class JobThreadTests(_JobFile):
    def test_job_runs_in_its_own_thread_with_the_requests_context(self):
        seen, done = {}, threading.Event()

        def target(value):
            seen.update(thread=threading.current_thread(), value=value, mark=MARK.get())
            done.set()

        MARK.set("de")
        deletion._start_job(target, 7)
        self.assertTrue(done.wait(5))
        self.assertIsNot(seen["thread"], threading.current_thread())  # not tied to the request (or the browser)
        self.assertFalse(isinstance(seen["thread"], threading._MainThread))
        self.assertEqual((seen["value"], seen["mark"]), (7, "de"))  # language of the mails is kept

    def test_single_job_records_the_result_and_sends_the_mail(self):
        job = deletion._new_job(ADMIN, "single", [PLAN])
        sent = []
        result = {"status": "success", "message": "Konto anna wurde gelöscht.", "results": [], "accountDeleted": True}

        def fake_run(user, cfg, plan, mail, on_locked=None):
            mail(plan["name"], plan["sam"], [], True, None)
            return result

        def queue(bg, *a):
            self.assertTrue(job["finished"])  # a slow mail server does not keep the job (and the account) running
            bg.add_task(sent.append, a)

        with (
            mock.patch.object(deletion, "run_deletion", fake_run),
            mock.patch.object(deletion, "_queue_mail", queue),
            mock.patch.object(deletion, "drop_plan") as drop,
        ):
            deletion.run_single_job(job["id"], ADMIN, {}, PLAN, "P1")
        self.assertEqual(len(sent), 1)  # sent right away - the request is long over
        self.assertEqual(sent[0][1], "Anna Alt")
        item = job["items"][0]
        self.assertEqual((item["status"], item["accountDeleted"]), ("success", True))
        self.assertTrue(job["finished"] and job["done"] == 1 and job["finishedAt"])
        drop.assert_called_with("P1")  # the plan is single use, whatever happened

    def test_single_job_error_is_kept_with_its_code(self):
        job = deletion._new_job(ADMIN, "single", [PLAN])

        def fail(*a, **k):
            raise HTTPException(status_code=409, detail="Seit der Simulation hat sich etwas geändert")

        with mock.patch.object(deletion, "run_deletion", fail), mock.patch.object(deletion, "drop_plan"):
            deletion.run_single_job(job["id"], ADMIN, {}, PLAN, "P1")
        item = job["items"][0]
        self.assertEqual((item["status"], item["code"]), ("error", 409))
        self.assertTrue(job["finished"])

    def test_job_belongs_to_the_administrator_not_the_session(self):
        job = deletion._new_job(ADMIN, "single", [PLAN])
        self.assertIs(deletion._own_job(job["id"], {"username": "admin1", "sid": "new"}), job)
        with self.assertRaises(HTTPException) as e:
            deletion._own_job(job["id"], {"username": "admin2"})
        self.assertEqual(e.exception.status_code, 404)
        self.assertNotIn("owner", deletion._public(job))

    def test_old_finished_jobs_expire_without_a_new_deletion(self):
        job = deletion._new_job(ADMIN, "single", [PLAN])
        job.update(finished=True, finishedAt=1.0)
        self.assertEqual(deletion.list_deletion_jobs(user=ADMIN)["jobs"], [])
        with self.assertRaises(HTTPException) as e:
            deletion.get_deletion_job(job["id"], user=ADMIN)
        self.assertEqual(e.exception.status_code, 404)

    def test_running_jobs_never_expire(self):
        job = deletion._new_job(ADMIN, "single", [PLAN])
        job["startedAt"] = 1.0
        self.assertEqual(len(deletion.list_deletion_jobs(user=ADMIN)["jobs"]), 1)

    def test_hiding_removes_the_job_and_older_finished_ones_from_memory(self):
        old, new, running = (deletion._new_job(ADMIN, "single", [PLAN]) for _ in range(3))
        other = deletion._new_job({"username": "admin2"}, "single", [PLAN])
        for n, j in enumerate((old, new, other)):
            j.update(finished=True, finishedAt=9e9, startedAt=10.0 + n)
        running["startedAt"] = 5.0  # older but still running: stays
        deletion.dismiss_deletion_job(new["id"], user=ADMIN)
        self.assertEqual(set(deletion._jobs), {running["id"], other["id"]})
        with self.assertRaises(HTTPException) as e:
            deletion.dismiss_deletion_job(running["id"], user=ADMIN)
        self.assertEqual(e.exception.status_code, 409)

    def test_old_finished_jobs_are_removed(self):
        old = deletion._new_job(ADMIN, "single", [PLAN])
        old.update(finished=True, finishedAt=1.0)
        deletion._new_job(ADMIN, "single", [PLAN])
        self.assertNotIn(old["id"], deletion._jobs)


class InterruptedJobTests(_JobFile):
    """Code logic 2026-12: a restart during a deletion leaves a trace - audit entry, restore note, notice."""

    PLANS = [
        dict(PLAN, paths=["\\\\fs\\home$\\anna"]),
        {"dn": "CN=Bert,OU=Disabled,DC=firma,DC=local", "sam": "bert", "name": "Bert", "paths": []},
    ]

    def test_running_job_is_on_disk_and_gone_when_finished(self):
        job = deletion._new_job(ADMIN, "single", [self.PLANS[0]])
        stored = self.stored()
        self.assertEqual([j["id"] for j in stored], [job["id"]])
        self.assertEqual(stored[0]["items"][0]["paths"], ["\\\\fs\\home$\\anna"])
        result = {"status": "success", "message": "ok", "results": [], "accountDeleted": True}
        with (
            mock.patch.object(deletion, "run_deletion", lambda *a, **k: result),
            mock.patch.object(deletion, "drop_plan"),
        ):
            deletion.run_single_job(job["id"], ADMIN, {}, self.PLANS[0], "P1")
        self.assertEqual(self.stored(), [])
        self.assertFalse(os.path.exists(self.file))

    def _crash_during(self, kind, plans, deleting_index):
        """Start a job, let item `deleting_index` begin deleting, then 'restart' (memory gone)."""
        job = deletion._new_job(ADMIN, kind, plans)
        deletion._persist_item(job["id"], deleting_index, status="running")
        token = deletion._current_item.set((job["id"], deleting_index))
        try:
            deletion._note_deleting("1b4e28ba-2fa1-11d2-883f-0016d3cca427", plans[deleting_index]["paths"])
        finally:
            deletion._current_item.reset(token)
        deletion._jobs.clear()
        return job

    def test_restart_marks_the_job_interrupted(self):
        job = self._crash_during("batch", self.PLANS, 0)
        with (
            mock.patch.object(deletion.offboard_store, "mark_folders_deleted") as mark,
            mock.patch.object(deletion, "audit") as audit,
        ):
            self.assertEqual(deletion.recover_interrupted_jobs(), 1)
            self.assertEqual(deletion.recover_interrupted_jobs(), 0)  # only once
        mark.assert_called_once_with(
            sam="anna",
            dn=PLAN["dn"],
            paths=["\\\\fs\\home$\\anna"],
            user_guid="1b4e28ba-2fa1-11d2-883f-0016d3cca427",
            interrupted=True,
        )  # bert had not begun: nothing to mark
        self.assertEqual(audit.call_count, 1)
        args, kwargs = audit.call_args
        self.assertEqual(args[:2], ("admin1", "deletion-interrupted"))
        self.assertEqual((kwargs["ok"], kwargs["deleting"], kwargs["accounts"]), (False, ["anna"], ["anna", "bert"]))
        # the owner sees it on the deletion page (also after signing in again), nobody else does
        jobs = deletion.list_deletion_jobs(user={"username": "admin1", "role": "Administrator"})["jobs"]
        self.assertEqual([j["id"] for j in jobs], [job["id"]])
        self.assertTrue(jobs[0]["finished"] and jobs[0]["interrupted"])
        self.assertEqual({i["status"] for i in jobs[0]["items"]}, {"interrupted"})
        self.assertIn("Simulation wiederholen", jobs[0]["items"][0]["message"])
        self.assertEqual(deletion.list_deletion_jobs(user={"username": "admin2", "role": "Administrator"})["jobs"], [])
        # still there after the next restart, until hidden
        deletion._jobs.clear()
        with mock.patch.object(deletion, "audit"):
            deletion.recover_interrupted_jobs()
        self.assertIn(job["id"], deletion._jobs)
        deletion.dismiss_deletion_job(job["id"], user=ADMIN)
        self.assertEqual(self.stored(), [])

    def test_finished_items_of_a_batch_are_not_marked(self):
        job = deletion._new_job(ADMIN, "batch", self.PLANS)
        deletion._persist_item(job["id"], 0, status="success", message="ok", deleting=False)
        deletion._jobs.clear()
        with (
            mock.patch.object(deletion.offboard_store, "mark_folders_deleted") as mark,
            mock.patch.object(deletion, "audit") as audit,
        ):
            deletion.recover_interrupted_jobs()
        mark.assert_not_called()
        self.assertEqual(audit.call_args[1]["accounts"], ["bert"])
        items = deletion._jobs[job["id"]]["items"]
        self.assertEqual([i["status"] for i in items], ["success", "interrupted"])

    def test_old_interrupted_jobs_are_dropped(self):
        self._crash_during("single", [self.PLANS[0]], 0)
        with mock.patch.object(deletion.offboard_store, "mark_folders_deleted"), mock.patch.object(deletion, "audit"):
            deletion.recover_interrupted_jobs(now=1000.0)
            deletion._jobs.clear()
            deletion.recover_interrupted_jobs(now=1000.0 + deletion.INTERRUPTED_KEEP_SECONDS + 1)
        self.assertEqual(self.stored(), [])
        self.assertEqual(deletion._jobs, {})

    def test_a_broken_file_does_not_stop_a_deletion(self):
        with open(self.file, "w", encoding="utf-8") as fh:
            fh.write("{kaputt")
        job = deletion._new_job(ADMIN, "single", [self.PLANS[0]])
        self.assertEqual([j["id"] for j in self.stored()], [job["id"]])

    def test_audit_entry_before_the_first_removal(self):
        events = []
        entry = mock.Mock(dn=PLAN["dn"])
        target = {"kind": "home", "label": "Basisordner", "path": "\\\\fs\\home$\\anna", "status": "found"}
        cfg = {"home": {"takeOwnership": False}}
        with (
            mock.patch.object(deletion, "load_account_and_targets", lambda *a: (entry, "anna", [target], "")),
            mock.patch.object(deletion, "backend_for", lambda *a: mock.Mock()),
            mock.patch.object(deletion, "inspect_target", lambda *a: dict(target)),
            mock.patch.object(deletion, "_verify_unchanged", lambda *a: []),
            mock.patch.object(deletion, "row_display_name", lambda e: "Anna"),
            mock.patch.object(deletion, "delete_tree", side_effect=lambda *a, **k: events.append("remove") or 1 / 0),
            mock.patch.object(deletion, "audit", side_effect=lambda *a, **k: events.append(a[1])),
            self.assertRaises(ZeroDivisionError),
        ):
            deletion.run_deletion(ADMIN, cfg, dict(PLAN, paths=[target["path"]]))
        self.assertEqual(events[:2], ["deletion-started", "remove"])


if __name__ == "__main__":
    unittest.main()

"""scripts/pins.py: version limits, security update numbering, plan, Trivy (simulated) and base end-of-life warning."""

import datetime as dt
import io
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import _paths

ROOT = Path(_paths.ROOT)
sys.path.insert(0, str(ROOT / "scripts"))
import pins  # noqa: E402

from samonboarding.routers import news  # noqa: E402

PY = "python:3.13.16-slim-trixie@sha256:" + "a" * 64
NODE = "node:24.21.0-trixie-slim@sha256:" + "b" * 64


def lock(py=PY, node=NODE, snapshot="20261025T040000Z"):
    return f"PYTHON_IMAGE={py}\nNODE_IMAGE={node}\nDEBIAN_SNAPSHOT={snapshot}\n"


def npm_lock(**versions):
    packages = {"": {"dependencies": {}}}
    for name, version in versions.items():
        packages[f"node_modules/{name.replace('__', '/')}"] = {"version": version}
    return json.dumps({"lockfileVersion": 3, "packages": packages})


def run_main(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = pins.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class LimitTests(unittest.TestCase):
    def test_limits_within_major_version(self):
        allowed = [("2.9.1", "2.9.2"), ("2.9.1", "2.99.0"), ("1.14.0", "1.17.0"), ("50.0.2", "50.1.0")]
        forbidden = [("2.9.1", "3.0.0"), ("1.14.0", "2.0.0")]
        for old, new in allowed:
            self.assertTrue(pins.within_limit(old, new), (old, new))
        for old, new in forbidden:
            self.assertFalse(pins.within_limit(old, new), (old, new))

    def test_before_1_0_within_minor_version(self):
        self.assertTrue(pins.within_limit("0.54.0", "0.54.9"))
        self.assertTrue(pins.within_limit("0.162.0", "0.162.3"))
        self.assertFalse(pins.within_limit("0.54.0", "0.55.0"))
        self.assertFalse(pins.within_limit("0.162.0", "0.163.0"))
        self.assertEqual(pins.upper_bound("0.54.0"), "0.55")
        self.assertEqual(pins.upper_bound("2.9.1"), "3")

    def test_calendar_versions_without_limit(self):
        """Root certificates (certifi) and time zone data (tzdata) may always be updated to the latest version."""
        self.assertTrue(pins.within_limit("2026.6.17", "2026.10.23"))
        self.assertTrue(pins.within_limit("2025.2", "2026.1"))
        self.assertIsNone(pins.upper_bound("2026.10.23"))
        self.assertTrue(pins.is_calendar("2025.2"))
        self.assertFalse(pins.is_calendar("50.0.2"))

    def test_python_limits_from_lock_file(self):
        text = "# Kopf\ncertifi==2026.10.23\nldap3==2.9.1\nuvicorn==0.54.0\npydantic_core==2.50.1\n"
        constraints = pins.python_constraints(text).splitlines()
        self.assertEqual(
            constraints,
            ["certifi>=2026.10.23", "ldap3>=2.9.1,<3", "uvicorn>=0.54.0,<0.55", "pydantic_core>=2.50.1,<3"],
        )

    def test_npm_ranges(self):
        self.assertEqual(pins.npm_range("3.4.17"), "^3.4.17")
        self.assertEqual(pins.npm_range("0.3.2"), "~0.3.2")

    def test_base_images_stay_in_their_series(self):
        py_tags = ["3.13.16-slim-trixie", "3.13.17-slim-trixie", "3.13.9-slim-trixie", "3.14.1-slim-trixie",
                   "3.13.18-slim-bookworm", "3.13-slim-trixie", "3.13.18rc1-slim-trixie", "3.13.17-trixie"]  # fmt: skip
        self.assertEqual(pins.newest_python_tag(("3", "13", "trixie"), py_tags), "3.13.17-slim-trixie")
        node_tags = ["24.21.0-trixie-slim", "24.22.1-trixie-slim", "24.9.0-trixie-slim", "25.1.0-trixie-slim",
                     "24.23.0-bookworm-slim", "24-trixie-slim", "24.22.1-trixie"]  # fmt: skip
        self.assertEqual(pins.newest_node_tag(("24", "trixie"), node_tags), "24.22.1-trixie-slim")
        with self.assertRaises(pins.PinError):
            pins.newest_python_tag(("3", "13", "trixie"), ["3.14.1-slim-trixie"])

    def test_tag_without_patch_version_is_read_as_series(self):
        self.assertEqual(pins.python_series("3.13-slim-trixie"), ("3", "13", "trixie"))
        self.assertEqual(pins.node_series("24-trixie-slim"), ("24", "trixie"))
        with self.assertRaises(pins.PinError):
            pins.python_series("3.13-trixie")  # not a slim image


class CompareTests(unittest.TestCase):
    def base(self):
        return {
            "images.lock": lock(),
            "os-packages.lock": "libssl3t64=3.5.1-1\nbash=5.2.37-2\n",
            "requirements.txt": "uvicorn==0.54.0\ncertifi==2026.6.17\n",
            "package-lock.json": npm_lock(tailwindcss="3.4.17"),
        }

    def test_debian_packages_per_architecture(self):
        """Debian rebuilds some packages for only one architecture (+b1) - both versions are tracked."""
        text = "# Kopf\namd64 grep=3.11-4\narm64 grep=3.11-4+b1\namd64 bash=5.2\narm64 bash=5.2\n"
        self.assertEqual(pins.parse_os_lock(text), {"bash": "5.2", "grep": "amd64 3.11-4, arm64 3.11-4+b1"})
        self.assertEqual(pins.parse_os_lock_archs(text)["arm64"]["grep"], "3.11-4+b1")
        written = pins.os_lock_text(pins.parse_os_lock_archs(text), "20261025T040000Z")
        self.assertEqual(pins.parse_os_lock_archs(written), pins.parse_os_lock_archs(text))

    def test_os_lock_merged_from_both_platforms(self):
        """Security update: each platform pins its packages on its own runner; the parts become one lock again."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / pins.IMAGES_LOCK).write_text(lock(), encoding="utf-8")
            amd, arm = root / "os-amd64.txt", root / "os-arm64.txt"
            amd.write_text("amd64 bash=5.2\namd64 grep=3.11-4\n", encoding="utf-8")
            arm.write_text("arm64 bash=5.2\narm64 grep=3.11-4+b1\n", encoding="utf-8")
            old_root, pins.ROOT = pins.ROOT, root
            old_read = pins.read_text
            pins.read_text = lambda name, r=root: old_read(name, r)
            try:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(pins.main(["os-lock-merge", str(amd), str(arm)]), 0)
                    merged = pins.parse_os_lock_archs((root / pins.OS_LOCK).read_text(encoding="utf-8"))
                    self.assertEqual(merged["arm64"]["grep"], "3.11-4+b1")
                    self.assertEqual(set(merged), {"amd64", "arm64"})
                    self.assertEqual(pins.main(["os-lock-merge", str(amd)]), 1)  # a platform missing
                    self.assertEqual(pins.main(["os-lock-merge", str(amd), str(amd), str(arm)]), 1)  # twice
            finally:
                pins.ROOT, pins.read_text = old_root, old_read

    def test_only_new_snapshot_is_no_change(self):
        old = self.base()
        new = dict(old, **{"images.lock": lock(snapshot="20261102T040000Z")})
        changes, violations = pins.compare(old, new)
        self.assertEqual(violations, [])
        self.assertFalse(pins.has_changes(changes))

    def test_allowed_changes_with_list(self):
        old = self.base()
        new = {
            "images.lock": lock(py="python:3.13.17-slim-trixie@sha256:" + "c" * 64),
            "os-packages.lock": "libssl3t64=3.5.4-1~deb13u1\nbash=5.2.37-2\nnewpkg=1.0-1\n",
            "requirements.txt": "uvicorn==0.54.3\ncertifi==2026.10.23\n",
            "package-lock.json": npm_lock(tailwindcss="3.4.19"),
        }
        changes, violations = pins.compare(old, new)
        self.assertEqual(violations, [])
        self.assertTrue(pins.has_changes(changes))
        self.assertEqual(changes["debian"]["changed"], [("libssl3t64", "3.5.1-1", "3.5.4-1~deb13u1")])
        self.assertEqual(changes["debian"]["added"], [("newpkg", "1.0-1")])
        md = pins.changes_markdown(changes, "de")
        for text in ("Basis-Images", "3.13.16-slim-trixie", "3.13.17-slim-trixie", "libssl3t64 `3.5.1-1` → `3.5.4-1~deb13u1`",
                     "uvicorn `0.54.0` → `0.54.3`", "certifi", "tailwindcss", "nicht im Image"):  # fmt: skip
            self.assertIn(text, md)

    def test_violated_limits_stop(self):
        old = self.base()
        cases = {
            "Python image leaves": lock(py="python:3.14.1-slim-trixie@sha256:" + "c" * 64),
            "Node image leaves": lock(node="node:25.1.0-trixie-slim@sha256:" + "c" * 64),
            "without digest": lock(py="python:3.13.17-slim-trixie"),
        }
        for expected, images in cases.items():
            _, violations = pins.compare(old, dict(old, **{"images.lock": images}))
            self.assertTrue(any(expected in v for v in violations), (expected, violations))
        _, violations = pins.compare(old, dict(old, **{"requirements.txt": "uvicorn==0.55.0\ncertifi==2026.6.17\n"}))
        self.assertEqual(violations, ["python: uvicorn 0.54.0 -> 0.55.0 leaves its series"])
        _, violations = pins.compare(old, dict(old, **{"package-lock.json": npm_lock(tailwindcss="4.0.0")}))
        self.assertEqual(violations, ["npm: tailwindcss 3.4.17 -> 4.0.0 leaves its series"])


class TagTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "samonboarding").mkdir()
        (self.root / "samonboarding" / "config.py").write_text('VERSION = "1.48.0"\n', encoding="utf-8")
        self.changelog("")

    def tearDown(self):
        self.tmp.cleanup()

    def changelog(self, entries):
        text = "# Changelog\n\nIntro.\n\n" + entries + "## 1.48.0 – 2026-10-26\n- Neu\n\n## 1.47.1 – 2026-10-25\n- x\n"
        (self.root / "CHANGELOG.de.md").write_text(text, encoding="utf-8")

    def test_counter_starts_at_one_and_increases(self):
        self.assertEqual(pins.next_tag(self.root), "1.48.0-s1")
        self.assertEqual(pins.current_tag(self.root), "1.48.0")
        self.changelog("## 1.48.0-s2 – 2026-11-09\n- Sicherheit: x\n\n## 1.48.0-s1 – 2026-11-02\n- Sicherheit: x\n\n")
        self.assertEqual(pins.next_tag(self.root), "1.48.0-s3")
        self.assertEqual(pins.current_tag(self.root), "1.48.0-s2")

    def test_new_program_version_resets_the_counter(self):
        self.changelog("## 1.47.1-s4 – 2026-11-02\n- Sicherheit: x\n\n")  # belongs to the old version
        self.assertEqual(pins.next_tag(self.root), "1.48.0-s1")

    def test_version_order(self):
        order = ["1.47.1", "1.47.1-s1", "1.47.1-s2", "1.47.1-s10", "1.48.0", "1.48.0-s1", "1.49.0"]
        keys = [pins.tag_key(t) for t in order]
        self.assertEqual(keys, sorted(keys))
        self.assertIsNone(pins.tag_key("latest"))
        self.assertTrue(pins.is_highest("1.48.0-s1", ["1.48.0", "1.47.1-s3", "latest", "sha-abc"]))
        self.assertFalse(pins.is_highest("1.48.0-s1", ["1.48.0-s2"]))
        self.assertFalse(pins.is_highest("1.47.1-s5", ["1.48.0"]))

    def test_plan_release(self):
        result = pins.plan("release", False, ["1.47.1", "latest"], self.root)
        self.assertEqual(
            (result["action"], result["tag"], result["latest"], result["commit"]), ("publish", "1.48.0", True, False)
        )
        result = pins.plan("release", False, ["1.48.0", "1.47.1"], self.root)
        self.assertEqual(result["action"], "skip")  # a published tag is never overwritten

    def test_plan_security_update(self):
        result = pins.plan("security-update", True, ["1.48.0"], self.root)
        self.assertEqual(
            (result["action"], result["tag"], result["commit"], result["latest"]), ("publish", "1.48.0-s1", True, True)
        )
        # registry is ahead of the changelog (e.g. after an aborted run): still never overwrite
        self.assertEqual(pins.plan("security-update", True, ["1.48.0", "1.48.0-s1"], self.root)["tag"], "1.48.0-s2")

    def test_plan_without_change(self):
        self.assertEqual(pins.plan("security-update", False, ["1.48.0"], self.root)["action"], "nothing")
        self.changelog("## 1.48.0-s1 – 2026-11-02\n- Sicherheit: x\n\n")
        # entry already committed but image not published (push failed): catch up now
        result = pins.plan("security-update", False, ["1.48.0"], self.root)
        self.assertEqual((result["action"], result["tag"], result["commit"]), ("publish", "1.48.0-s1", False))

    def test_security_update_never_publishes_an_unreleased_version(self):
        """Code audit 2026-11b: VERSION 1.48.0 is merged but not released yet - patch day must wait for the release.
        CI hardening 2026-12: renewed pins are tested and committed (action pins), but never published."""
        result = pins.plan("security-update", True, ["1.47.1", "1.47.1-s1"], self.root)
        self.assertEqual((result["action"], result["commit"], result["latest"]), ("pins", False, False))
        self.assertFalse(result["minor_latest"])
        result = pins.plan("security-update", False, ["1.47.1", "1.47.1-s1"], self.root)
        self.assertEqual((result["action"], result["commit"]), ("nothing", False))

    def test_security_update_only_for_the_same_program(self):
        """CI hardening 2026-12: code changed since the published version -> refused (needs VERSION and a release)."""
        self.assertEqual(pins.plan("security-update", True, ["1.48.0"], self.root, [])["action"], "publish")
        with self.assertRaises(pins.PinError) as caught:
            pins.plan("security-update", True, ["1.48.0"], self.root, ["samonboarding/app.py"])
        self.assertIn("Raise VERSION", str(caught.exception))
        self.assertIn("samonboarding/app.py", str(caught.exception))
        with self.assertRaises(pins.PinError):
            pins.plan("security-update", False, ["1.48.0"], self.root, ["Dockerfile"])
        # a release is not affected
        self.assertEqual(
            pins.plan("release", False, ["1.47.1"], self.root, ["samonboarding/app.py"])["action"], "publish"
        )

    def test_program_files(self):
        for path in ("samonboarding/app.py", "Dockerfile", "requirements.in", ".dockerignore", "docker-compose.yml",
                     "samonboarding/web/manual/HANDBUCH.md", "update.sh"):  # fmt: skip
            self.assertTrue(pins.is_program_file(path), path)
        for path in ("requirements.txt", "os-packages.lock", "images.lock", "package-lock.json", "package.json",
                     ".trivyignore", "CHANGELOG.md", "CHANGELOG.de.md", "README.de.md", "docs/images/start.png",
                     ".github/workflows/build.yml", "scripts/pins.py", "tests/test_pins.py"):  # fmt: skip
            self.assertFalse(pins.is_program_file(path), path)

    def git(self, *args):
        import subprocess

        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.invalid")  # fmt: skip
        done = subprocess.run(["git", *args], cwd=self.root, env=env, capture_output=True, text=True, check=True)
        return done.stdout.strip()

    @unittest.skipUnless(shutil.which("git"), "git is not in the image")
    def test_program_changes_since_the_published_commit(self):
        self.git("init", "-q")
        (self.root / "requirements.txt").write_text("a==1\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "release")
        published = self.git("rev-parse", "HEAD")
        (self.root / "requirements.txt").write_text("a==2\n", encoding="utf-8")
        (self.root / "CHANGELOG.de.md").write_text("x\n", encoding="utf-8")
        self.git("commit", "-q", "-am", "security update")
        self.assertEqual(pins.program_changes_since(published, root=self.root), [])
        (self.root / "samonboarding" / "config.py").write_text('VERSION = "1.48.0"\nX = 1\n', encoding="utf-8")
        self.git("commit", "-q", "-am", "code")
        self.assertEqual(pins.program_changes_since(published, root=self.root), ["samonboarding/config.py"])
        with self.assertRaises(pins.PinError):
            pins.program_changes_since("0" * 40, root=self.root)
        # without a revision label: the tag of the release
        self.git("tag", "v1.48.0", published)
        with mock.patch.object(pins, "image_revision", lambda image, tag: None):
            self.assertEqual(pins.published_revision("ghcr.io/x/y", "1.48.0", self.root), published)
            self.assertIsNone(pins.published_revision("ghcr.io/x/y", "1.49.0", self.root))

    def test_plan_command_refuses_a_changed_program(self):
        with (
            mock.patch.object(pins, "registry_tags", lambda image: ["1.48.0"]),
            mock.patch.object(pins, "program_version", lambda root=None: "1.48.0"),
            mock.patch.object(pins, "published_revision", lambda image, version: "a" * 40),
            mock.patch.object(pins, "program_changes_since", lambda rev: ["samonboarding/app.py"]),
            mock.patch.object(pins, "ROOT", self.root),
        ):
            code, _, err = run_main("plan", "--mode", "security-update", "--changed", "true", "--image", "ghcr.io/x/y")
            self.assertEqual(code, 1)
            self.assertIn("Security update refused", err)
            self.assertEqual(run_main("plan", "--mode", "release", "--image", "ghcr.io/x/y")[0], 0)  # skip
            with mock.patch.object(pins, "published_revision", lambda image, version: None):
                code, _, err = run_main("plan", "--mode", "security-update", "--changed", "true", "--image", "i")
            self.assertEqual(code, 1)
            self.assertIn("is unknown", err)

    @unittest.skipUnless(shutil.which("git"), "git is not in the image")
    def test_bundle_of_a_dry_run_is_the_diff(self):
        """CI hardening 2026-12: only the differences go into the notices (the hashed files would not fit)."""
        import base64
        import gzip
        import re

        self.git("init", "-q")
        (self.root / "requirements.txt").write_text("a==1 \\\n    --hash=sha256:" + "a" * 64 + "\n" * 2000)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        with mock.patch.object(pins, "ROOT", self.root), mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            self.assertIn("no change", run_main("bundle")[1])
            (self.root / "requirements.txt").write_text("a==2 \\\n    --hash=sha256:" + "b" * 64 + "\n" * 2000)
            code, out, _ = run_main("bundle")
        self.assertEqual(code, 0)
        parts = re.findall(r"^::notice title=pins bundle \d+/\d+ \(git diff, gzip, base64\)::(.*)$", out, re.M)
        self.assertEqual(len(parts), 1)
        diff = gzip.decompress(base64.b64decode("".join(parts))).decode()
        self.assertIn("-a==1", diff)
        self.assertIn("+a==2", diff)

    def test_revision_label_of_the_published_image(self):
        index = {"manifests": [{"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
                               {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}},
                               {"digest": "sha256:att", "platform": {"os": "unknown", "architecture": "unknown"}}]}  # fmt: skip
        blobs = {
            "https://ghcr.io/v2/x/y/manifests/1.48.0": index,
            "https://ghcr.io/v2/x/y/manifests/sha256:amd": {"config": {"digest": "sha256:cfg"}},
            "https://ghcr.io/v2/x/y/blobs/sha256:cfg": {"config": {"Labels": {pins.REVISION_LABEL: "c" * 40}}},
        }
        seen = []

        def get(url, headers):
            seen.append(url)
            return json.dumps(blobs[url]).encode()

        self.assertEqual(pins.image_revision("ghcr.io/X/y", "1.48.0", get), "c" * 40)
        self.assertNotIn("https://ghcr.io/v2/x/y/manifests/sha256:arm", seen)  # the amd64 part
        blobs["https://ghcr.io/v2/x/y/blobs/sha256:cfg"] = {"config": {"Labels": {pins.REVISION_LABEL: "main"}}}
        self.assertIsNone(pins.image_revision("ghcr.io/x/y", "1.48.0", get))

    def test_tag_x_y_for_newest_of_series(self):
        result = pins.plan("security-update", True, ["1.48.0"], self.root)
        self.assertEqual((result["minor"], result["minor_latest"]), ("1.48", True))
        # a security update for an older series gets "1.47" - but only if it is the newest there
        self.assertTrue(pins.plan("release", False, ["1.49.0", "1.47.1"], self.root)["minor_latest"])
        self.assertFalse(pins.plan("release", False, ["1.48.0"], self.root)["minor_latest"])  # skip: nothing

    def test_latest_only_for_highest_version(self):
        result = pins.plan("security-update", True, ["1.48.0", "1.49.0"], self.root)
        self.assertEqual(result["action"], "publish")
        self.assertFalse(result["latest"])

    def test_release_text_from_changelog(self):
        changes = {"images": [], "debian": {"changed": [["openssl", "3.5.1-1", "3.5.4-1"]], "added": [], "removed": []},
                   "python": {"changed": [], "added": [], "removed": []}, "npm": {"changed": [], "added": [], "removed": []}}  # fmt: skip
        for lang, name in pins.CHANGELOGS.items():
            path = self.root / name
            text = (
                path.read_text(encoding="utf-8") if path.exists() else "# Changelog\n\n## 1.48.0 – 2026-10-26\n- New\n"
            )
            path.write_text(pins.insert_changelog(text, pins.changelog_entry("1.48.0-s1", changes, lang, "2026-11-02")))
        notes = pins.release_notes("1.48.0-s1", "ghcr.io/x/y", self.root)
        self.assertTrue(notes.startswith("Security update: same program"))
        self.assertLess(notes.index("Security: security update"), notes.index("**Deutsch**"))  # English first
        self.assertIn("openssl `3.5.1-1` → `3.5.4-1`", notes)
        self.assertIn("**Deutsch**", notes)
        self.assertIn("Sicherheit: Sicherheitsupdate ohne Programmänderung", notes)
        self.assertIn("Security: security update without program changes", notes)
        self.assertIn("`ghcr.io/x/y:1.48.0-s1`", notes)
        self.assertNotIn("## 1.48.0 ", notes)  # only its own entry
        self.assertIn("New program version", pins.release_notes("1.48.0", "ghcr.io/x/y", self.root))
        with self.assertRaises(pins.PinError):
            pins.release_notes("1.48.0-s2", "ghcr.io/x/y", self.root)
        self.assertEqual(pins.changelog_section("## 1.4.10 – x\n- a\n## 1.4.1 – y\n- b\n", "1.4.1"), "- b")

    def test_changelog_entry_shown_as_security_update(self):
        changes = {"images": [], "debian": {"changed": [["openssl", "3.5.1-1", "3.5.4-1"]], "added": [], "removed": []},
                   "python": {"changed": [], "added": [], "removed": []}, "npm": {"changed": [], "added": [], "removed": []}}  # fmt: skip
        text = (self.root / "CHANGELOG.de.md").read_text(encoding="utf-8")
        new = pins.insert_changelog(text, pins.changelog_entry("1.48.0-s1", changes, "de", "2026-11-02"))
        self.assertTrue(new.startswith("# Changelog\n\nIntro.\n\n## 1.48.0-s1 – 2026-11-02\n"))
        entries = news.parse(new)
        self.assertEqual(entries[0]["version"], "1.48.0-s1")
        self.assertEqual(entries[0]["items"][0]["kind"], "security")
        self.assertIn("openssl `3.5.1-1` → `3.5.4-1`", entries[0]["items"][1]["sub"])
        self.assertEqual(entries[1]["version"], "1.48.0")
        en = pins.changelog_entry("1.48.0-s1", changes, "en", "2026-11-02")
        self.assertIn("Security: security update without program changes", en)


FINDINGS = {
    "Results": [
        {
            "Target": "samonboarding (debian 13)",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-1", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"},
                {"VulnerabilityID": "CVE-1", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"},
                {"VulnerabilityID": "CVE-2", "PkgName": "libx", "InstalledVersion": "1", "FixedVersion": "", "Severity": "CRITICAL"},
                {"VulnerabilityID": "CVE-3", "PkgName": "liby", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "MEDIUM"},
                {"VulnerabilityID": "CVE-4", "PkgName": "libz", "InstalledVersion": "1", "FixedVersion": "3", "Severity": "CRITICAL"},
            ],
        }
    ]
}  # fmt: skip


class TrivyTests(unittest.TestCase):
    def test_only_high_critical_with_fix_counts(self):
        found = pins.trivy_findings(FINDINGS)
        self.assertEqual(len(found), 2)
        self.assertTrue(found[0].startswith("HIGH CVE-1 openssl 1 -> 2"))
        self.assertTrue(found[1].startswith("CRITICAL CVE-4 libz 1 -> 3"))
        self.assertEqual(pins.trivy_findings({"Results": [{"Target": "x"}]}), [])

    def test_trivyignore_needs_reason_and_expiry(self):
        today = dt.date(2026, 10, 25)
        good = (
            "# Kopf\n\n# libfoo: nur im Druckdienst, der nie laeuft - geprueft 2026-10-25\nCVE-2026-1 exp:2027-01-31\n"
        )
        self.assertEqual(pins.trivyignore_problems(good, today), [])
        # the repository's own file: checked on the day of its newest automatic entry (they start on real days;
        # whether they have expired is the job of the scan, not of this test)
        own = (ROOT / ".trivyignore").read_text(encoding="utf-8")
        dates = r"# automatic (\d{4}-\d{2}-\d{2})|# resolved: \S+ pkg:\S+ since:(\d{4}-\d{2}-\d{2})"
        days = [dt.date.fromisoformat(a or b) for a, b in re.findall(dates, own)]  # also the history
        self.assertEqual(pins.trivyignore_problems(own, max([today, *days])), [])
        problems = pins.trivyignore_problems(
            "# Grund\nCVE-2026-1\n\nCVE-2026-2 exp:2027-01-31\n# Grund\nCVE-3 exp:2028-06-01\n", today
        )
        self.assertEqual(len(problems), 3)
        self.assertIn("expiry date", problems[0])
        self.assertIn("reason is missing", problems[1])
        self.assertIn("more than a year", problems[2])

    def fake_trivy(self, report, code=0):
        """Simulated Trivy: writes the report to wherever --output points."""
        bindir = Path(self.tmp.name) / "bin"
        bindir.mkdir(exist_ok=True)
        (Path(self.tmp.name) / "report.json").write_text(json.dumps(report), encoding="utf-8")
        script = bindir / "trivy"
        script.write_text(
            "#!/bin/sh\n"
            f'[ "{code}" = 0 ] || {{ echo "db download failed" >&2; exit {code}; }}\n'
            'while [ $# -gt 0 ]; do [ "$1" = --output ] && out="$2"; shift; done\n'
            f'cp "{self.tmp.name}/report.json" "$out"\n',
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        return str(bindir)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.environ.get("PATH", "")

    def tearDown(self):
        os.environ["PATH"] = self.path
        self.tmp.cleanup()

    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_flow_with_simulated_trivy(self):
        os.environ["PATH"] = self.fake_trivy(FINDINGS) + os.pathsep + self.path
        code, out, err = run_main("scan", "samonboarding:test", "--label", "1.48.0-s1 amd64", "--hint", "Abhilfe: X")
        self.assertEqual(code, 1)  # release stopped
        self.assertIn("Trivy found 2 vulnerabilities", out)  # cause readable in the run
        self.assertIn("CVE-4", err)
        self.assertIn("Abhilfe: X", err)

        os.environ["PATH"] = (
            self.fake_trivy({"Results": [{"Target": "x", "Vulnerabilities": []}]}) + os.pathsep + self.path
        )
        code, out, _ = run_main("scan", "samonboarding:test")
        self.assertEqual(code, 0)
        self.assertIn("no HIGH/CRITICAL", out)

        os.environ["PATH"] = self.fake_trivy({}, code=2) + os.pathsep + self.path
        code, _, err = run_main("scan", "samonboarding:test")
        self.assertEqual(code, 1)  # Trivy itself failed: publish nothing in that case either
        self.assertIn("could not scan", err)


HEAD = "# Kopf\n#\n# Empty = nothing is ignored.\n"
MANUAL = "# libfoo: nur im Druckdienst - geprueft 2026-11-01\nCVE-M exp:2027-03-01\n"
ZSTD = {
    "VulnerabilityID": "CVE-Z",
    "PkgName": "libzstd1",
    "InstalledVersion": "1.5.7+dfsg-1",
    "FixedVersion": "1.5.7+dfsg-1+deb13u1",
    "Severity": "HIGH",
}
SSL = {
    "VulnerabilityID": "CVE-S",
    "PkgName": "libssl3t64",
    "InstalledVersion": "3.5.1-1",
    "FixedVersion": "3.5.1-1+deb13u2",
    "Severity": "CRITICAL",
}
PYPKG = {"VulnerabilityID": "CVE-P", "PkgName": "cryptography", "InstalledVersion": "46.0.1",
         "FixedVersion": "46.0.2", "Severity": "HIGH"}  # fmt: skip


def report(*vulns):
    return {"Results": [{"Target": "img (debian 13.8)", "Vulnerabilities": list(vulns)}]}


class TemporaryExceptionTests(unittest.TestCase):
    """Automatic temporary exceptions: fix announced, but not installable in the build yet (2026-11)."""

    today = dt.date(2026, 11, 25)

    def needed(self, *vulns):
        found = pins.trivy_vulns(report(*vulns))
        return pins.auto_needed({"kept": {}, "expired": {}, "new": {(v["id"], v["pkg"]): [v] for v in found}})

    def test_new_exception_high_14_critical_7_days(self):
        text = pins.apply_auto_exceptions(HEAD + "\n" + MANUAL, self.needed(ZSTD, SSL), self.today)
        entries = {e["id"]: e for e in pins.trivyignore_entries(text)}
        self.assertEqual(entries["CVE-Z"]["exp"], dt.date(2026, 12, 9))
        self.assertEqual(entries["CVE-S"]["exp"], dt.date(2026, 12, 2))
        self.assertTrue(entries["CVE-Z"]["auto"] and entries["CVE-S"]["auto"])
        self.assertFalse(entries["CVE-M"]["auto"])  # the manual part stays as it is
        self.assertIn("libzstd1 1.5.7+dfsg-1 (fix 1.5.7+dfsg-1+deb13u1)", entries["CVE-Z"]["reason"])
        self.assertTrue(text.startswith(HEAD + "\n" + MANUAL))
        self.assertEqual(pins.trivyignore_problems(text, self.today), [])  # reason and expiry date: like by hand
        self.assertEqual(pins.manual_trivyignore(text).strip(), (HEAD + "\n" + MANUAL).strip())

    def test_never_extended_removed_when_fixed_never_renewed_after_expiry(self):
        first = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        later = pins.apply_auto_exceptions(first, self.needed(ZSTD), self.today + dt.timedelta(days=10))
        self.assertEqual(later, first)  # same date, same reason - the time limit is never extended
        fixed = pins.apply_auto_exceptions(first, {}, self.today + dt.timedelta(days=3))
        self.assertEqual(pins.active_auto_exceptions(fixed, self.today), [])  # fix in the build: entry gone …
        self.assertEqual(  # … but its dates are remembered (history)
            [(h["id"], h["pkg"], h["since"], h["exp"]) for h in pins.history_records(fixed)],
            [("CVE-Z", "libzstd1", self.today, dt.date(2026, 12, 9))],
        )
        self.assertEqual(pins.trivyignore_problems(fixed, self.today), [])
        after = pins.apply_auto_exceptions(first, self.needed(ZSTD), self.today + dt.timedelta(days=15))
        self.assertEqual(after, first)  # expired but still found: stays as it is (never a fresh date), scan stops
        on_expiry_day = self.today + dt.timedelta(days=14)
        groups = pins.classify_vulns(pins.trivy_vulns(report(ZSTD)), pins.trivyignore_entries(first), on_expiry_day)
        # like Trivy: from the expiry date on it counts again
        self.assertEqual(set(groups["expired"]), {("CVE-Z", "libzstd1")})
        self.assertEqual(pins.apply_auto_exceptions(first, pins.auto_needed(groups), on_expiry_day), first)
        manual_expired = HEAD + "\n# geprueft\nCVE-Z exp:2026-11-01\n"
        self.assertNotIn("automatic", pins.apply_auto_exceptions(manual_expired, self.needed(ZSTD), self.today))
        manual_valid = HEAD + "\n# geprueft\nCVE-Z exp:2027-01-01\n"
        self.assertNotIn("automatic", pins.apply_auto_exceptions(manual_valid, self.needed(ZSTD), self.today))

    def test_severity_raised_shortens_and_hand_edits_are_refused(self):
        first = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        critical = dict(ZSTD, Severity="CRITICAL")
        raised = pins.apply_auto_exceptions(first, self.needed(critical), self.today + dt.timedelta(days=3))
        entry = pins.trivyignore_entries(raised)[0]
        self.assertEqual((entry["exp"], entry["severity"]), (dt.date(2026, 12, 2), "CRITICAL"))  # 7 days from the start
        self.assertEqual(pins.trivyignore_problems(raised, self.today), [])
        extended = first.replace("CVE-Z pkg:libzstd1 exp:2026-12-09", "CVE-Z pkg:libzstd1 exp:2027-06-01")
        self.assertIn("longer than 14 days", pins.trivyignore_problems(extended, self.today)[0])
        by_hand_below = first + "\n# geprueft\nCVE-Q exp:2027-01-01\n"
        self.assertIn("move it above", pins.trivyignore_problems(by_hand_below, self.today)[0])
        # a reason by hand that happens to start like an automatic one, above the line, stays a manual exception
        manual = HEAD + "\n# automatic backup tool: never runs - checked\nCVE-B exp:2027-01-01\n"
        self.assertFalse(pins.trivyignore_entries(manual)[0]["auto"])
        self.assertIn("CVE-B exp:2027-01-01", pins.apply_auto_exceptions(manual, {}, self.today))

    def test_classify(self):
        text = HEAD + "\n# geprueft\nCVE-S exp:2026-11-01\n\n# geprueft\nCVE-P exp:2027-01-01\n"
        text = pins.apply_auto_exceptions(text, self.needed(ZSTD), self.today)
        groups = pins.classify_vulns(
            pins.trivy_vulns(report(ZSTD, SSL, PYPKG)), pins.trivyignore_entries(text), self.today
        )
        self.assertEqual(
            (set(groups["kept"]), set(groups["expired"]), set(groups["new"])),
            ({("CVE-Z", "libzstd1")}, {("CVE-S", "libssl3t64")}, set()),
        )
        later = self.today + dt.timedelta(days=15)
        groups = pins.classify_vulns(pins.trivy_vulns(report(ZSTD)), pins.trivyignore_entries(text), later)
        self.assertEqual(set(groups["expired"]), {("CVE-Z", "libzstd1")})

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.environ.get("PATH", "")

    def tearDown(self):
        os.environ["PATH"] = self.path
        self.tmp.cleanup()

    fake_trivy = TrivyTests.fake_trivy

    def scan(self, ignore, vulns, *argv):
        os.environ["PATH"] = self.fake_trivy(report(*vulns)) + os.pathsep + self.path
        with (
            mock.patch.object(pins, "read_text", lambda name, root=None: ignore),
            mock.patch.object(pins.dt, "date", wraps=dt.date) as fake_date,
        ):
            fake_date.today.return_value = self.today
            return run_main("scan", "img", *argv)

    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_release_and_security_update_do_not_stop_but_record(self):
        out_file = Path(self.tmp.name) / "auto.json"
        code, out, _ = self.scan(HEAD, [ZSTD], "--auto-out", str(out_file))
        self.assertEqual(code, 0)
        self.assertIn("temporary exception", out)
        self.assertEqual(json.loads(out_file.read_text())["CVE-Z libzstd1"]["severity"], "HIGH")
        # an expired exception always stops - also the security update
        expired = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today - dt.timedelta(days=20))
        code, _, err = self.scan(expired, [ZSTD], "--auto-out", str(out_file))
        self.assertEqual(code, 1)
        self.assertIn("expired", err)

    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_strict_scan_respects_valid_exception(self):
        valid = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today - dt.timedelta(days=2))
        code, out, _ = self.scan(valid, [ZSTD])
        self.assertEqual(code, 0)
        self.assertIn("Temporary exception until 2026-12-07", out)
        code, _, err = self.scan(valid, [ZSTD, SSL])
        self.assertEqual(code, 1)  # a finding without an exception still stops
        self.assertIn("CVE-S", err)

    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_pull_request_only_stops_for_what_it_brings_in(self):
        old = {
            "os-packages.lock": "amd64 libzstd1=1.5.7+dfsg-1\narm64 libzstd1=1.5.7+dfsg-1\n",
            "requirements.txt": "cryptography==46.0.0\n",
        }
        with mock.patch.object(pins, "git_show", lambda rev, name: old.get(name, "")):
            pins.inherited.__dict__.pop("cache", None)
            code, out, _ = self.scan(HEAD, [ZSTD], "--inherited-from", "HEAD^1")
            self.assertEqual(code, 0)  # same version already on main: the security update there handles it
            self.assertIn("already on main", out)
            code, _, err = self.scan(HEAD, [ZSTD, PYPKG], "--inherited-from", "HEAD^1")
            self.assertEqual(code, 1)  # cryptography 46.0.1 is new in this pull request
            self.assertIn("CVE-P", err)
            self.assertNotIn("CVE-Z", err.split("vulnerabilities")[1].split("\n", 1)[1])
            # an exception is per CVE: another package with the same CVE that the PR brings in still stops it
            valid = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
            other = dict(ZSTD, PkgName="zstd", InstalledVersion="1.5.7+dfsg-1")
            code, _, err = self.scan(valid, [ZSTD, other], "--inherited-from", "HEAD^1")
            self.assertEqual(code, 1)
            self.assertIn("CVE-Z zstd", err)
        pins.inherited.__dict__.pop("cache", None)

    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_report_only_for_the_daily_start(self):
        valid = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        self.assertEqual(self.scan(valid, [ZSTD], "--report-only")[0], 3)  # behind an exception: try again
        self.assertEqual(self.scan(HEAD, [], "--report-only")[0], 0)
        self.assertEqual(self.scan(HEAD + "\n# geprueft\nCVE-Z exp:2027-01-01\n", [], "--report-only")[0], 0)

    def test_trivyignore_auto_command_and_release_notes(self):
        root = Path(self.tmp.name)
        (root / ".trivyignore").write_text(HEAD, encoding="utf-8")
        for lang, name in pins.CHANGELOGS.items():
            (root / name).write_text(f"# Changelog\n\n## 2.11.0 – 2026-11-23\n- Eintrag {lang}\n", encoding="utf-8")
        parts = []
        for n, vuln in enumerate((ZSTD, SSL)):
            path = root / f"auto-{n}.json"
            path.write_text(json.dumps(self.needed(vuln)), encoding="utf-8")
            parts.append(str(path))
        with mock.patch.object(pins, "ROOT", root):
            code, out, _ = run_main("trivyignore-auto", *parts, str(root / "missing.json"))
            self.assertEqual(code, 0)
            self.assertIn("2 automatic temporary exception(s)", out)
            text = (root / ".trivyignore").read_text(encoding="utf-8")
            self.assertIn("CVE-Z pkg:libzstd1 exp:", text)
            self.assertIn("CVE-S pkg:libssl3t64 exp:", text)
            notes = pins.release_notes("2.11.0", "ghcr.io/x/samonboarding", root)
            self.assertIn("Temporary exceptions", notes)
            self.assertIn("CVE-S", notes)
            code, out, _ = run_main("trivyignore-auto")  # nothing found any more: removed
            self.assertEqual(pins.active_auto_exceptions((root / ".trivyignore").read_text(encoding="utf-8")), [])
            self.assertNotIn("Temporary exceptions", pins.release_notes("2.11.0", "ghcr.io/x/samonboarding", root))


class ExceptionHistoryTests(unittest.TestCase):
    """CI hardening 2026-12: a time limit per (CVE, package), remembered after the fix, never restarted."""

    today = dt.date(2026, 11, 25)
    needed = TemporaryExceptionTests.needed

    def test_a_finding_that_comes_back_keeps_its_old_time_limit(self):
        first = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        gone = pins.apply_auto_exceptions(first, {}, self.today + dt.timedelta(days=1))  # fixed for a day
        back = pins.apply_auto_exceptions(gone, self.needed(ZSTD), self.today + dt.timedelta(days=5))
        entry = pins.active_auto_exceptions(back, self.today)[0]
        self.assertEqual((entry["since"], entry["exp"]), (self.today, dt.date(2026, 12, 9)))  # not a fresh window
        self.assertEqual(pins.history_records(back), [])  # active again, not twice
        late = pins.apply_auto_exceptions(gone, self.needed(ZSTD), self.today + dt.timedelta(days=30))
        self.assertEqual(pins.trivyignore_entries(late)[0]["exp"], dt.date(2026, 12, 9))  # expired: scan stops
        groups = pins.classify_vulns(
            pins.trivy_vulns(report(ZSTD)), [], self.today + dt.timedelta(days=30), pins.history_records(gone)
        )
        self.assertEqual(set(groups["expired"]), {("CVE-Z", "libzstd1")})
        groups = pins.classify_vulns(
            pins.trivy_vulns(report(ZSTD)), [], self.today + dt.timedelta(days=2), pins.history_records(gone)
        )
        self.assertEqual(set(groups["kept"]), {("CVE-Z", "libzstd1")})  # still within its one window

    def test_older_entry_without_pkg_moves_to_the_history(self):
        """2.11.2 wrote entries without pkg; once fixed they must become history, not vanish (the release check would
        call that "removed by hand" - it stopped the 2.12.0 release)."""
        old = (
            HEAD + "\n# --- Automatic temporary exceptions (written by the security update and the release - do not "
            "edit) ---\n\n# automatic 2026-11-25: HIGH libssl3t64 3.5.9-1 (fix 3.5.10-1) - fixed version not "
            "installable in the build yet\nCVE-O exp:2026-12-09\n"
        )
        fixed = pins.apply_auto_exceptions(old, {}, self.today + dt.timedelta(days=1))
        self.assertIn("# resolved: CVE-O pkg:* since:2026-11-25 exp:2026-12-09 HIGH", fixed)
        self.assertEqual(pins.trivyignore_problems(fixed, self.today + dt.timedelta(days=1), base=old), [])
        # it comes back: same window, not a fresh one
        ssl = dict(ZSTD, VulnerabilityID="CVE-O", PkgName="libssl3t64")
        groups = pins.classify_vulns(
            pins.trivy_vulns(report(ssl)), [], self.today + dt.timedelta(days=20), pins.history_records(fixed)
        )
        self.assertEqual(set(groups["expired"]), {("CVE-O", "libssl3t64")})

    def test_a_returning_finding_finds_an_older_entry_in_the_history(self):
        """An older exception without pkg: is kept as "pkg:*" in the history. If the finding comes back (now with a
        package), it must keep the old dates - not start a fresh time limit."""
        today = dt.date(2026, 12, 5)
        old = HEAD.rstrip("\n") + (
            "\n\n# --- Automatic temporary exceptions (written by the security update - do not edit) ---\n\n"
            "# Resolved automatic exceptions (kept with their dates so that a time limit is never restarted):\n"
            "# resolved: CVE-2026-107494 pkg:* since:2026-12-05 exp:2026-12-19 HIGH\n"
        )
        vuln = {"id": "CVE-2026-107494", "pkg": "libssl3t64", "severity": "HIGH", "packages": ["libssl3t64 x"]}
        back = pins.apply_auto_exceptions(old, {("CVE-2026-107494", "libssl3t64"): vuln}, dt.date(2026, 12, 10))
        entry = [e for e in pins.trivyignore_entries(back) if e["auto"]][0]
        self.assertEqual((entry["since"], entry["exp"]), (today, dt.date(2026, 12, 19)))
        self.assertEqual(pins.history_records(back), [])  # active again, not listed twice
        self.assertEqual(pins.trivyignore_problems(back, dt.date(2026, 12, 10), base=old), [])
        # but a fresh window for it (new dates) is still refused
        fresh = back.replace("# automatic 2026-12-05:", "# automatic 2026-12-10:").replace(
            "exp:2026-12-19", "exp:2026-12-24"
        )
        problems = pins.trivyignore_problems(fresh, dt.date(2026, 12, 10), base=old)
        self.assertTrue(any("first date changed" in p for p in problems), problems)

    def test_history_is_forgotten_90_days_after_expiry(self):
        first = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        gone = pins.apply_auto_exceptions(first, {}, self.today)
        exp = dt.date(2026, 12, 9)
        kept = pins.apply_auto_exceptions(gone, {}, exp + dt.timedelta(days=pins.HISTORY_DAYS))
        self.assertEqual(len(pins.history_records(kept)), 1)
        pruned = pins.apply_auto_exceptions(gone, {}, exp + dt.timedelta(days=pins.HISTORY_DAYS + 1))
        self.assertEqual(pins.history_records(pruned), [])
        self.assertEqual(pruned.strip(), HEAD.strip())

    def test_per_package(self):
        """An exception for libzstd1 does not cover another package with the same CVE."""
        valid = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        other = dict(ZSTD, PkgName="zstd")
        groups = pins.classify_vulns(pins.trivy_vulns(report(ZSTD, other)), pins.trivyignore_entries(valid), self.today)
        self.assertEqual(set(groups["kept"]), {("CVE-Z", "libzstd1")})
        self.assertEqual(set(groups["new"]), {("CVE-Z", "zstd")})
        both = pins.apply_auto_exceptions(valid, self.needed(ZSTD, other), self.today + dt.timedelta(days=4))
        entries = {e["pkg"]: e for e in pins.trivyignore_entries(both)}
        self.assertEqual(entries["libzstd1"]["exp"], dt.date(2026, 12, 9))  # unchanged
        self.assertEqual(entries["zstd"]["exp"], dt.date(2026, 12, 13))  # its own window
        # an older entry without pkg still covers every package (and keeps its dates)
        legacy = HEAD + "\n" + pins.AUTO_HEADER + "\n\n# automatic 2026-11-25: HIGH libzstd1 x\nCVE-Z exp:2026-12-09\n"
        groups = pins.classify_vulns(pins.trivy_vulns(report(other)), pins.trivyignore_entries(legacy), self.today)
        self.assertEqual(set(groups["kept"]), {("CVE-Z", "zstd")})
        renewed = pins.apply_auto_exceptions(legacy, self.needed(other), self.today + dt.timedelta(days=3))
        self.assertIn("CVE-Z pkg:zstd exp:2026-12-09", renewed)

    def test_check_refuses_future_dates_and_hand_edits_against_the_base(self):
        base = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        later = self.today + dt.timedelta(days=2)
        self.assertEqual(pins.trivyignore_problems(base, later, base=base), [])
        future = base.replace("# automatic 2026-11-25:", "# automatic 2026-11-30:")
        self.assertIn("starts in the future", " ".join(pins.trivyignore_problems(future, later)))
        moved = base.replace("# automatic 2026-11-25:", "# automatic 2026-11-26:").replace(
            "exp:2026-12-09", "exp:2026-12-10"
        )
        self.assertEqual(pins.trivyignore_problems(moved, later), [])  # alone it looks fine …
        problems = " ".join(pins.trivyignore_problems(moved, later, base=base))
        self.assertIn("first date changed", problems)  # … but not compared with main
        removed = pins.apply_auto_exceptions(base, {}, later)
        self.assertEqual(pins.trivyignore_problems(removed, later, base=base), [])  # fixed: moved to the history
        by_hand = HEAD
        self.assertIn("removed by hand", " ".join(pins.trivyignore_problems(by_hand, later, base=base)))
        self.assertIn("removed by hand", " ".join(pins.trivyignore_problems(by_hand, later, base=removed)))
        forgotten = self.today + dt.timedelta(days=14 + pins.HISTORY_DAYS + 1)
        self.assertEqual(pins.trivyignore_problems(by_hand, forgotten, base=removed), [])
        raised = pins.apply_auto_exceptions(base, self.needed(dict(ZSTD, Severity="CRITICAL")), later)
        self.assertEqual(pins.trivyignore_problems(raised, later, base=base), [])  # shorter: allowed
        back = pins.apply_auto_exceptions(removed, self.needed(ZSTD), later)
        self.assertEqual(pins.trivyignore_problems(back, later, base=removed), [])
        manual_pkg = HEAD + "\n# geprueft\nCVE-M pkg:libfoo exp:2027-03-01\n"
        self.assertIn("only in the automatic part", " ".join(pins.trivyignore_problems(manual_pkg, self.today)))

    def test_check_command_compares_with_the_base_revision(self):
        base = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today)
        extended = base.replace("exp:2026-12-09", "exp:2026-12-08").replace(
            "# automatic 2026-11-25", "# automatic 2026-11-24"
        )
        with (
            mock.patch.object(pins, "read_text", lambda name, root=None: extended),
            mock.patch.object(pins, "git_show", lambda rev, name: base),
            mock.patch.object(pins, "git_rev_exists", lambda rev: True),
        ):
            self.assertEqual(run_main("trivyignore-check")[0], 0)
            code, _, err = run_main("trivyignore-check", "--base", "HEAD^1")
        self.assertEqual(code, 1)
        self.assertIn("first date changed", err)
        with mock.patch.object(pins, "git_rev_exists", lambda rev: False):
            code, _, err = run_main("trivyignore-check", "--base", "HEAD^1")
        self.assertEqual(code, 1)
        self.assertIn("fetch-depth", err)


class ExpiredExceptionTests(unittest.TestCase):
    """CI hardening 2026-12: one expired exception must not block every other security fix."""

    today = dt.date(2026, 11, 25)
    needed = TemporaryExceptionTests.needed
    setUp = TemporaryExceptionTests.setUp
    tearDown = TemporaryExceptionTests.tearDown
    fake_trivy = TrivyTests.fake_trivy
    scan = TemporaryExceptionTests.scan

    def baseline(self, *keys, scanned=True):
        path = Path(self.tmp.name) / "baseline.json"
        path.write_text(json.dumps({"scanned": scanned, "findings": [list(k) for k in keys]}), encoding="utf-8")
        return str(path)

    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_published_anyway_when_no_worse_than_the_published_image(self):
        expired = pins.apply_auto_exceptions(HEAD, self.needed(ZSTD), self.today - dt.timedelta(days=20))
        out = Path(self.tmp.name) / "auto.json"
        gone = Path(self.tmp.name) / "expired.json"
        same = self.baseline(("CVE-Z", "libzstd1"), ("CVE-S", "libssl3t64"))
        code, out_text, _ = self.scan(
            expired, [ZSTD], "--auto-out", str(out), "--baseline", same, "--expired-out", str(gone)
        )
        self.assertEqual(code, 0)
        self.assertIn("Exception expired: CVE-Z (libzstd1)", out_text)
        self.assertEqual(len(json.loads(gone.read_text())), 1)
        code, _, err = run_main("expired-check", str(gone), str(Path(self.tmp.name) / "missing.json"))
        self.assertEqual(code, 1)  # published, but the run stays red and names it
        self.assertIn("CVE-Z libzstd1", err)
        # the renewed image has something the published one has not: stop as before
        for baseline in (self.baseline(("CVE-S", "libssl3t64")), self.baseline(scanned=False), str(out) + ".none"):
            code, _, err = self.scan(expired, [ZSTD], "--auto-out", str(out), "--baseline", baseline)
            self.assertEqual(code, 1, baseline)
            self.assertIn("expired", err)
        # strict scan (final image of a security update): a finding without any exception still stops
        code, _, err = self.scan(expired, [ZSTD, SSL], "--baseline", same, "--expired-out", str(gone))
        self.assertEqual(code, 1)
        self.assertIn("CVE-S", err)
        self.assertEqual(run_main("expired-check", str(Path(self.tmp.name) / "missing.json"))[0], 0)

    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_findings_out_for_the_baseline(self):
        path = Path(self.tmp.name) / "findings.json"
        code, _, _ = self.scan(HEAD, [ZSTD, SSL], "--report-only", "--findings-out", str(path))
        self.assertEqual(code, 3)
        self.assertEqual(pins.read_baseline(str(path)), {("CVE-Z", "libzstd1"), ("CVE-S", "libssl3t64")})
        self.assertIsNone(pins.read_baseline(str(path) + ".missing"))


class TrivyCommandTests(unittest.TestCase):
    def test_no_config_from_the_working_directory_and_platform(self):
        cmd = pins.trivy_command("published:arm64", "/tmp/i", "/tmp/o", "linux/arm64")
        self.assertEqual(cmd[cmd.index("--config") + 1], "/dev/null")
        self.assertEqual(cmd[cmd.index("--platform") + 1], "linux/arm64")
        self.assertEqual(cmd[-1], "published:arm64")
        self.assertNotIn("--platform", pins.trivy_command("x", "/tmp/i", "/tmp/o"))


class HashTests(unittest.TestCase):
    """CI hardening 2026-12: every Python package installed with --require-hashes."""

    SDIST = "a" * 64
    WHEEL = "b" * 64
    LATER = "c" * 64

    def fetch(self, files):
        calls = []

        def fetch(url):
            calls.append(url)
            return {"urls": [{"filename": f, "digests": {"sha256": h}} for f, h in files]}, {}

        return fetch, calls

    def test_requirements_with_hash_lines(self):
        text = f"# head\nfoo==1.0 \\\n    --hash=sha256:{self.SDIST} \\\n    --hash=sha256:{self.WHEEL}\nbar==2.0\n"
        entries = pins.requirement_entries(text)
        self.assertEqual(entries["foo"], ("foo", "1.0", [self.SDIST, self.WHEEL]))
        self.assertEqual(entries["bar"], ("bar", "2.0", []))
        self.assertEqual(pins.parse_requirements(text), {"foo": ("foo", "1.0"), "bar": ("bar", "2.0")})
        self.assertEqual(pins.unhashed_requirements(text), ["bar==2.0"])
        self.assertEqual(pins.python_constraints(text), "foo>=1.0,<2\nbar>=2.0,<3\n")

    def test_hashes_from_pypi_kept_while_the_version_stays(self):
        fetch, calls = self.fetch([("foo-1.0.tar.gz", self.SDIST), ("foo-1.0-py3-none-any.whl", self.WHEEL)])
        first = pins.hashed_requirements(["foo==1.0"], "", fetch)
        self.assertEqual(pins.requirement_entries(first)["foo"][2], [self.SDIST, self.WHEEL])
        self.assertEqual(calls, ["https://pypi.org/pypi/foo/1.0/json"])
        # a wheel uploaded later for the same version is never added on its own
        fetch, calls = self.fetch([("foo-1.0.tar.gz", self.SDIST), ("foo-1.0-cp313-manylinux.whl", self.LATER)])
        self.assertEqual(pins.hashed_requirements(["foo==1.0"], first, fetch), first)
        self.assertEqual(calls, [])
        newer = pins.hashed_requirements(["foo==1.1"], first, fetch)
        self.assertIn(self.LATER, newer)  # a new version: its files as they are now
        fetch, _ = self.fetch([])
        with self.assertRaises(pins.PinError):
            pins.hashed_requirements(["foo==1.2"], first, fetch)

    def test_hand_written_file_keeps_comments_and_includes(self):
        fetch, _ = self.fetch([("bar-2.0.tar.gz", self.SDIST)])
        text = "# tools\n-r requirements.txt\nbar==2.0\n"
        new = pins.rehash_requirements_file(text, fetch)
        self.assertTrue(new.startswith("# tools\n-r requirements.txt\nbar==2.0 \\\n    --hash=sha256:" + self.SDIST))
        self.assertEqual(pins.rehash_requirements_file(new, fetch), new)

    def test_repository_files_fully_hashed(self):
        for name in ("requirements.txt", "requirements-build.txt", "requirements-dev.txt"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertEqual(pins.unhashed_requirements(text), [], name)
            self.assertGreater(len(pins.requirement_entries(text)), 1, name)
        dev = pins.requirement_entries((ROOT / "requirements-dev.txt").read_text(encoding="utf-8"))
        for tool in ("ruff", "pyright", "nodeenv"):  # pyright needs nodeenv (installed with --no-deps)
            self.assertIn(tool, dev)


class RunTests(unittest.TestCase):
    @unittest.skipIf(os.name != "posix", "nur unter Linux")
    def test_failure_cause_readable_in_run(self):
        code, out, err = run_main(
            "run", "Build amd64", "--", "sh", "-c", "echo step 1; echo 'E: Unable to locate package x'; exit 2"
        )
        self.assertEqual(code, 1)
        self.assertIn("Build amd64 failed", err)
        self.assertIn("E: Unable to locate package x", err)
        self.assertEqual(run_main("run", "Probe", "--", "true")[0], 0)


class EolTests(unittest.TestCase):
    def test_levels(self):
        today = dt.date(2026, 10, 25)
        self.assertEqual(pins.eol_level("2028-08-09", today)[0], "ok")
        self.assertEqual(pins.eol_level("2027-08-01", today), ("warning", 280))  # under 12 months: notice
        self.assertEqual(pins.eol_level("2027-03-01", today)[0], "error")  # under 6 months: failed run

    def test_base_from_images_lock(self):
        self.assertEqual(
            [c[:2] for c in pins.base_cycles(lock())], [("debian", "13"), ("python", "3.13"), ("nodejs", "24")]
        )

    def run_eol(self, dates, today):
        old = pins.read_text
        pins.read_text = lambda name, root=ROOT: lock() if name == pins.IMAGES_LOCK else old(name, root)
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                pins.cmd_eol(None, fetch=lambda product, cycle: dates.get(product), today=today)
            return None, out.getvalue()
        except pins.PinError as e:
            return str(e), out.getvalue()
        finally:
            pins.read_text = old

    def test_warning_and_failed_run(self):
        today = dt.date(2026, 10, 25)
        error, _ = self.run_eol({"debian": "2028-08-09", "python": "2029-10-31", "nodejs": "2028-04-30"}, today)
        self.assertIsNone(error)
        error, out = self.run_eol({"debian": "2027-08-01", "python": "2029-10-31", "nodejs": "2028-04-30"}, today)
        self.assertIsNone(error)
        self.assertIn("plan the change", out)
        error, _ = self.run_eol({"debian": "2027-03-01", "python": "2029-10-31", "nodejs": "2028-04-30"}, today)
        self.assertIn("raise the base now", error)
        error, out = self.run_eol({}, today)  # endoflife.date not reachable: stored data, with a notice
        self.assertIsNone(error)
        self.assertIn("not reachable", out)


if __name__ == "__main__":
    unittest.main()

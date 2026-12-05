"""GitHub workflows: schedule, order of steps, permissions, Trivy without an action, never overwrite."""

import re
import unittest
from pathlib import Path

import _paths

ROOT = Path(_paths.ROOT)
FLOWS = ROOT / ".github" / "workflows"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"  # node24 (v4 ran on Node.js 20)
BUILDX = "docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1"  # node24 (v3: Node.js 20)


def text(name):
    return (FLOWS / name).read_text(encoding="utf-8")


def job(flow, name):
    """Text of one job of a workflow (from "  <name>:" to the next job)."""
    body = flow[flow.index("\njobs:\n") :]
    start = body.index(f"\n  {name}:\n")
    nxt = re.search(r"\n  [a-z][\w-]*:\n", body[start + 1 :])
    return body[start : start + 1 + nxt.start()] if nxt else body[start:]


def jobs(flow):
    body = flow[flow.index("\njobs:\n") :]
    return re.findall(r"\n  ([a-z][\w-]*):\n", body)


def job_permissions(block):
    """{scope: level} of the job's permissions block; None if the job has none."""
    match = re.search(r"\n    permissions:\n((?:      [a-z-]+: [a-z]+.*\n)+)", block)
    if not match:
        return None
    return dict(re.match(r"\s+([a-z-]+): ([a-z]+)", line).groups() for line in match.group(1).splitlines())


def run_blocks(flow):
    """The shell text of every run: step (run: | blocks and one-line run:)."""
    blocks, lines, index = [], flow.splitlines(), 0
    while index < len(lines):
        match = re.match(r"^(\s*)(?:- )?run: ?(.*)$", lines[index])
        if not match:
            index += 1
            continue
        indent, rest = len(match.group(1)), match.group(2)
        if rest.strip() not in ("|", ">"):
            blocks.append(rest)
            index += 1
            continue
        index += 1
        block = []
        while index < len(lines) and (
            not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > indent
        ):
            block.append(lines[index])
            index += 1
        blocks.append("\n".join(block))
    return blocks


def step_index(flow, name):
    index = flow.find(f"- name: {name}")
    if index < 0:
        raise AssertionError(f"step missing: {name}")
    return index


class WorkflowSecurityTests(unittest.TestCase):
    def test_only_the_two_workflows(self):
        self.assertEqual(
            sorted(p.name for p in FLOWS.glob("*.y*ml")), ["build.yml", "checks.yml", "image.yml", "zap-scan.yml"]
        )

    def test_actions_pinned_to_commit_hashes_and_no_trivy_action(self):
        for name in ("image.yml", "build.yml", "checks.yml", "zap-scan.yml"):
            flow = text(name)
            for line in flow.splitlines():
                if "uses: ./.github/workflows/build.yml" in line:
                    continue  # our own build steps (same repository, same commit)
                if "uses:" in line:
                    self.assertRegex(line, r"uses: [\w.-]+/[\w.-]+@[0-9a-f]{40}( |$)", line)
            self.assertNotIn("aquasecurity/", flow)  # trivy-action / setup-trivy (CVE-2026-33634)
            self.assertNotIn("setup-trivy", flow)
            self.assertNotIn("trivy-action", flow)

    def test_same_pin_everywhere_and_no_node20_actions(self):
        """CI hardening 2026-12: one pin per action in all workflows, the versions that run on Node.js 24."""
        pins = {}
        for name in ("image.yml", "build.yml", "checks.yml", "zap-scan.yml"):
            for match in re.finditer(r"uses: ([\w.-]+/[\w.-]+)@([0-9a-f]{40}) # (\S+)", text(name)):
                pins.setdefault(match.group(1), set()).add((match.group(2), match.group(3)))
        for action, versions in pins.items():
            self.assertEqual(len(versions), 1, f"{action}: {versions}")
        everything = "".join(text(n) for n in ("image.yml", "build.yml", "checks.yml", "zap-scan.yml"))
        self.assertEqual(everything.count("actions/checkout@"), everything.count(CHECKOUT))
        self.assertEqual(everything.count("docker/setup-buildx-action@"), everything.count(BUILDX))
        self.assertNotIn("11d5960a326750d5838078e36cf38b85af677262", everything)  # checkout v4 (Node.js 20)
        self.assertNotIn("8d2750c68a42422c14e847fe6c8ac0403b4cbd6f", everything)  # setup-buildx v3 (Node.js 20)

    def test_minimal_permissions_and_no_persisted_credentials(self):
        for name in ("image.yml", "checks.yml"):
            flow = text(name)
            self.assertIn("\npermissions: {}\n", flow)  # nothing at the top - each job gets only what it needs
            self.assertEqual(flow.count("actions/checkout@"), flow.count("persist-credentials: false"))
        checks = text("checks.yml")
        self.assertNotIn("write", checks)
        self.assertNotIn("packages:", checks)  # the published image is pulled without login
        image = text("image.yml")
        self.assertEqual(len(re.findall(r"(?m)^ +contents: write", image)), 1)  # only the job publish
        self.assertEqual(len(re.findall(r"(?m)^ +packages: write", image)), 2)  # push (release) and tagging (publish)
        self.assertEqual(job_permissions(job(image, "publish")), {"contents": "write", "packages": "write"})
        self.assertEqual(job_permissions(job(image, "release")), {"contents": "read", "packages": "write"})
        build = text("build.yml")
        self.assertEqual(build.count("actions/checkout@"), build.count("persist-credentials: false"))
        self.assertNotIn("\npermissions:", build)  # no workflow-wide rights

    def test_least_privilege_per_job_in_build(self):
        """CI hardening 2026-12: inside build.yml only the job that pushes gets the caller's packages: write; every
        other job asks for read only. No job may ask for more than the check job grants (contents/packages: read) -
        that would make the whole workflow invalid for pull requests."""
        build = text("build.yml")
        check = job_permissions(job(text("image.yml"), "check"))
        self.assertEqual(check, {"contents": "read", "packages": "read"})
        self.assertEqual(jobs(build), ["prepare", "probe", "plan", "image", "dry-run"])
        for name in jobs(build):
            granted = job_permissions(job(build, name))
            if name == "image":
                self.assertIsNone(granted)  # inherits: read (check) or packages: write (release job) to push
                continue
            self.assertIsNotNone(granted, name)
            for scope, level in granted.items():
                self.assertEqual(level, "read", f"{name}: {scope}")
                self.assertIn(scope, check, f"{name}: {scope} is not granted by the check job")
        self.assertEqual(job_permissions(job(build, "prepare")), {"contents": "read"})  # pip, npm, pins.py update
        self.assertEqual(job_permissions(job(build, "probe")), {"contents": "read"})
        self.assertNotRegex(build, r"(?m)^ +[a-z-]+: write")
        # the only steps in the inheriting job that use the token: the push on main
        image = job(build, "image")
        self.assertEqual(image.count("${{ github.token }}"), 1)
        self.assertLess(step_index(image, "Push the checked image"), image.index("${{ github.token }}"))

    def test_no_expressions_inside_shell_code(self):
        """CI hardening 2026-12: values reach the shell only as environment variables (e.g. a branch name with
        $(...) in github.ref_name would otherwise run as a command)."""
        for name in ("image.yml", "build.yml", "checks.yml", "zap-scan.yml"):
            for block in run_blocks(text(name)):
                self.assertNotIn("${{", block, f"{name}: {block[:200]}")

    def test_pull_requests_only_get_a_read_only_token(self):
        """Code from a pull request runs in the check job: it can neither commit nor publish."""
        image = text("image.yml")
        check = image[image.index("  check:\n") : image.index("  release:\n")]
        release = image[image.index("  release:\n") : image.index("  publish:\n")]
        self.assertIn("if: github.event_name == 'pull_request' || github.event_name == 'push'", check)
        self.assertNotIn("write", check)
        self.assertIn("contents: read", check)
        self.assertIn("packages: read", check)
        self.assertIn("publish: false", check)
        self.assertIn("mode: check", check)
        self.assertIn("needs: patchday\n    if: needs.patchday.outputs.due == 'true'", release)
        patchday = image[image.index("  patchday:\n") : image.index("  check:\n")]
        self.assertIn("if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'", patchday)
        self.assertNotIn("write", patchday)
        self.assertIn("publish: ${{ github.ref == 'refs/heads/main' }}", release)
        self.assertNotIn("contents: write", release)
        self.assertEqual(image.count("uses: ./.github/workflows/build.yml"), 2)
        self.assertIn("  workflow_call:\n", text("build.yml"))
        publish = job(image, "publish")
        self.assertIn("needs: release", publish)
        self.assertIn(
            "if: ${{ !cancelled() && needs.release.result == 'success' && github.ref == 'refs/heads/main' }}", publish
        )

    def test_release_only_from_main_and_never_two_at_once(self):
        image = text("image.yml")
        flow = text("build.yml")
        self.assertTrue(
            "on:\n  pull_request:\n    branches: [main]\n  push:\n    branches: [main]\n" in image, "Ausloeser"
        )
        # publishes only if the caller allows it (release job on main): a merge alone publishes nothing
        self.assertTrue("PUBLISH: ${{ inputs.publish && 'true' || 'false' }}" in flow, "PUBLISH")
        self.assertIn("PUBLISH: ${{ github.ref == 'refs/heads/main' && 'true' || 'false' }}", job(image, "publish"))
        for workflow, step in ((image, "Commit the new pins"), (image, "Publish the image"),
                               (flow, "Push the checked image")):  # fmt: skip
            block = workflow[step_index(workflow, step) :][:400]
            self.assertIn("if: env.PUBLISH == 'true'", block, step)
        self.assertTrue(
            "group: ${{ github.event_name == 'pull_request' && format('image-pr-{0}', github.ref) || "
            "github.event_name == 'push' && format('image-push-{0}', github.sha) || 'image-release' }}" in image,
            "Releases nie gleichzeitig",
        )
        self.assertIn("cancel-in-progress: false", image)
        for workflow in (flow, image):
            self.assertNotIn("--push", workflow)  # pushed only by digest (untagged), tagged when both platforms passed
        self.assertEqual(flow.count("push-by-digest=true"), 1)
        self.assertEqual(flow.count("docker login"), 1)  # push of each checked image
        self.assertEqual(image.count("docker login"), 1)  # tagging in the publish job

    def test_trivy_fixed_version_with_sha256(self):
        script = (ROOT / "scripts" / "install-trivy.sh").read_text(encoding="utf-8")
        version = re.search(r'^TRIVY_VERSION="(\d+\.\d+\.\d+)"$', script, re.M).group(1)
        self.assertNotEqual(version, "0.69.4")  # the malicious version from March 2026
        self.assertRegex(script, r'(?m)^TRIVY_SHA256_AMD64="[0-9a-f]{64}"')
        self.assertRegex(script, r'(?m)^TRIVY_SHA256_ARM64="[0-9a-f]{64}"')  # arm64 is scanned on an ARM runner
        self.assertIn('if [ "$actual" != "$TRIVY_SHA256" ]', script)
        self.assertIn('if [ "$official" != "$TRIVY_SHA256" ]', script)  # and listed like this in the official list
        self.assertIn("--proto '=https'", script)
        self.assertNotIn("latest", script)
        for name in ("build.yml", "checks.yml"):
            self.assertIn("sh scripts/install-trivy.sh", text(name))

    def test_every_scan_names_its_platform(self):
        """CI hardening 2026-12: the arm64 image pulled on an amd64 runner is scanned as arm64."""
        for name in ("image.yml", "build.yml", "checks.yml"):
            for line in text(name).splitlines():
                if "pins.py scan " in line:
                    self.assertIn("--platform", line, line)


class PatchDayTests(unittest.TestCase):
    """scripts/patchday.sh: true exactly on the second Tuesday of every month (Microsoft's Patch Tuesday)."""

    def due(self, day):
        import subprocess

        return subprocess.run(["sh", str(ROOT / "scripts" / "patchday.sh"), day], capture_output=True).returncode

    def test_second_tuesday_only(self):
        import datetime as dt

        start = dt.date(2026, 11, 1)
        days = [start + dt.timedelta(n) for n in range(800)]
        got = [d for d in days if self.due(d.isoformat()) == 0]
        self.assertEqual(got, [d for d in days if d.weekday() == 1 and 8 <= d.day <= 14])
        self.assertEqual(got[0], dt.date(2026, 11, 10))
        for bad in ("2026-13-01", "morgen"):
            self.assertEqual(self.due(bad), 2, bad)


class ScheduleTests(unittest.TestCase):
    def test_schedules(self):
        image = text("image.yml")
        self.assertIn('    - cron: "17 5 * * *"', image)  # early every day …
        self.assertIn("sh scripts/patchday.sh", image)  # … patch day (2nd Tuesday) goes on …
        patchday = image[image.index("  patchday:\n") : image.index("  check:\n")]
        # … and any other day only if the published image has a vulnerability with an announced fix
        self.assertIn(
            'pins.py scan "published:$arch" --platform "linux/$arch" --label "published :latest $arch" --report-only',
            patchday,
        )
        self.assertIn("3) due=true ;;", patchday)
        self.assertNotIn("docker login", patchday)
        self.assertIn("workflow_dispatch:", image)  # also manually
        self.assertIn("options: [security-update, release]", image)
        checks = text("checks.yml")
        self.assertIn(
            '    - cron: "43 7 * * *"', checks
        )  # daily, after the security update: scan of the published image
        self.assertIn('    - cron: "29 6 * * 1"', checks)  # weekly: base support
        self.assertIn("github.event.schedule == '43 7 * * *'", checks)
        self.assertIn("github.event.schedule == '29 6 * * 1'", checks)
        self.assertIn("python3 scripts/pins.py eol", checks)
        scan = checks[checks.index("scan-published:") : checks.index("base-support:")]
        self.assertIn(":latest", scan)
        self.assertNotIn("docker login", scan)  # pulled like any user: also proves every day that the image is public
        self.assertIn('export DOCKER_CONFIG="$RUNNER_TEMP/no-login"', scan)
        self.assertIn("::error title=Image not public::", scan)
        self.assertIn("pins.py scan published:amd64 --platform linux/amd64", scan)
        self.assertIn("pins.py scan published:arm64 --platform linux/arm64", scan)

    def test_mode_per_trigger(self):
        image = text("image.yml")
        flow = text("build.yml")
        mode = "${{ github.event_name == 'workflow_dispatch' && inputs.mode || 'security-update' }}"
        self.assertIn(f"mode: {mode}", image)
        self.assertIn(f"MODE: {mode}", job(image, "publish"))  # the same mode for the publish job
        self.assertTrue("MODE: ${{ inputs.mode }}" in flow, "MODE")
        plan = flow[step_index(flow, "Plan") :][:700]
        self.assertTrue('if [ "$mode" = check ]; then mode=release; fi' in plan, "Pruefung plant wie ein Release")

    def test_release_page_with_assets_and_tag_x_y(self):
        flow = text("image.yml")
        release = flow[step_index(flow, "GitHub release (only main)") :]
        for needed in ('for f in docker-compose.yml:docker-compose.yml .env.example:env.example; do',
                       'git show "$target:${f%%:*}" > "$assets/${f##*:}"',
                       'docker save "$IMAGE:$TAG" | gzip -6 > "$assets/samonboarding-$TAG-$arch.tar.gz"',
                       '--latest="$latest" "$assets"/*'):  # fmt: skip
            self.assertTrue(needed in release, needed)
        # the image files are exactly the published images (pulled back by digest)
        self.assertIn('docker pull -q --platform "linux/$arch" "$IMAGE@$(cat "$RUNNER_TEMP/digest/$arch")"', release)
        publish = flow[step_index(flow, "Publish the image") : step_index(flow, "GitHub release (only main)")]
        self.assertTrue('if [ "$MINOR_LATEST" = true ]; then tags="$tags --tag $IMAGE:$MINOR"; fi' in publish, "X.Y")
        build = text("build.yml")
        smoke = build[step_index(build, "Start check of the server") : step_index(build, "Vulnerability scan (Trivy")]
        # each platform on its own runner, also started as with docker-compose.yml (as root, then 10001)
        self.assertTrue('smoke "samonboarding:test-$ARCH" --as-root' in smoke, "as root")

    def test_release_page_of_an_earlier_run_at_the_published_commit(self):
        """CI hardening 2026-12: a release page created later (skip/nothing) points to the commit the published
        image was built from (its revision label), not to today's main."""
        flow = text("image.yml")
        release = flow[step_index(flow, "GitHub release (only main)") :]
        self.assertIn('target="$(python3 scripts/pins.py image-revision "$IMAGE" "$TAG")"', release)
        self.assertIn('--target "$target"', release)
        self.assertNotIn('--target "$(git rev-parse HEAD)"', release)
        self.assertLess(release.index('if [ "$ACTION" = publish ]; then\n            target="$(git rev-parse HEAD)"'),
                        release.index("image-revision"))  # fmt: skip


class OrderTests(unittest.TestCase):
    def test_order_of_steps(self):
        flow = text("build.yml")
        names = ["prepare", "probe", "plan", "image", "dry-run"]
        self.assertEqual([flow.index(f"\n  {j}:\n") for j in names], sorted(flow.index(f"\n  {j}:\n") for j in names))
        per_job = {
            "prepare": ["Check code", "Renew pins within the base", "Hand over the pins"],
            "probe": ["Install Trivy", "Build without cache", "Debian packages (pin", "Findings in the published image",
                      "Vulnerabilities that the update"],
            "plan": ["Debian packages of both platforms", "Temporary exceptions (security update",
                     "Changes and version limits", "Plan", "Changelog entry", "Hand over the release files"],
            "image": ["Install Trivy", "Build the final image", "Debian packages (compare", "Tests in the image",
                      "Start check of the server", "Vulnerability scan (Trivy", "Push the checked image"],
            "dry-run": ["Dry run", "Expired exceptions"],
        }  # fmt: skip
        for name, order in per_job.items():
            block = job(flow, name)
            positions = [step_index(block, step) for step in order]
            self.assertEqual(positions, sorted(positions), name)
        publish = job(text("image.yml"), "publish")
        order = ["Commit the new pins", "Publish the image", "GitHub release (only main)", "Expired exceptions"]
        positions = [step_index(publish, step) for step in order]
        self.assertEqual(positions, sorted(positions), "publish")

    def test_native_runners_no_emulation(self):
        """Each platform on its own hardware at the same time - arm64 under QEMU made a run take 12-16 minutes."""
        flow = text("build.yml")
        self.assertNotIn("qemu", flow.lower().replace("under qemu", ""))
        for name in ("probe", "image"):
            block = job(flow, name)
            self.assertIn("runs-on: ${{ matrix.runner }}", block)
            self.assertIn("- { arch: amd64, runner: ubuntu-24.04 }", block)
            self.assertIn("- { arch: arm64, runner: ubuntu-24.04-arm }", block)
        self.assertIn("if: inputs.mode == 'security-update'", job(flow, "probe"))
        # tags only from the two checked digests, and both platforms must be in the result
        publish = job(text("image.yml"), "publish")
        self.assertIn("needs: release", publish)
        self.assertIn("No checked $arch image from this run", publish)
        self.assertIn("docker buildx imagetools create $tags $refs", publish)
        self.assertIn("instead of amd64 and arm64", publish)

    def test_built_without_cache_and_same_layers_published(self):
        flow = text("build.yml")
        probe = job(flow, "probe")
        self.assertIn("--no-cache --pull", probe)
        image = job(flow, "image")
        final = image[step_index(image, "Build the final image") : step_index(image, "Debian packages (compare")]
        self.assertIn("--no-cache --pull", final)
        for name in ("Build $ARCH", "Final build $ARCH", "Push $ARCH"):  # failure cause readable in the run
            self.assertIn(f'python3 scripts/pins.py run "{name}" --', flow)
        self.assertIn('python3 scripts/pins.py run "Publish" --', text("image.yml"))
        self.assertNotIn("type=gha", flow)  # no cache from earlier runs
        push = image[step_index(image, "Push the checked image") :]
        self.assertNotIn("--no-cache", push)  # same builder: the layers of the checked image
        for block in (final, push):
            self.assertIn('--label "org.opencontainers.image.version=$TAG"', block)
            self.assertIn('--label "org.opencontainers.image.revision=$REVISION"', block)
        self.assertIn("REVISION: ${{ github.sha }}", image)
        self.assertIn("push-by-digest=true", push)

    def test_conditions(self):
        flow = text("build.yml")
        image = text("image.yml")
        self.assertIn("if: env.MODE == 'security-update'\n        run: python3 scripts/pins.py update", flow)
        # nothing changed: no image job
        self.assertIn("needs.plan.outputs.action != 'nothing'", job(flow, "image")[:400])
        publish = image[step_index(image, "Publish the image") :][:300]
        self.assertIn("needs.release.outputs.action == 'publish'", publish)
        push = flow[step_index(flow, "Push the checked image") :][:300]
        self.assertIn("needs.plan.outputs.action == 'publish'", push)
        self.assertIn('if [ "$LATEST" = true ]; then tags="$tags --tag $IMAGE:latest"; fi', image)
        commit = image[step_index(image, "Commit the new pins") :][:300]
        self.assertIn("needs.release.outputs.commit == 'true'", commit)
        # the dry run never publishes; on main the job publish in image.yml runs instead
        self.assertIn("!inputs.publish", job(flow, "dry-run")[:600])
        for output in ("action", "tag", "latest", "commit", "minor", "minor_latest", "ignore_changed"):
            self.assertIn(f"      {output}:\n        value: ${{{{ jobs.plan.outputs.{output} }}}}", flow)

    def test_github_release(self):
        """One release page v<version> per published version with the changelog entry - never changed."""
        flow = text("image.yml")
        block = flow[step_index(flow, "GitHub release (only main)") :]
        self.assertIn("if: env.PUBLISH == 'true'", block[:200])
        self.assertLess(block.index('gh release view "v$TAG"'), block.index('gh release create "v$TAG"'))
        self.assertIn("left unchanged", block)
        self.assertIn('--notes-file "$RUNNER_TEMP/notes.md" --latest="$latest"', block)
        self.assertIn('grep -qx "$TAG"', block)  # no release without a published image
        self.assertEqual(flow.count("gh release create"), 1)
        self.assertNotIn("gh release", text("build.yml"))

    def test_logout_after_publishing(self):
        build, image = text("build.yml"), text("image.yml")
        steps = ((build, "Push the checked image", "push-by-digest=true"),
                 (image, "Publish the image", "imagetools create"))  # fmt: skip
        for flow, name, action in steps:
            block = flow[step_index(flow, name) :]
            self.assertLess(block.index("docker login"), block.index(action), name)
            self.assertLess(block.index(action), block.index("docker logout ghcr.io"), name)
        self.assertLess(step_index(build, "Vulnerability scan (Trivy"), build.index("docker login"))


class ImageContentTests(unittest.TestCase):
    def test_unneeded_parts_removed(self):
        docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        final = docker[docker.rindex("FROM ${PYTHON_IMAGE}") :]  # the last stage = the image
        self.assertIn("python -m pip uninstall -y pip", final)  # package manager pip not in the final image
        self.assertIn("pip uninstall -y setuptools wheel", final)
        self.assertIn("ensurepip/_bundled", final)
        self.assertNotIn("npm", final.replace("COPY --from=assets", ""))  # Node/npm only in the build stage
        self.assertIn("scripts/", (ROOT / ".dockerignore").read_text(encoding="utf-8").split())
        # Kerberos (2.10.0): compiler and headers only in their own build stage, only the two wheels come over -
        # mounted for the install, not copied into a layer
        build = docker[docker.index("FROM ${PYTHON_IMAGE} AS kerberos") : docker.rindex("FROM ${PYTHON_IMAGE}")]
        self.assertIn("libkrb5-dev", build)
        for tool in ("gcc", "libc6-dev", "libkrb5-dev", "Cython", "requirements-build"):
            self.assertNotIn(tool, final, tool)
        self.assertIn("--mount=type=bind,from=kerberos,source=/wheels,target=/tmp/wheels", final)
        self.assertNotIn("COPY --from=kerberos", final)
        self.assertIn("libgssapi-krb5-2 libkrb5-3", final)

    def test_package_manager_perl_and_setuid_removed(self):
        """apt, Perl and the setuid bits are removed after the build; dpkg stays so Trivy can check the packages."""
        docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        final = docker[docker.rindex("FROM ${PYTHON_IMAGE}") :]  # the last stage = the image
        block = final[final.index("purge() {") : final.index("USER ${APP_UID}")]
        self.assertLess(final.index("apt-get $apt_opts full-upgrade"), final.index("purge() {"))  # used first
        self.assertLess(final.index("useradd"), final.index("purge() {"))
        for package in ("apt libapt-pkg7.0 sqv debian-archive-keyring", "adduser", "debconf", "perl-base"):
            self.assertIn(f"purge {package};", block)
        self.assertIn("find / -xdev -type f -perm /6000 -exec chmod ug-s {} +", block)
        self.assertIn('test -z "$(find / -xdev -type f -perm /6000)"', block)
        self.assertIn("command -v dpkg-query", block)  # the package list stays readable for Trivy
        self.assertNotIn("purge dpkg", block)
        lock = (ROOT / "os-packages.lock").read_text(encoding="utf-8")
        for package in ("apt", "libapt-pkg7.0", "sqv", "debian-archive-keyring", "adduser", "debconf", "perl-base"):
            self.assertNotRegex(lock, rf"(?m)^(amd64|arm64) {re.escape(package)}=", package)
        self.assertRegex(lock, r"(?m)^amd64 dpkg=")

    @unittest.skipUnless(Path("/app/static").is_dir(), "only in the image")
    def test_inside_the_image(self):
        import shutil
        import subprocess

        for gone in ("apt", "apt-get", "perl", "adduser", "dpkg-reconfigure"):
            self.assertIsNone(shutil.which(gone), gone)
        self.assertIsNotNone(shutil.which("dpkg-query"))
        self.assertIsNotNone(shutil.which("setpriv"))
        found = subprocess.run(
            ["find", "/usr", "/etc", "/opt", "-xdev", "-type", "f", "-perm", "/6000"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.split()
        self.assertEqual(found, [])


class ZapScanTests(unittest.TestCase):
    """ZAP scan as part of the monthly code audit: schedule, scope, pinning, no secrets (same in all programs)."""

    def setUp(self):
        base = Path(__file__).resolve().parent.parent
        self.yml = (base / ".github" / "workflows" / "zap-scan.yml").read_text(encoding="utf-8")
        self.sh = (base / "scripts/zap-scan.sh").read_text(encoding="utf-8")

    def test_only_in_the_week_before_patch_day_or_by_hand(self):
        self.assertRegex(self.yml, r"cron: '\d+ [0-5] \* \* 2'")
        self.assertIn("sh scripts/patchday.sh \"$(date -u -d '+7 days' +%F)\"", self.yml)
        self.assertIn("workflow_dispatch:", self.yml)
        paths = self.yml.split("pull_request:")[1].split("\npermissions:")[0]
        for p in re.findall(r"- (\S+)", paths):
            self.assertIn("zap", p.lower(), "pull requests only when the scan itself changes")

    def test_read_only_and_pinned(self):
        self.assertIn("\npermissions: {}\n", self.yml)
        self.assertNotIn(": write", self.yml)
        for u in re.findall(r"uses: (\S+)", self.yml):
            self.assertRegex(u, r"@[0-9a-f]{40}$")
        self.assertRegex(self.yml, r"ZAP_IMAGE: ghcr\.io/zaproxy/zaproxy:stable@sha256:[0-9a-f]{64}\n")

    def test_script_throwaway_container_no_login_alerts_in_log(self):
        self.assertTrue(self.sh.startswith("#!/bin/sh"))
        self.assertIn('-t "$scheme://$APP:$APP_PORT"', self.sh)
        self.assertIn('OUT="$(cd "$OUT" && pwd)"', self.sh)
        self.assertIn("scanner.maxScanDurationInMins=$MINUTES", self.sh)
        self.assertNotRegex(self.sh, r"(?i)--auth|password=")
        self.assertIn("ZAP-ALERTS-BEGIN", self.sh)
        self.assertIn("ZAP-ALERTS-END", self.sh)


class TemporaryExceptionFlowTests(unittest.TestCase):
    """Fix announced but not installable yet: temporary exception instead of a stuck pull request or update."""

    def test_scan_mode_per_run(self):
        flow = text("build.yml")
        scan = flow[step_index(flow, "Vulnerability scan (Trivy") :][:1600]
        self.assertIn("check) python3 scripts/pins.py scan", scan)
        self.assertIn("--inherited-from HEAD^1", scan)  # pull request: only what it brings in stops
        # CI hardening 2026-12: a release does not renew the pins - it never sets a temporary exception
        self.assertIn(
            'release) python3 scripts/pins.py scan "samonboarding:test-$ARCH" --platform "linux/$ARCH" '
            '--label "$TAG $ARCH" --hint "$hint" ;;',
            scan,
        )
        self.assertNotIn("--auto-out", scan)
        self.assertIn("start Image with mode security-update", scan)
        self.assertIn('--baseline "$RUNNER_TEMP/os/baseline-$ARCH.json" ;;', scan)
        self.assertNotIn("Temporary exceptions (release", flow + text("image.yml"))
        image = job(flow, "image")
        self.assertIn("fetch-depth: 2", image)  # HEAD^1 must exist
        probe = job(flow, "probe")
        self.assertIn('--auto-out "$RUNNER_TEMP/os/auto-$ARCH.json"', probe)
        self.assertIn('--baseline "$RUNNER_TEMP/os/baseline-$ARCH.json"', probe)
        self.assertIn('--expired-out "$RUNNER_TEMP/os/expired-$ARCH.json"', probe)
        self.assertIn('docker pull -q --platform "linux/$ARCH" "$IMAGE:latest"', probe)
        self.assertIn('export DOCKER_CONFIG="$RUNNER_TEMP/no-login"', probe)  # pulled without login
        self.assertNotIn("docker login", probe)
        plan = job(flow, "plan")
        self.assertIn('trivyignore-auto "$RUNNER_TEMP/os/auto-amd64.json" "$RUNNER_TEMP/os/auto-arm64.json"', plan)
        self.assertIn("include-hidden-files: true # .trivyignore", plan)  # otherwise the artifact leaves it out
        self.assertIn('.trivyignore "$RUNNER_TEMP/release/"', plan)

    def test_trivyignore_dates_compared_with_the_previous_state(self):
        """CI hardening 2026-12: the dates of an automatic exception can never be changed in a pull request."""
        prepare = job(text("build.yml"), "prepare")
        self.assertIn("python3 scripts/pins.py trivyignore-check --base HEAD^1", prepare)
        self.assertIn("fetch-depth: 2", prepare)

    def test_security_update_only_for_the_same_program(self):
        """CI hardening 2026-12: plan compares with the commit of the published version (full history)."""
        plan = job(text("build.yml"), "plan")
        self.assertIn("fetch-depth: 0", plan)
        self.assertIn('--changed "$CHANGED"', plan)

    def test_expired_exception_does_not_hold_back_but_stays_red(self):
        for block in (job(text("image.yml"), "publish"), job(text("build.yml"), "dry-run")):
            step = block[step_index(block, "Expired exceptions") :]
            self.assertIn("if: env.MODE == 'security-update'", step)
            self.assertIn('python3 scripts/pins.py expired-check "$RUNNER_TEMP"/os/expired-*.json', step)
            self.assertNotIn("continue-on-error", block)

    def test_exceptions_are_committed_only_on_main(self):
        image = text("image.yml")
        commit = image[step_index(image, "Commit the new pins") :][:1800]
        self.assertIn("if: env.PUBLISH == 'true' && (needs.release.outputs.commit == 'true' || "
                      "needs.release.outputs.action == 'pins' || needs.release.outputs.ignore_changed == 'true')",
                      commit)  # fmt: skip
        self.assertIn("CHANGELOG.md .trivyignore", commit)
        self.assertIn("            git add .trivyignore\n", commit)  # plan "nothing": untested pins never go to main
        self.assertIn('elif [ "$ACTION" = pins ]; then', commit)  # tested pins of a version not released yet
        publish = job(image, "publish")
        self.assertLess(publish.index("Commit the new pins"), publish.index("GitHub release (only main)"))
        # pull requests never get to write it: the check job has a read-only token and never publishes
        check = image[image.index("  check:\n") : image.index("  release:\n")]
        self.assertNotIn("write", check)


if __name__ == "__main__":
    unittest.main()

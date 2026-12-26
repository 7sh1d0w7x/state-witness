"""Regression tests for the State Witness composite action and release workflow.

The action script is extracted from action.yml and executed with temporary
fixtures only. No network request is made and no untrusted binary is executed.
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / "action.yml"
CI_WORKFLOW = ROOT / ".github/workflows/ci.yml"
RELEASE_WORKFLOW = ROOT / ".github/workflows/release.yml"
README = ROOT / "README.md"
ASSET_NAME = "state-witness-x86_64-linux-musl"
CHECKSUM_NAME = f"{ASSET_NAME}.sha256"
BUNDLE_NAME = f"{ASSET_NAME}.sigstore.json"
CHECKOUT_SHA = "11d5960a326750d5838078e36cf38b85af677262"
CHECKOUT_VERSION = "v4.4.0"
RUST_TOOLCHAIN_SHA = "d915a31d3cb64096b97269d1c7dd6373c82e7d31"
RUST_TOOLCHAIN_VERSION = "v1"
ATTEST_SHA = "1e69f48acb82d1966a394da916b4c1698aa569d6"
ATTEST_VERSION = "v4.2.2"
UPLOAD_ARTIFACT_SHA = "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
UPLOAD_ARTIFACT_VERSION = "v7.0.2"
DOWNLOAD_ARTIFACT_SHA = "9000827ccba6bdab643e8b6fd33ac0654aef8333"
DOWNLOAD_ARTIFACT_VERSION = "v8.0.2"


def get_job_names(text):
    """Return top-level job names from the workflow's jobs block."""
    names = []
    in_jobs = False
    for line in text.splitlines():
        if line == "jobs:":
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if line and not line.startswith(" "):
            break
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            names.append(match.group(1))
    return names


def get_job_block(text, job_name):
    """Return one job's indented YAML block as text."""
    lines = text.splitlines()
    start = None
    end = len(lines)
    in_jobs = False
    for index, line in enumerate(lines):
        if line == "jobs:":
            in_jobs = True
            continue
        if not in_jobs:
            continue
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            if start is not None:
                end = index
                break
            if match.group(1) == job_name:
                start = index
        elif start is not None and line and not line.startswith(" "):
            end = index
            break
    if start is None:
        raise AssertionError(f"job not found: {job_name}")
    return "\n".join(lines[start:end])


def get_steps(job_text):
    """Return the step blocks under a job as text, without requiring PyYAML."""
    steps = []
    current = None
    for line in job_text.splitlines():
        if re.match(r"^      - ", line):
            if current is not None:
                steps.append("\n".join(current).rstrip())
            current = [line]
        elif current is not None:
            if not line.strip() or line.startswith("        "):
                current.append(line)
            else:
                steps.append("\n".join(current).rstrip())
                current = None
    if current is not None:
        steps.append("\n".join(current).rstrip())
    return steps


def parse_permissions_block(block):
    permissions = {}
    for line in block.splitlines():
        match = re.match(r"^([A-Za-z-]+):\s*([A-Za-z-]+)\s*$", line.strip())
        if match:
            permissions[match.group(1)] = match.group(2)
    return permissions


def get_top_level_permissions(text):
    match = re.search(
        r"(?m)^permissions:\n((?:  [A-Za-z-]+: [A-Za-z-]+\n?)+)", text
    )
    if match is None:
        return {}
    return parse_permissions_block(match.group(1))


def get_job_permissions(job_text):
    match = re.search(
        r"(?m)^    permissions:\n((?:      [A-Za-z-]+: [A-Za-z-]+\n?)+)",
        job_text,
    )
    if match is None:
        return {}
    return parse_permissions_block(match.group(1))


def extract_action_script(text):
    """Return the dedented shell body of the action's run step."""
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == "run: |":
            start = index + 1
            break
    if start is None:
        raise AssertionError("action.yml has no run: | step")

    body = []
    indent = None
    for line in lines[start:]:
        if not line.strip():
            body.append("")
            continue
        current_indent = len(line) - len(line.lstrip(" "))
        if indent is None:
            indent = current_indent
        if current_indent < indent:
            break
        body.append(line[indent:])
    return "\n".join(body).rstrip("\n") + "\n"


class ActionHarness(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.temp = Path(self._tmp.name)
        self.work = self.temp / "work"
        self.work.mkdir()
        self.stub_bin = self.temp / "bin"
        self.stub_bin.mkdir()
        self.curl_log = self.temp / "curl.log"
        self.bin_log = self.temp / "bin.log"

        self.bash = shutil.which("bash")
        if self.bash is None:
            self.skipTest("bash is required for action shell tests")

        self.script = extract_action_script(ACTION.read_text(encoding="utf-8"))

        self.binary_source = self.temp / "fixture-binary"
        self.binary_source.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$@\" >> \"$STUB_BIN_LOG\"\n"
            "printf '%s' \"${STUB_BIN_STDOUT:-}\"\n"
            "printf '%s' \"${STUB_BIN_STDERR:-}\" >&2\n"
            "exit \"${STUB_BIN_EXIT:-0}\"\n",
            encoding="utf-8",
        )
        self.binary_source.chmod(0o755)

        curl_stub = self.stub_bin / "curl"
        curl_stub.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "out = Path(args[args.index('-o') + 1])\n"
            "url = args[-1]\n"
            "with open(os.environ['STUB_CURL_LOG'], 'a', encoding='utf-8') as f:\n"
            "    f.write(url + '\\n')\n"
            "mode = os.environ.get('STUB_CURL_MODE', 'ok')\n"
            "if url.endswith('.sha256'):\n"
            "    if mode == 'missing_checksum':\n"
            "        sys.exit(22)\n"
            "    out.write_text(os.environ.get('STUB_CHECKSUM_CONTENT', ''), encoding='utf-8')\n"
            "else:\n"
            "    if mode == 'missing_binary':\n"
            "        sys.exit(22)\n"
            "    out.write_bytes(Path(os.environ['STUB_BINARY_SOURCE']).read_bytes())\n",
            encoding="utf-8",
        )
        curl_stub.chmod(0o755)

    def checksum_for(self, binary_path, *, filename=ASSET_NAME):
        digest = hashlib.sha256(Path(binary_path).read_bytes()).hexdigest()
        return f"{digest}  {filename}\n"

    def run_action(
        self,
        *,
        command="sysctl",
        args="--json",
        version="v0.2.2",
        fail_on_findings="true",
        checksum_content=None,
        mode="ok",
        exit_code=0,
        stdout="",
        stderr="",
        binary_source=None,
    ):
        source = Path(binary_source) if binary_source is not None else self.binary_source
        if checksum_content is None:
            checksum_content = self.checksum_for(source)
        env = {
            "PATH": f"{self.stub_bin}:/usr/bin:/bin",
            "RUNNER_TEMP": str(self.work),
            "STATE_WITNESS_COMMAND": command,
            "STATE_WITNESS_ARGS": args,
            "STATE_WITNESS_VERSION": version,
            "STATE_WITNESS_FAIL_ON_FINDINGS": fail_on_findings,
            "STUB_CURL_MODE": mode,
            "STUB_CURL_LOG": str(self.curl_log),
            "STUB_BINARY_SOURCE": str(source),
            "STUB_CHECKSUM_CONTENT": checksum_content,
            "STUB_BIN_LOG": str(self.bin_log),
            "STUB_BIN_EXIT": str(exit_code),
            "STUB_BIN_STDOUT": stdout,
            "STUB_BIN_STDERR": stderr,
        }
        return subprocess.run(
            [self.bash, "-c", self.script],
            cwd=str(self.work),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )


class ActionDefinitionTests(unittest.TestCase):
    def test_shell_script_has_no_direct_expression_interpolation(self):
        text = ACTION.read_text(encoding="utf-8")
        script = extract_action_script(text)
        self.assertNotIn("${{", script)
        for variable in (
            "STATE_WITNESS_COMMAND",
            "STATE_WITNESS_ARGS",
            "STATE_WITNESS_VERSION",
            "STATE_WITNESS_FAIL_ON_FINDINGS",
        ):
            self.assertIn(f"{variable}: ${{{{ inputs.", text)
            self.assertIn(variable, script)
        self.assertNotRegex(script, r"(?m)(^|[;&|]\s*)eval\b")

    def test_ci_workflow_tests_the_local_build(self):
        text = CI_WORKFLOW.read_text(encoding="utf-8")
        build_index = text.index("cargo build --release")
        test_command = "python3 -m unittest discover -s tests -p 'test_action.py' -v"
        self.assertIn(test_command, text)
        self.assertGreater(text.index(test_command), build_index)
        self.assertNotIn("uses: ./", text)
        self.assertIn("cargo clippy --all-targets -- -D warnings", text)

    def test_ci_requires_local_build_smoke_not_to_skip(self):
        text = CI_WORKFLOW.read_text(encoding="utf-8")
        job = get_job_block(text, "test")
        steps = [
            step
            for step in get_steps(job)
            if "test_action.py" in step
        ]
        self.assertEqual(len(steps), 1)
        self.assertIn('STATE_WITNESS_REQUIRE_LOCAL_BINARY: "1"', steps[0])

    def test_release_workflow_publishes_binary_and_checksum(self):
        text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(ASSET_NAME, text)
        self.assertIn(CHECKSUM_NAME, text)
        self.assertIn("sha256sum", text)

    def test_workflows_pin_external_actions_to_verified_commits(self):
        expected = {
            "actions/checkout": (CHECKOUT_SHA, CHECKOUT_VERSION),
            "dtolnay/rust-toolchain": (RUST_TOOLCHAIN_SHA, RUST_TOOLCHAIN_VERSION),
            "actions/attest": (ATTEST_SHA, ATTEST_VERSION),
            "actions/upload-artifact": (UPLOAD_ARTIFACT_SHA, UPLOAD_ARTIFACT_VERSION),
            "actions/download-artifact": (DOWNLOAD_ARTIFACT_SHA, DOWNLOAD_ARTIFACT_VERSION),
        }
        ci_expected = {"actions/checkout", "dtolnay/rust-toolchain"}
        for path in (CI_WORKFLOW, RELEASE_WORKFLOW):
            text = path.read_text(encoding="utf-8")
            uses = [
                line.strip()
                for line in text.splitlines()
                if "uses:" in line and "uses: ./" not in line
            ]
            expected_count = 2 if path == CI_WORKFLOW else 8
            self.assertEqual(len(uses), expected_count, f"{path.name}: unexpected action references")
            seen = set()
            for line in uses:
                match = re.fullmatch(
                    r"(?:-\s+)?uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})\s+#\s+(.+)",
                    line,
                )
                self.assertIsNotNone(match, f"{path.name}: unpinned or uncommented: {line}")
                action, sha, comment = match.groups()
                self.assertIn(action, expected, f"{path.name}: unexpected action {action}")
                expected_sha, expected_comment = expected[action]
                self.assertEqual(sha, expected_sha, f"{path.name}: {action} SHA")
                self.assertEqual(comment, expected_comment, f"{path.name}: {action} comment")
                seen.add(action)
            self.assertEqual(seen, ci_expected if path == CI_WORKFLOW else set(expected))

    def test_workflow_permissions_are_least_privilege(self):
        ci = CI_WORKFLOW.read_text(encoding="utf-8")
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(ci.count("permissions:"), 1)
        self.assertEqual(get_top_level_permissions(ci), {"contents": "read"})
        self.assertNotIn("write", ci)
        self.assertNotIn("id-token", ci)

        self.assertEqual(release.count("permissions:"), 4)
        self.assertEqual(get_top_level_permissions(release), {"contents": "read"})
        build = get_job_block(release, "build")
        attest = get_job_block(release, "attest")
        publish = get_job_block(release, "publish")
        self.assertEqual(get_job_permissions(build), {"contents": "read"})
        self.assertEqual(
            get_job_permissions(attest),
            {"id-token": "write", "attestations": "write"},
        )
        self.assertEqual(get_job_permissions(publish), {"contents": "write"})
        self.assertNotIn("id-token", build)
        self.assertNotIn("attestations", build)
        self.assertNotIn("contents: write", build)
        self.assertNotIn("contents: write", attest)
        self.assertNotIn("id-token", publish)
        self.assertNotIn("attestations", publish)
        self.assertNotIn("artifact-metadata", release)

    def test_attest_job_requires_no_contents_or_metadata_permission(self):
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        attest = get_job_block(release, "attest")
        permissions = get_job_permissions(attest)
        self.assertEqual(permissions, {"id-token": "write", "attestations": "write"})
        self.assertNotIn("contents", permissions)
        self.assertNotIn("artifact-metadata", permissions)
        self.assertNotIn("actions/checkout", attest)

    def test_checkouts_do_not_persist_credentials_and_toolchain_is_explicit(self):
        checkout_pattern = rf"uses: actions/checkout@{CHECKOUT_SHA} # {re.escape(CHECKOUT_VERSION)}\n\s+with:\n\s+persist-credentials: false"
        toolchain_pattern = rf"uses: dtolnay/rust-toolchain@{RUST_TOOLCHAIN_SHA} # {re.escape(RUST_TOOLCHAIN_VERSION)}\n\s+with:\n\s+toolchain: stable"
        for path in (CI_WORKFLOW, RELEASE_WORKFLOW):
            text = path.read_text(encoding="utf-8")
            self.assertRegex(text, checkout_pattern, f"{path.name}: checkout credentials")
            self.assertRegex(text, toolchain_pattern, f"{path.name}: toolchain policy")
            self.assertNotIn("fetch-depth:", text)
            self.assertIn("GH_TOKEN: ${{ github.token }}" if path == RELEASE_WORKFLOW else "cargo test --all", text)

    def test_workflow_triggers_are_unchanged(self):
        ci = CI_WORKFLOW.read_text(encoding="utf-8")
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("  push:\n    branches: [main]\n  pull_request:", ci)
        self.assertIn('  push:\n    tags: ["v*"]', release)
        self.assertIn("runs-on: ubuntu-latest", ci)
        self.assertIn("runs-on: ubuntu-latest", release)

    def test_readme_pins_action_and_documents_checksum_limit(self):
        readme = README.read_text(encoding="utf-8")
        self.assertNotIn("state-witness@main", readme)
        refs = re.findall(
            r"uses:\s*7sh1d0w7x/state-witness@([^\s]+)", readme
        )
        self.assertEqual(len(refs), 1)
        self.assertRegex(refs[0], r"^[0-9a-f]{40}$")
        self.assertIn("SW-SUPPLY-003", readme)
        self.assertIn("checksum-only", readme)
        self.assertIn("not part of the `v0.2.2` release", readme)


class ReleasePipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        cls.jobs = {
            name: get_job_block(cls.text, name) for name in get_job_names(cls.text)
        }
        cls.build = cls.jobs["build"]
        cls.attest = cls.jobs["attest"]
        cls.publish = cls.jobs["publish"]
        cls.steps = {
            name: get_steps(block) for name, block in cls.jobs.items()
        }

    def find_step(self, job_name, needle):
        matches = [step for step in self.steps[job_name] if needle in step]
        self.assertEqual(len(matches), 1, f"{job_name}: expected one step with {needle!r}")
        return matches[0]

    def run_build_step(
        self,
        step_name,
        *,
        cargo_toml,
        tag=None,
        binary_output=None,
        binary_exit=0,
    ):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
        if binary_output is not None:
            binary = root / "target/x86_64-unknown-linux-musl/release/state-witness"
            binary.parent.mkdir(parents=True)
            binary.write_text(
                "#!/usr/bin/env bash\n"
                f"printf '%s\\n' {shlex.quote(binary_output)}\n"
                f"exit {binary_exit}\n",
                encoding="utf-8",
            )
            binary.chmod(0o755)
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        step = self.find_step("build", step_name)
        script = extract_action_script(step)
        env = os.environ.copy()
        env["RUNNER_TEMP"] = str(root)
        if tag is not None:
            env["RELEASE_TAG"] = tag
        return subprocess.run(
            [bash, "-c", script],
            cwd=str(root),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    @staticmethod
    def identity_payload(certificate, predicate=None):
        entry = {
            "verificationResult": {
                "signature": {},
                "statement": {"predicate": predicate if predicate is not None else {}},
            }
        }
        if certificate is not None:
            entry["verificationResult"]["signature"]["certificate"] = certificate
        return json.dumps([entry])

    def run_publish_verification(
        self, *, payload="", gh_exit=0, expected_repository_id="1401602481"
    ):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        dist = root / "dist"
        dist.mkdir()
        binary = dist / ASSET_NAME
        binary.write_bytes(b"fixture binary\n")
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        (dist / CHECKSUM_NAME).write_text(
            f"{digest}  {ASSET_NAME}\n", encoding="utf-8"
        )
        (dist / BUNDLE_NAME).write_text("{}\n", encoding="utf-8")

        bin_dir = root / "bin"
        bin_dir.mkdir()
        gh_log = root / "gh.log"
        fake_gh = bin_dir / "gh"
        fake_gh.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "with open(os.environ['STUB_GH_LOG'], 'a', encoding='utf-8') as fh:\n"
            "    fh.write(' '.join(sys.argv[1:]) + '\\n')\n"
            "sys.stdout.write(os.environ.get('STUB_GH_OUTPUT', ''))\n"
            "sys.exit(int(os.environ.get('STUB_GH_EXIT', '0')))\n",
            encoding="utf-8",
        )
        fake_gh.chmod(0o755)
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        step = self.find_step(
            "publish", "Verify artifact and attestation before publishing"
        )
        script = extract_action_script(step)
        env = {
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "ASSET_NAME": ASSET_NAME,
            "CHECKSUM_NAME": CHECKSUM_NAME,
            "BUNDLE_NAME": BUNDLE_NAME,
            "SOURCE_COMMIT": "a" * 40,
            "EXPECTED_REPOSITORY_ID": expected_repository_id,
            "GITHUB_REPOSITORY": "7sh1d0w7x/state-witness",
            "GITHUB_REF_NAME": "v0.3.0",
            "RUNNER_TEMP": str(root),
            "STUB_GH_LOG": str(gh_log),
            "STUB_GH_OUTPUT": payload,
            "STUB_GH_EXIT": str(gh_exit),
        }
        result = subprocess.run(
            [bash, "-c", script],
            cwd=str(root),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(list(root.glob("state-witness-attestation.*")), [])
        return result, gh_log

    def test_release_pipeline_has_ordered_build_attest_publish_jobs(self):
        self.assertEqual(get_job_names(self.text), ["build", "attest", "publish"])
        self.assertRegex(self.attest, r"(?m)^    needs: build\s*$")
        self.assertIn("    needs: [build, attest]", self.publish)
        self.assertNotIn("continue-on-error", self.text)
        self.assertNotIn("if: always()", self.text)
        self.assertNotIn("|| true", self.text)

    def test_build_validates_tag_against_cargo_version(self):
        cargo = '[package]\nname = "state-witness"\nversion = "0.2.2"\n'
        tag_step = "Validate release tag against package version"
        self.assertIn(tag_step, self.build)
        self.assertLess(
            self.text.index(tag_step),
            self.text.index("name: Attest"),
        )
        self.assertLess(
            self.build.index(tag_step),
            self.build.index("Build static binary"),
        )
        self.assertLess(
            self.build.index(tag_step),
            self.build.index("Upload build artifact"),
        )

        accepted = self.run_build_step(tag_step, cargo_toml=cargo, tag="v0.2.2")
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

        for tag in ("v0.2.3", "0.2.2", "v0.2.2-rc1", "v0.2.2 ", ""):
            with self.subTest(tag=tag):
                result = self.run_build_step(tag_step, cargo_toml=cargo, tag=tag)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "does not match Cargo.toml package version",
                    result.stderr,
                )

        mismatched_cargo = cargo.replace('version = "0.2.2"', 'version = "0.2.3"')
        rejected = self.run_build_step(
            tag_step, cargo_toml=mismatched_cargo, tag="v0.2.2"
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("does not match Cargo.toml package version", rejected.stderr)

    def test_build_verifies_built_binary_version(self):
        cargo = '[package]\nname = "state-witness"\nversion = "0.2.2"\n'
        version_step = "Verify built binary version"
        self.assertIn(version_step, self.build)
        self.assertLess(
            self.build.index("cargo build --release --target x86_64-unknown-linux-musl"),
            self.build.index(version_step),
        )
        self.assertLess(self.build.index(version_step), self.build.index("name: Package"))
        self.assertLess(
            self.build.index(version_step),
            self.build.index("Upload build artifact"),
        )

        accepted = self.run_build_step(
            version_step,
            cargo_toml=cargo,
            binary_output="state-witness 0.2.2",
        )
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

        for output in ("state-witness 0.2.1", "state-witness 0.2.2 extra", "0.2.2", ""):
            with self.subTest(output=output):
                result = self.run_build_step(
                    version_step,
                    cargo_toml=cargo,
                    binary_output=output,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("built binary reported", result.stderr)

        failed_command = self.run_build_step(
            version_step,
            cargo_toml=cargo,
            binary_output="state-witness 0.2.2",
            binary_exit=7,
        )
        self.assertNotEqual(failed_command.returncode, 0)

    def test_build_job_checks_and_uploads_release_artifact(self):
        for command in (
            "cargo fmt --check",
            "cargo clippy --all-targets -- -D warnings",
            "cargo test --all",
            "cargo build --release --target x86_64-unknown-linux-musl",
        ):
            self.assertIn(command, self.build)
        self.assertIn("components: rustfmt, clippy", self.build)
        self.assertIn("targets: x86_64-unknown-linux-musl", self.build)
        self.assertIn('sha256sum "$ASSET_NAME" > "$CHECKSUM_NAME"', self.build)
        self.assertIn("source_commit: ${{ steps.source.outputs.commit }}", self.build)
        self.assertIn("commit=$(git rev-parse HEAD)", self.build)
        self.assertIn("name: release-build", self.build)
        self.assertIn("if-no-files-found: error", self.build)
        self.assertIn(ASSET_NAME, self.build)
        self.assertIn(CHECKSUM_NAME, self.build)
        self.assertEqual(self.text.count("actions/checkout@"), 1)
        self.assertNotIn("actions/checkout", self.attest)
        self.assertNotIn("actions/checkout", self.publish)
        for forbidden in (
            "id-token",
            "attestations",
            "contents: write",
            "actions/attest",
            "gh release",
            "GH_TOKEN",
        ):
            self.assertNotIn(forbidden, self.build)

    def test_attest_job_downloads_exact_artifact_and_uploads_bundle(self):
        self.assertIn("uses: actions/download-artifact@" + DOWNLOAD_ARTIFACT_SHA, self.attest)
        self.assertIn("name: release-build", self.attest)
        self.assertIn("path: dist", self.attest)
        self.assertIn("digest-mismatch: error", self.attest)
        self.assertIn('sha256sum -c "$CHECKSUM_NAME"', self.attest)
        self.assertIn("uses: actions/attest@" + ATTEST_SHA, self.attest)
        self.assertIn("id: attest", self.attest)
        self.assertIn(
            f"subject-path: dist/{ASSET_NAME}",
            self.attest,
        )
        self.assertIn(
            "BUNDLE_PATH: ${{ steps.attest.outputs.bundle-path }}",
            self.attest,
        )
        self.assertIn('test -f "$BUNDLE_PATH"', self.attest)
        self.assertIn('cp -- "$BUNDLE_PATH" "dist/$BUNDLE_NAME"', self.attest)
        self.assertIn("name: release-attestation", self.attest)
        self.assertIn(f"path: dist/{BUNDLE_NAME}", self.attest)
        self.assertIn("if-no-files-found: error", self.attest)
        for forbidden in ("contents: write", "gh release", "GH_TOKEN", "--clobber"):
            self.assertNotIn(forbidden, self.attest)

    def test_publish_job_verifies_checksum_and_attestation_before_release(self):
        self.assertEqual(
            self.publish.count("uses: actions/download-artifact@" + DOWNLOAD_ARTIFACT_SHA),
            2,
        )
        self.assertIn("name: release-build", self.publish)
        self.assertIn("name: release-attestation", self.publish)
        self.assertEqual(self.publish.count("digest-mismatch: error"), 2)
        self.assertIn("SOURCE_COMMIT: ${{ needs.build.outputs.source_commit }}", self.publish)
        self.assertIn('test -n "$SOURCE_COMMIT"', self.publish)
        self.assertIn('sha256sum -c "$CHECKSUM_NAME"', self.publish)
        for token in (
            "gh attestation verify",
            '--repo "$GITHUB_REPOSITORY"',
            '--bundle "dist/$BUNDLE_NAME"',
            "--predicate-type https://slsa.dev/provenance/v1",
            "--cert-oidc-issuer https://token.actions.githubusercontent.com",
            '--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml"',
            '--signer-digest "$SOURCE_COMMIT"',
            '--source-ref "refs/tags/$GITHUB_REF_NAME"',
            '--source-digest "$SOURCE_COMMIT"',
            "--deny-self-hosted-runners",
            "--format json",
            'EXPECTED_REPOSITORY_ID: "1401602481"',
            "sourceRepositoryIdentifier",
        ):
            self.assertIn(token, self.publish)

    def test_publish_uses_draft_release_and_never_replaces_published_assets(self):
        self.assertNotIn("--clobber", self.text)
        self.assertNotIn("--force", self.text)
        self.assertNotIn("actions/attest", self.publish)
        self.assertNotIn("id-token", self.publish)
        self.assertNotIn("attestations", self.publish)
        self.assertEqual(self.publish.count("GH_TOKEN: ${{ github.token }}"), 1)
        self.assertEqual(self.publish.count("GH_REPO: ${{ github.repository }}"), 1)
        self.assertEqual(self.text.count("gh release upload"), 1)
        self.assertIn("gh release view \"$tag\"", self.publish)
        self.assertIn("refusing to modify it", self.publish)
        verify_index = self.publish.index("gh attestation verify")
        create_index = self.publish.index('gh release create "$tag"')
        upload_index = self.publish.index('gh release upload "$tag"')
        edit_index = self.publish.index('gh release edit "$tag" --draft=false')
        self.assertLess(verify_index, create_index)
        self.assertLess(create_index, upload_index)
        self.assertLess(upload_index, edit_index)
        self.assertIn("--draft", self.publish)
        self.assertIn("--verify-tag", self.publish)
        upload_step = self.find_step("publish", "gh release upload")
        for variable in ("ASSET_NAME", "CHECKSUM_NAME", "BUNDLE_NAME"):
            self.assertIn(f'"dist/${variable}"', upload_step)

    def test_missing_or_failed_artifacts_fail_closed(self):
        self.assertGreaterEqual(self.text.count("if-no-files-found: error"), 2)
        self.assertEqual(self.text.count("digest-mismatch: error"), 3)
        self.assertIn('test -f "$BUNDLE_PATH"', self.attest)
        self.assertIn('test -f "dist/$ASSET_NAME"', self.publish)
        self.assertIn('test -f "dist/$CHECKSUM_NAME"', self.publish)
        self.assertIn('test -f "dist/$BUNDLE_NAME"', self.publish)
        self.assertIn("set -euo pipefail", self.attest)
        self.assertIn("set -euo pipefail", self.publish)
        self.assertNotIn("continue-on-error", self.text)
        self.assertNotIn("if: always()", self.text)
        self.assertNotIn("|| true", self.text)

    def test_publish_enforces_validated_gh_cli_contract(self):
        self.assertIn("gh version", self.publish)
        self.assertIn('"2.102.0"', self.publish)
        self.assertIn("sort -V -C", self.publish)
        self.assertIn("gh >= 2.102.0 is required", self.publish)

    def test_publish_verification_accepts_expected_certificate_repository_id(self):
        result, gh_log = self.run_publish_verification(
            payload=self.identity_payload(
                {"sourceRepositoryIdentifier": "1401602481"}
            )
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        logged = gh_log.read_text(encoding="utf-8")
        self.assertEqual(len(logged.splitlines()), 1)
        self.assertTrue(logged.startswith("attestation verify "))
        self.assertIn("--format json", logged)

    def test_publish_verification_rejects_wrong_or_missing_repository_id(self):
        cases = [
            (
                "wrong id",
                self.identity_payload({"sourceRepositoryIdentifier": "999999"}),
                "does not match expected",
            ),
            (
                "missing field",
                self.identity_payload({"subjectAlternativeName": "workflow"}),
                "missing or malformed",
            ),
            (
                "missing certificate",
                self.identity_payload(None),
                "missing certificate",
            ),
            (
                "empty certificate",
                self.identity_payload({}),
                "missing certificate",
            ),
            (
                "numeric id",
                self.identity_payload({"sourceRepositoryIdentifier": 1401602481}),
                "missing or malformed",
            ),
            (
                "empty id",
                self.identity_payload({"sourceRepositoryIdentifier": ""}),
                "missing or malformed",
            ),
            (
                "non-numeric id",
                self.identity_payload({"sourceRepositoryIdentifier": "repo-1401602481"}),
                "missing or malformed",
            ),
            (
                "null id",
                self.identity_payload({"sourceRepositoryIdentifier": None}),
                "missing or malformed",
            ),
            (
                "list id",
                self.identity_payload({"sourceRepositoryIdentifier": ["1401602481"]}),
                "missing or malformed",
            ),
            (
                "object id",
                self.identity_payload(
                    {"sourceRepositoryIdentifier": {"value": "1401602481"}}
                ),
                "missing or malformed",
            ),
            (
                "non-object certificate",
                self.identity_payload("not-a-certificate"),
                "missing certificate",
            ),
        ]
        for name, payload, message in cases:
            with self.subTest(case=name):
                result, _ = self.run_publish_verification(payload=payload)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_publish_verification_rejects_malformed_and_ambiguous_json(self):
        valid_entry = json.loads(
            self.identity_payload({"sourceRepositoryIdentifier": "1401602481"})
        )[0]
        wrong_entry = json.loads(
            self.identity_payload({"sourceRepositoryIdentifier": "999999"})
        )[0]
        cases = [
            ("invalid json", "{not-json", "invalid attestation verification JSON"),
            ("top-level object", "{}", "expected exactly one"),
            ("empty list", "[]", "expected exactly one"),
            (
                "multiple valid entries",
                json.dumps([valid_entry, valid_entry]),
                "expected exactly one",
            ),
            (
                "mixed entries",
                json.dumps([valid_entry, wrong_entry]),
                "expected exactly one",
            ),
            ("non-object entry", "[1]", "malformed verified attestation entry"),
            ("missing verificationResult", json.dumps([{}]), "missing verificationResult"),
            (
                "missing signature",
                json.dumps([{"verificationResult": {}}]),
                "missing signature",
            ),
        ]
        for name, payload, message in cases:
            with self.subTest(case=name):
                result, _ = self.run_publish_verification(payload=payload)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_publish_verification_rejects_untrusted_predicate_identity(self):
        predicate = {
            "repository_id": "1401602481",
            "sourceRepositoryIdentifier": "1401602481",
            "sourceRepositoryDigest": "a" * 40,
        }
        # Correct values in predicate must not rescue a missing certificate.
        missing_cert = self.run_publish_verification(
            payload=self.identity_payload(None, predicate)
        )[0]
        self.assertNotEqual(missing_cert.returncode, 0)
        self.assertIn("missing certificate", missing_cert.stderr)

        wrong_predicate = self.run_publish_verification(
            payload=self.identity_payload(
                {"sourceRepositoryIdentifier": "1401602481"},
                {"repository_id": "999999", "sourceRepositoryIdentifier": "999999"},
            )
        )[0]
        self.assertEqual(wrong_predicate.returncode, 0, wrong_predicate.stderr)

        mismatched_cert = self.run_publish_verification(
            payload=self.identity_payload(
                {"sourceRepositoryIdentifier": "999999"}, predicate
            )
        )[0]
        self.assertNotEqual(mismatched_cert.returncode, 0)
        self.assertIn("does not match expected", mismatched_cert.stderr)

    def test_publish_verification_failure_prevents_publication(self):
        result, gh_log = self.run_publish_verification(
            payload=self.identity_payload(
                {"sourceRepositoryIdentifier": "1401602481"}
            ),
            gh_exit=1,
        )
        self.assertNotEqual(result.returncode, 0)
        logged = gh_log.read_text(encoding="utf-8")
        self.assertEqual(len(logged.splitlines()), 1)
        self.assertTrue(logged.startswith("attestation verify "))

    def test_publish_verification_rejects_unconfigured_expected_repository_id(self):
        result, _ = self.run_publish_verification(
            payload=self.identity_payload(
                {"sourceRepositoryIdentifier": "1401602481"}
            ),
            expected_repository_id="not-a-repo-id",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected repository ID is not configured", result.stderr)


class ActionShellTests(ActionHarness):
    def test_clean_exit_zero_true_and_false(self):
        for mode in ("true", "false"):
            with self.subTest(mode=mode):
                self.bin_log.unlink(missing_ok=True)
                self.curl_log.unlink(missing_ok=True)
                result = self.run_action(fail_on_findings=mode, exit_code=0)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "")
                self.assertEqual(
                    self.bin_log.read_text(encoding="utf-8").splitlines(),
                    ["sysctl", "--json"],
                )

    def test_findings_exit_one_true_and_false(self):
        true_result = self.run_action(fail_on_findings="true", exit_code=1)
        self.assertEqual(true_result.returncode, 1)

        self.bin_log.unlink()
        false_result = self.run_action(fail_on_findings="false", exit_code=1)
        self.assertEqual(false_result.returncode, 0)
        self.assertEqual(
            self.bin_log.read_text(encoding="utf-8").splitlines(),
            ["sysctl", "--json"],
        )

    def test_operational_failure_exit_two_not_masked(self):
        for mode in ("true", "false"):
            with self.subTest(mode=mode):
                result = self.run_action(fail_on_findings=mode, exit_code=2)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_unexpected_exit_seven_not_masked(self):
        for mode in ("true", "false"):
            with self.subTest(mode=mode):
                result = self.run_action(fail_on_findings=mode, exit_code=7)
                self.assertEqual(result.returncode, 7, result.stderr)

    def test_invalid_boolean_fails_closed(self):
        for value in ("yes", "TRUE", "1", "", "false "):
            with self.subTest(value=value):
                result = self.run_action(fail_on_findings=value)
                self.assertEqual(result.returncode, 2)
                self.assertIn("invalid fail-on-findings", result.stderr)
                self.assertFalse(self.curl_log.exists())
                self.assertFalse(self.bin_log.exists())

    def test_command_and_version_validation(self):
        for command in ("ssh", "sysctl", "firewall", "users", "atomic"):
            with self.subTest(command=command):
                result = self.run_action(command=command)
                self.assertEqual(result.returncode, 0, result.stderr)
        self.bin_log.unlink()
        self.curl_log.unlink()

        for command in ("version", "rm", "sysctl; id", ""):
            with self.subTest(command=command):
                result = self.run_action(command=command)
                self.assertEqual(result.returncode, 2)
                self.assertIn("invalid command", result.stderr)
        for version in ("v0.2", "0.2.2", "latest/../../../x", "v0.2.2; id", "../v0.2.2"):
            with self.subTest(version=version):
                result = self.run_action(version=version)
                self.assertEqual(result.returncode, 2)
                self.assertIn("invalid version", result.stderr)
        self.assertFalse(self.bin_log.exists())
        self.assertFalse(self.curl_log.exists())

    def test_shell_metacharacters_and_command_injection_are_rejected(self):
        marker = self.temp / "injected"
        attempts = [
            {"command": f"sysctl; touch {marker}"},
            {"version": f"latest; touch {marker}"},
            {"args": f"--json; touch {marker}"},
            {"args": f"$(touch {marker})"},
            {"fail_on_findings": f"true; touch {marker}"},
        ]
        for overrides in attempts:
            with self.subTest(overrides=overrides):
                result = self.run_action(**overrides)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("touch", result.stdout)
                self.assertFalse(marker.exists())
        self.assertFalse(self.curl_log.exists())
        self.assertFalse(self.bin_log.exists())

    def test_spaces_and_quoted_arguments(self):
        result = self.run_action(args="  --json   --quiet  ")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.bin_log.read_text(encoding="utf-8").splitlines(),
            ["sysctl", "--json", "--quiet"],
        )

        self.bin_log.unlink()
        for args in ("--json '--quiet'", '--json "--quiet"', "--json --other"):
            with self.subTest(args=args):
                result = self.run_action(args=args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("invalid args", result.stderr)
        self.assertFalse(self.bin_log.exists())

    def test_missing_checksum_rejected_before_execution(self):
        result = self.run_action(mode="missing_checksum")
        self.assertEqual(result.returncode, 2)
        self.assertIn("failed to download", result.stderr)
        self.assertFalse(self.bin_log.exists())

    def test_missing_binary_rejected(self):
        result = self.run_action(mode="missing_binary")
        self.assertEqual(result.returncode, 2)
        self.assertIn("failed to download", result.stderr)
        self.assertFalse(self.bin_log.exists())

    def test_malformed_checksum_rejected_before_execution(self):
        digest = "a" * 64
        malformed = [
            "",
            "not-a-checksum\n",
            f"{digest[:63]}  {ASSET_NAME}\n",
            f"{digest}  other-file\n",
            f"{digest}  ../{ASSET_NAME}\n",
            f"{digest}  {ASSET_NAME}\nextra\n",
        ]
        for content in malformed:
            with self.subTest(content=content):
                result = self.run_action(checksum_content=content)
                self.assertEqual(result.returncode, 2)
                self.assertIn("malformed checksum", result.stderr)
                self.assertFalse(self.bin_log.exists())

    def test_incorrect_checksum_rejected_before_execution(self):
        result = self.run_action(checksum_content=f"{'0' * 64}  {ASSET_NAME}\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("checksum mismatch", result.stderr)
        self.assertFalse(self.bin_log.exists())

    def test_successful_checksum_verification_runs_binary(self):
        result = self.run_action(
            args="--json --quiet",
            exit_code=1,
            fail_on_findings="false",
            stdout='[{"id":"TEST","status":"pass"}]',
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '[{"id":"TEST","status":"pass"}]')
        self.assertEqual(
            self.bin_log.read_text(encoding="utf-8").splitlines(),
            ["sysctl", "--json", "--quiet"],
        )
        self.assertEqual(len(self.curl_log.read_text(encoding="utf-8").splitlines()), 2)

    def test_cleanup_removes_temporary_work_directory(self):
        for content in (None, f"{'0' * 64}  {ASSET_NAME}\n"):
            with self.subTest(content=content):
                result = self.run_action(checksum_content=content)
                self.assertIn(result.returncode, (0, 2))
                leftovers = list(self.work.glob("state-witness-action.*"))
                self.assertEqual(leftovers, [])


class LocalBuildSmokeTests(ActionHarness):
    def test_local_build_runs_through_action(self):
        candidate = os.environ.get("STATE_WITNESS_LOCAL_BINARY")
        binary = Path(candidate) if candidate else ROOT / "target/release/state-witness"
        if not binary.exists():
            message = "release binary not built; run `cargo build --release` first"
            if os.environ.get("STATE_WITNESS_REQUIRE_LOCAL_BINARY") == "1":
                self.fail(message)
            self.skipTest(message)

        result = self.run_action(
            command="sysctl",
            args="--json",
            fail_on_findings="false",
            binary_source=binary,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = json.loads(result.stdout)
        self.assertIsInstance(parsed, list)
        self.assertTrue(parsed)
        self.assertEqual(len(self.curl_log.read_text(encoding="utf-8").splitlines()), 2)

    def test_missing_local_binary_fails_when_required(self):
        env = os.environ.copy()
        env["STATE_WITNESS_LOCAL_BINARY"] = str(self.temp / "missing-state-witness")
        env["STATE_WITNESS_REQUIRE_LOCAL_BINARY"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                "tests",
                "-p",
                "test_action.py",
                "-k",
                "test_local_build_runs_through_action",
                "-v",
            ],
            cwd=str(ROOT),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release binary not built", result.stdout + result.stderr)
        self.assertNotIn("skipped", (result.stdout + result.stderr).lower())


if __name__ == "__main__":
    unittest.main()

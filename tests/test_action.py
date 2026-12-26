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

#!/usr/bin/env python3
"""Repository safety and source-owned successor CI contract (stdlib only)."""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import runpy
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SHARDS = {'contract': ['tests/test_canary_contract.py'], 'ci-negative': ['tests/test_ci.py'], 'local-review': ['tests/test_local_review.py', 'tests/test_create_review_pr.py'], 'app-gate': ['tests/test_reviewer_app.py', 'tests/test_portable_review.py']}
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
PR_ENV = {"CI_HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
          "CI_BASE_SHA": "${{ github.event.pull_request.base.sha }}"}
CODE = {"scripts/verify.py", "tests/test_canary_contract.py", "tests/test_ci.py"}
OPTIONAL_CODE = {"scripts/local_review.py", "tests/test_local_review.py", "scripts/reviewer_app.py", "tests/test_reviewer_app.py", "scripts/create_review_pr.py", "tests/test_create_review_pr.py"}
PORTABLE = ['scripts/review_contract.py', 'scripts/review_broker.py', 'scripts/review_runner.py', 'scripts/review_followups.py', 'tests/test_portable_review.py', '.github/workflows/review-followups.yml']
NATIVE_SIGNING = ['scripts/protected_native_signing.py', 'tests/test_protected_native_signing.py']
NATIVE_SIGNING_CASES = 11
OPTIONAL_CODE.update(path for path in PORTABLE + NATIVE_SIGNING if path.endswith(".py"))
NATIVE_INPUTS = {
    "scripts/native_consume_guard.py": "f1003d6f648f6c447e1dd9e7a6ace8c7a95f32c5d129f62b63d6d0705db36c66",
    "scripts/native_observer_child.py": "841a897fd5996f63b3fff18b49fee347bb9bf1411a2d69546f8c81c3083df63d",
    "tests/fixtures/native-consume-clock.json": "1641992878cb66563500049184fece0b95885aa52dd2d29154a21f679107c906",
}
CODE.update(path for path in NATIVE_INPUTS if path.endswith(".py"))
OWNER_RULES = {"/.github/** @KleinPerkins", "/.github/pr-automation.json @KleinPerkins",
               "/.github/pr-verification.json @KleinPerkins", "/_ops/** @KleinPerkins",
               "/scripts/** @KleinPerkins", "/tests/** @KleinPerkins", "/docs/** @KleinPerkins",
               "/AGENTS.md @KleinPerkins", "/README.md @KleinPerkins", "/SECURITY.md @KleinPerkins"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def regular(path: Path) -> None:
    require(path.is_file() and not path.is_symlink(), f"not a regular non-symlink file: {path.name}")


def load_json(path: Path) -> dict:
    regular(path)
    result = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(result, dict), f"{path.name} must contain an object")
    return result


def check_policy(root: Path) -> None:
    policy = load_json(root / ".github/ci-contract.json")
    require(set(policy) == {"schema", "repository", "successor", "shards", "protected_paths",
                            "integration_allowlist", "legacy", "coverage_mapping"}, "unexpected contract fields")
    require(policy["schema"] == "canary-ci-contract/v1", "wrong successor schema")
    require(policy["repository"] == {"owner":"KleinPerkins", "name":"kp-pr-bot-canary",
                                    "id":1297059298, "default_branch":"main"}, "repository identity drift")
    require(policy["successor"] == {"actions_app_id":15368, "reviewer_app_id":4217367,
                                    "required_check":"ci-required", "workflow":".github/workflows/ci.yml",
                                    "workflow_name":"CI", "activation":"gated"}, "successor identity drift")
    require(policy["shards"] == SHARDS, "closed shard command set drift")
    require(policy["protected_paths"] == [".github", "scripts", "tests", "docs", "AGENTS.md", "README.md",
                                           "SECURITY.md", "CODEOWNERS", "_ops"], "protected surface drift")
    require(policy["integration_allowlist"] == ["scripts/local_review.py", "tests/test_local_review.py",
                                               "docs/local-review.md", ".github/workflows/reviewer-app.yml",
                                               "scripts/reviewer_app.py", "tests/test_reviewer_app.py",
                                               "docs/github-delivery.md", ".github/review-enrollments.json",
                                               "scripts/create_review_pr.py", "tests/test_create_review_pr.py",
                                               "docs/pr-creation.md"] + PORTABLE + NATIVE_SIGNING
            + list(NATIVE_INPUTS), "integration allowlist drift")
    require(policy["legacy"] == {"mode":"historical-until-control-cutover",
                                "files":[".github/pr-automation.json", ".github/pr-recipe.json",
                                         ".github/pr-automation.lock.json", ".github/pr-verification.json"],
                                "aggregate":"pr-automation / verify",
                                "custom":"pr-automation / job:repo.kp-pr-bot-canary.m3-verify"}, "legacy mapping drift")
    require(set(policy["coverage_mapping"]) == {"regular_inputs", "identity", "topology", "ownership",
                                                "inertness", "operator_docs", "native_consume_clock"}, "CI obligations unmapped")
    require(all(isinstance(v, str) and len(v) > 30 for v in policy["coverage_mapping"].values()), "empty coverage mapping")
    for name in policy["legacy"]["files"]:
        regular(root / name)
    for name in (".github/CODEOWNERS", "README.md", "AGENTS.md", "scripts/verify.py", *CODE, *NATIVE_INPUTS):
        regular(root / name)


def check_workflow(workflow: dict) -> None:
    require(set(workflow) == {"name", "on", "permissions", "concurrency", "jobs"}, "workflow fields drift")
    require(workflow["name"] == "CI", "wrong workflow name")
    require(workflow["on"] == {"pull_request":{"types":["opened", "reopened", "synchronize", "ready_for_review"]},
                                "push":{"branches":["main"]}}, "unsafe or incomplete triggers")
    require(workflow["permissions"] == {"contents":"read"}, "CI must have contents-read only")
    require(workflow["concurrency"] == {"group":"ci-${{ github.event.pull_request.number || github.ref }}",
                                         "cancel-in-progress":True}, "concurrency drift")
    jobs = workflow["jobs"]
    require(set(jobs) == {*SHARDS, "ci-required"}, "missing or extra CI jobs")
    checkout = {"uses":CHECKOUT, "with":{"ref":"${{ github.sha }}", "persist-credentials":False, "fetch-depth":2}}
    for name, job in jobs.items():
        require(job.get("runs-on") == "ubuntu-24.04", "only free standard hosted Ubuntu is allowed")
        require(job.get("timeout-minutes") == 5, "bounded timeout required")
        require(job.get("name") == name, "job/check name drift")
        require(job.get("steps", [None])[0] == checkout, "checkout must pin action and exact revision without credentials")
        if name in SHARDS:
            require(set(job) == {"name", "runs-on", "timeout-minutes", "outputs", "steps"}, "unsafe shard fields")
            require(job["outputs"] == {"receipt":"${{ steps.verify.outputs.receipt }}"}, "shard receipt not exported")
            require(job["steps"] == [checkout, {"name":"Run "+name, "id":"verify", "env":PR_ENV,
                                                "run":"python3 -I -B scripts/verify.py shard --shard "+name}],
                    "shard execution must run its closed nonempty suite")
        else:
            require(set(job) == {"name", "needs", "if", "runs-on", "timeout-minutes", "steps"}, "unsafe aggregate fields")
            require(job["needs"] == list(SHARDS), "aggregate needs every shard exactly once")
            require(job["if"] == "${{ always() }}", "aggregate must always run")
            require(job["steps"] == [checkout, {"name":"Require every exact-run shard",
                                                "env":dict(PR_ENV, CI_NEEDS="${{ toJSON(needs) }}"),
                                                "run":"python3 -I -B scripts/verify.py aggregate"}],
                    "aggregate must verify actual needs and run identity")


def check_ownership(root: Path) -> None:
    path = root / ".github/CODEOWNERS"
    regular(path)
    rules = {line.strip() for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")}
    require(OWNER_RULES <= rules, f"missing protected ownership: {sorted(OWNER_RULES - rules)}")
    # A later rule can override an earlier match. Restrict every effective owner line.
    require(all(line.split()[1:] == ["@KleinPerkins"] for line in rules), "unexpected ownership override")


def check_surface(root: Path) -> None:
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if ".git" in path.relative_to(root).parts:
            continue
        require(not path.is_symlink(), f"symlink fixture is forbidden: {relative}")
        if not path.is_file():
            continue
        require(stat.S_ISREG(path.stat().st_mode), f"nonregular fixture: {relative}")
        require(not path.stat().st_mode & 0o111, f"canary fixture must not be executable: {relative}")
        if relative.startswith(".github/workflows/"):
            require(relative in {".github/workflows/ci.yml", ".github/workflows/reviewer-app.yml", ".github/workflows/review-followups.yml"}, f"unexpected workflow: {relative}")
        elif path.suffix == ".py":
            require(relative in CODE | OPTIONAL_CODE, f"unexpected code: {relative}")
        else:
            require(path.suffix in {".json", ".md", ".txt", ".yml"}
                    or relative in {".canary-bypass-test", ".gitignore", ".github/CODEOWNERS"},
                    f"unexpected production-code surface: {relative}")


def check_docs(root: Path) -> None:
    text = (root / "README.md").read_text()
    for phrase in ("1297059298", "15368", "4217367", "ci-required", "contract", "ci-negative",
                   "historical", "publication", "qualified", "independent review", "merge revision"):
        require(phrase in text.lower(), f"README successor contract missing: {phrase}")
    for phrase in ("GitHub Actions remain paused", "no workflow content belongs", "verifier App `4274739` posts"):
        require(phrase not in text, f"README retains obsolete active-design claim: {phrase}")


class CanaryContract(unittest.TestCase):
    def test_protected_native_signing(self):
        fixture = runpy.run_path(str(ROOT / "tests/test_protected_native_signing.py"))
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(fixture["ProtectedNativeSigning"])
        discovered = suite.countTestCases()
        self.assertEqual(discovered, NATIVE_SIGNING_CASES, "native signing fixture discovery drift")
        result = unittest.TestResult()
        suite.run(result)
        self.assertEqual(result.testsRun, discovered, "native signing fixture run count differs from discovery")
        self.assertTrue(result.wasSuccessful(), f"native signing fixtures failed: {result.errors + result.failures}; "
                        f"unexpected successes: {result.unexpectedSuccesses}")
        self.assertEqual(result.skipped, [], "native signing fixtures must not skip")
        print(f"Native signing fixtures: {result.testsRun}/{discovered} ran successfully, no skips")

    def test_protected_native_signing_rejects_invalid_results(self):
        def passing(self):
            pass

        @unittest.expectedFailure
        def unexpectedly_passing(self):
            pass

        @unittest.skip("synthetic skipped fixture")
        def skipped(self):
            pass

        complete = {f"test_{index}": passing for index in range(NATIVE_SIGNING_CASES)}
        for methods, reason in (
            ({"test_only": passing}, "fixture discovery drift"),
            (dict(complete, test_0=unexpectedly_passing), "fixtures failed"),
            (dict(complete, test_0=skipped), "skip"),
        ):
            with self.subTest(reason=reason):
                case = type("ProtectedNativeSigning", (unittest.TestCase,), methods)
                with patch.object(runpy, "run_path", return_value={"ProtectedNativeSigning": case}):
                    with self.assertRaisesRegex(AssertionError, reason):
                        self.test_protected_native_signing()

    def test_policy_identity_and_regular_inputs(self):
        check_policy(ROOT)

    def test_complete_workflow_topology_and_permissions(self):
        check_workflow(load_json(ROOT / ".github/workflows/ci.yml"))

    def test_protected_ownership(self):
        check_ownership(ROOT)

    def test_inert_fixture_surface(self):
        check_surface(ROOT)

    def test_operator_description(self):
        check_docs(ROOT)

    def test_native_consume_clock_and_post_step_child(self):
        inputs = dict(NATIVE_INPUTS)
        inputs["scripts/review_contract.py"] = "ccdd5b69fecf0ec200bcb85677bc5911acb0a88a159a4bc953ba59a275ba64d7"
        pinned = {}
        for name, expected in inputs.items():
            path = ROOT / name
            regular(path)
            pinned[name] = path.read_bytes()
            self.assertEqual(sha256(pinned[name]).hexdigest(), expected, name)

        def load_pinned(name):
            ns = {"__name__": Path(name).stem}
            exec(compile(pinned[name], str(ROOT / name), "exec"), ns)
            return SimpleNamespace(**ns)

        guard = load_pinned("scripts/native_consume_guard.py")
        contract = load_pinned("scripts/review_contract.py")
        f = json.loads(pinned["tests/fixtures/native-consume-clock.json"])
        schedule, issue, request = (f[k] for k in ("schedule", "issue", "request"))
        prefix, rows = f["prefix"], f["rows"]
        routes = {row["url"].removeprefix(guard.API_ROOT): row["data"] for row in prefix + rows}
        source_bytes = base64.b64decode(prefix[0]["data"]["content"], validate=True)
        run, attempt = (request["observer"][k] for k in ("run", "attempt"))
        lineage = request["lineage"]
        command = lineage["command"]
        command_at = contract.timestamp(routes[f"/issues/comments/{command}"]["created_at"])
        run_at = contract.timestamp(routes[f"/actions/runs/{run}/attempts/{attempt}"]["run_started_at"])
        consume_at, stock_at = (contract.timestamp(v) for v in (lineage["accepted_at"], request["observer"]["started"]))
        self.assertTrue(command_at < run_at < consume_at < stock_at)

        def source(revision, path):
            self.assertEqual((revision, path), (request["profile"]["base"], schedule["workflow"]["path"]))
            return source_bytes

        accepted = []

        def consume(issue_id, decision):
            self.assertEqual(issue_id, lineage["issue"])
            accepted.append(decision)
            return True

        def authorize(clock, *, current=lambda: schedule, read=routes.__getitem__):
            return guard.authorize_provider(contract, read, source, schedule, issue, lineage["before"],
                                            run=run, command=command, now=clock, current_schedule=current,
                                            consume=consume, provisional=True)

        second = timedelta(seconds=1)
        microsecond = timedelta(microseconds=1)
        refusals = (
            ("early", lambda: authorize(run_at - second)),
            ("fraction before stock", lambda: authorize(stock_at - microsecond)),
            ("fraction after stock", lambda: authorize(stock_at + microsecond)),
            ("non-UTC clock", lambda: authorize(consume_at.astimezone(timezone(timedelta(hours=1))))),
            ("expired", lambda: authorize(contract.timestamp(schedule["expiry"]) + second)),
            ("assignment drift", lambda: authorize(consume_at, current=lambda: dict(schedule, scope="wrong"))),
            ("other command", lambda: authorize(consume_at, read=lambda path: (
                dict(routes[path], body="not the fixed command") if path == f"/issues/comments/{command}" else routes[path]))),
        )
        for label, action in refusals:
            with self.subTest(guard=label):
                with self.assertRaises(guard.Hold):
                    action()
                self.assertEqual(accepted, [])
        decision = authorize(consume_at)
        self.assertEqual(accepted, [f["expected"]["accepted"]])
        self.assertEqual(decision["consumed_at"], lineage["accepted_at"])

        def stamp(value):
            return value.isoformat().replace("+00:00", "Z")

        def wire(when):
            selected = deepcopy(request)
            selected["lineage"]["accepted_at"] = when
            return contract.canonical({
                "request": selected, "request_sha256": guard.digest(contract.canonical(selected)),
                "profile_sha256": guard.digest(contract.canonical(selected["profile"])),
                "responses": prefix + rows + rows,
            })

        child = ROOT / "scripts/native_observer_child.py"
        with TemporaryDirectory(prefix="canary-native-clock-") as scratch:
            def child_run(when):
                return subprocess.run([sys.executable, "-I", "-S", "-B", str(child)],
                                      input=wire(when), capture_output=True, timeout=5, check=False,
                                      cwd=scratch, env={"HOME": scratch, "TMPDIR": scratch, "LC_ALL": "C"})

            result = child_run(decision["consumed_at"])
            payload = contract.canonical(f["expected"])
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            self.assertEqual(result.stdout, payload + b"\ncanary-observed v1 " + guard.digest(payload).encode() + b"\n")
            denied_child = (stamp(run_at - second), stamp(stock_at + second), stamp(stock_at - microsecond))
            for when in denied_child:
                with self.subTest(child=when):
                    result = child_run(when)
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", b""))
        print(f"Native consume clock: 1 guard-to-child pass, {len(refusals)} guard and {len(denied_child)} child refusals",
              flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)

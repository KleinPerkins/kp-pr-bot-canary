#!/usr/bin/env python3
"""Repository safety and source-owned successor CI contract (stdlib only)."""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SHARDS = {
    'contract': [
        'tests/test_canary_contract.py',
    ],
    'ci-negative': [
        'tests/test_ci.py',
    ],
    'local-review': [
        'tests/test_local_review.py',
        'tests/test_create_review_pr.py',
    ],
    'app-gate': [
        'tests/test_reviewer_app.py',
        'tests/test_portable_review.py',
        'tests/test_native_gate.py',
    ],
}
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
PR_ENV = {"CI_HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
          "CI_BASE_SHA": "${{ github.event.pull_request.base.sha }}"}
CODE = {"scripts/verify.py", "tests/test_canary_contract.py", "tests/test_ci.py"}
OPTIONAL_CODE = {"scripts/local_review.py", "tests/test_local_review.py", "scripts/reviewer_app.py", "tests/test_reviewer_app.py", "scripts/create_review_pr.py", "tests/test_create_review_pr.py"}
PORTABLE = ['scripts/review_contract.py', 'scripts/review_broker.py', 'scripts/review_runner.py', 'scripts/review_followups.py', 'tests/test_portable_review.py', '.github/workflows/review-followups.yml']
NATIVE_SIGNING = ['scripts/protected_native_signing.py', 'tests/test_protected_native_signing.py']
NATIVE_SIGNING_CASES = 11
NATIVE_TRIAL = ['scripts/native_gate.py', 'tests/test_native_gate.py']
OPTIONAL_CODE.update(path for path in PORTABLE + NATIVE_SIGNING + NATIVE_TRIAL if path.endswith(".py"))
NATIVE_INPUTS = {
    "scripts/native_consume_guard.py": "f1003d6f648f6c447e1dd9e7a6ace8c7a95f32c5d129f62b63d6d0705db36c66",
    "scripts/native_observer_child.py": "03bec1e7fb055776cd7b891340ec29d4c32effab8c7e1c3f18cc9a1b0896335a",
    "tests/fixtures/native-consume-clock.json": "804f388dfc5510dccdbd51316eaedb3e9bd85ef47181a4599cc7691311280029",
}
CODE.update(path for path in NATIVE_INPUTS if path.endswith(".py"))
EVALUATOR = dict(readback="native_review_readback", publication="native_review_publication",
                 scope="native_review_scope", material="native_review_material",
                 diff="native_review_diff", evidence="review_evidence")
GUIDELINES = ".factory/skills/review-guidelines/SKILL.md"
CONSUMER = (".github/native-review.md", GUIDELINES, *(f"scripts/{module}.py" for module in EVALUATOR.values()),
            "scripts/native_settlement.py", "scripts/native_exact.py", "scripts/native_capture.py",
            "scripts/native_notice.py", "scripts/native_profile.py")
CODE.update(path for path in CONSUMER if path.endswith(".py"))
NATIVE_ACTIONS = ("scripts/native_actions.py", "scripts/native_supervisor.py", "scripts/native_producer.py",
                  "scripts/native_stock_results.py", "scripts/native_holder.py",
                  ".github/workflows/native-observer.yml", ".github/workflows/native-review.yml")
CODE.update(path for path in NATIVE_ACTIONS if path.endswith(".py"))
# The native observer reads these as source fixtures; the shard must not import them.
NATIVE_TIMER_FIXTURES = {
    "timer.py": rb"# The documented timeout is five seconds\.\nlimit = (?:[1-9][0-9]?|1[01][0-9]|120)\n",
    "test_timer.py": rb"assert configured_limit\(\) == 5\n",
}
OWNER_RULES = {"/.github/** @KleinPerkins", "/.github/pr-automation.json @KleinPerkins",
               "/.github/pr-verification.json @KleinPerkins", "/_ops/** @KleinPerkins",
               "/scripts/** @KleinPerkins", "/tests/** @KleinPerkins", "/docs/** @KleinPerkins",
               "/AGENTS.md @KleinPerkins", "/README.md @KleinPerkins", "/SECURITY.md @KleinPerkins",
               f"/{GUIDELINES} @KleinPerkins"}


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
                                           "SECURITY.md", "CODEOWNERS", "_ops", GUIDELINES], "protected surface drift")
    require(policy["integration_allowlist"] == ["scripts/local_review.py", "tests/test_local_review.py",
                                               "docs/local-review.md", ".github/workflows/reviewer-app.yml",
                                               "scripts/reviewer_app.py", "tests/test_reviewer_app.py",
                                               "docs/github-delivery.md", ".github/review-enrollments.json",
                                               "scripts/create_review_pr.py", "tests/test_create_review_pr.py",
                                               "docs/pr-creation.md"] + PORTABLE + NATIVE_SIGNING
            + list(NATIVE_INPUTS) + list(CONSUMER) + list(NATIVE_ACTIONS)
            + list(NATIVE_TIMER_FIXTURES) + NATIVE_TRIAL, "integration allowlist drift")
    require(policy["legacy"] == {"mode":"historical-until-control-cutover",
                                "files":[".github/pr-automation.json", ".github/pr-recipe.json",
                                         ".github/pr-automation.lock.json", ".github/pr-verification.json"],
                                "aggregate":"pr-automation / verify",
                                "custom":"pr-automation / job:repo.kp-pr-bot-canary.m3-verify"}, "legacy mapping drift")
    require(set(policy["coverage_mapping"]) == {"regular_inputs", "identity", "topology", "ownership",
                                                "inertness", "operator_docs", "native_consume_clock",
                                                "native_replay_source", "native_actions_source"}, "CI obligations unmapped")
    require(all(isinstance(v, str) and len(v) > 30 for v in policy["coverage_mapping"].values()), "empty coverage mapping")
    for name in policy["legacy"]["files"]:
        regular(root / name)
    for name in (".github/CODEOWNERS", "README.md", "AGENTS.md", "scripts/verify.py", *CODE,
                 *NATIVE_INPUTS, *CONSUMER, *NATIVE_TIMER_FIXTURES):
        regular(root / name)
    require((root/GUIDELINES).read_bytes() == (root/".github/native-review.md").read_bytes(),
            "stock base guideline differs from the independently pinned evaluator instructions")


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
            require(relative in {".github/workflows/ci.yml", ".github/workflows/reviewer-app.yml", ".github/workflows/review-followups.yml", *NATIVE_ACTIONS[-2:]}, f"unexpected workflow: {relative}")
        elif relative in NATIVE_TIMER_FIXTURES:
            with path.open("rb") as fixture:
                require(re.fullmatch(NATIVE_TIMER_FIXTURES[relative], fixture.read(128)) is not None,
                        f"invalid inert timer fixture: {relative}")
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


def check_native_enrollment(root, c, n, producer, settlement):
    from review_evidence import _policy

    files = {n.SCHEDULE_PATH, producer.PROFILE, settlement.REPLAY_PROFILE}
    resolution = ".github/native-exact-resolutions.json"
    policy_raw = (root / settlement.REPLAY_POLICY).read_bytes()
    policy = c.parse(policy_raw)
    require(type(policy) is dict and policy.get("portable_review") == "v2", "missing ordinary review policy")
    keys = {k for k in policy if k.startswith("native_exact_")}
    if not keys:
        # This path reads only local files. That Producer and App also refuse an unassigned policy before any
        # hosted read is asserted in test_unassigned_policy_holds_native_producer_and_app_before_hosted_reads.
        require(not any(os.path.lexists(root / path) for path in files | {resolution}),
                "native inputs without a protected assignment")
        return policy_raw

    pins = {producer.PROFILE:"native_exact_observer_sha256",
            settlement.REPLAY_PROFILE:"native_exact_profile_sha256",
            resolution:"native_exact_resolutions_sha256"}
    required = {"native_exact_notice_version","native_exact_assignment","native_exact_settlement_sha256",
                "native_exact_evaluator_sha256",pins[producer.PROFILE],pins[settlement.REPLAY_PROFILE]}
    # The native_exact_ keys are a closed set, so a second assignment slot is rejected by design. The "second slot"
    # case in test_exact_native_enrollment_is_a_single_closed_slot asserts it.
    require(keys in (required,required | {pins[resolution]}) and type(policy["native_exact_notice_version"]) is int
            and policy["native_exact_notice_version"] == 3 and policy.get("enabled") is True
            and policy.get("schema") == "g1-review-enrollments/v1" and type(policy.get("repository_id")) is int
            and policy["repository_id"] == n.RID
            and policy.get("repository_names") == [n.REPO], "unexpected native policy fields or identity")
    require(policy["native_exact_evaluator_sha256"] == settlement.EVALUATOR_SHA256
            and policy["native_exact_settlement_sha256"] == n.digest((root/"scripts/native_settlement.py").read_bytes()),
            "unbound native evaluator or settlement")

    def blob(path):
        file = root / path
        regular(file)
        require(not file.stat().st_mode & 0o111, "executable native input")
        with file.open("rb") as stream:
            data = stream.read(30001)
        require(0 < len(data) <= 30000, "native input outside byte bound")
        return data

    def pinned(path):
        raw = blob(path)
        value = c.parse(raw)
        require(type(value) is dict and c.canonical(value) == raw and n.digest(raw) == policy[pins[path]],
                f"native policy pin differs: {path}")
        return value

    row = policy["native_exact_assignment"]
    number = row.get("pr") if type(row) is dict else None
    frozen = n.load_schedule(c,policy,blob,number)
    require(set(frozen) == {"pr","node","head","rule","scope","paths","workflow","actor",
                            "publisher","start","expiry","prior"}
            and frozen["paths"] == ["timer.py"] and frozen["actor"] == producer.OWNER
            and type(frozen["publisher"]) is int and frozen["publisher"] > 0
            and frozen["publisher"] != producer.OWNER and n.oid(frozen["head"]) and n.oid(frozen["scope"],64)
            and type(frozen["node"]) is str and re.fullmatch(r"PR_[\w-]{1,100}",frozen["node"],re.ASCII)
            and c.timestamp(frozen["start"]) < c.timestamp(frozen["expiry"]),
            "invalid one-PR native schedule")
    observer = pinned(producer.PROFILE)
    require(set(observer) == {"before_workflow","base_timer_sha","timer_sha","test_sha","child_sha256","scope_inputs"}
            and all(n.oid(observer[k]) for k in ("base_timer_sha","timer_sha","test_sha"))
            and observer["child_sha256"] == n.digest((root/"scripts/native_observer_child.py").read_bytes())
            and observer["test_sha"] == n.git_oid("blob",(root/"test_timer.py").read_bytes()),
            "invalid native observer profile")
    for graph,path in ((frozen["workflow"],producer.AFTER_PATH),(observer["before_workflow"],producer.BEFORE_PATH)):
        require(type(graph) is dict and graph.get("path") == path, "wrong native workflow path")
        n.workflow_source(graph,frozen["head"],lambda _,p:(root/p).read_bytes())
    scope = observer["scope_inputs"]
    fields = ("brief_text","material","requested")
    require(type(scope) is dict and set(scope) == set(fields) and type(scope["brief_text"]) is str
            and all(type(scope[k]) is list for k in fields[1:])
            and n.digest(c.canonical([scope[k] for k in fields])) == frozen["scope"], "native configured scope differs")
    replay = pinned(settlement.REPLAY_PROFILE)
    require(set(replay) == {"schema","slot","scope_sha256","policy"}
            and replay["schema"] == "canary-exact-replay/v1" and type(replay["policy"]) is dict
            and replay["slot"] == [n.RID,number,frozen["node"],frozen["head"]]
            and replay["scope_sha256"] == frozen["scope"], "native replay slot or scope differs")
    _policy(replay["policy"])
    require(replay["policy"]["scope_sha256"] == frozen["scope"]
            and replay["policy"]["required_passes"] == ["candidates","validator"],
            "native replay policy does not cover the assigned scope and both passes")
    prior = frozen["prior"]
    require((prior is not None) == (pins[resolution] in keys) == os.path.lexists(root / resolution),
            "native resolution and prior assignment disagree")
    if prior is not None:
        require(type(prior) is dict and set(prior) == {"schedule","terminal_sha256"}
                and n.oid(prior["terminal_sha256"],64) and type(prior["schedule"]) is dict,
                "invalid native predecessor designation")
        old = prior["schedule"]
        require(set(old) == (set(frozen) - {"pr","node","head","paths"}) | {"target"}
                and old["prior"] is None and type(old["target"]) is dict,
                "invalid first native predecessor shape")
        target = c.validate_tuple(old["target"])
        require((target["repository"],target["repository_id"],target["pr"],target["pr_node_id"])
                == (n.REPO,n.RID,number,frozen["node"]) and target["head_sha"] != frozen["head"],
                "native predecessor is not the same PR on a different head")
        n.verify_owner_rule(c,old["rule"],number)
        resolved = pinned(resolution)
        require(set(resolved) == {"head","prior","resolutions"} and resolved["head"] == frozen["head"]
                and resolved["prior"] == prior["terminal_sha256"] and type(resolved["resolutions"]) is list
                and 0 < len(resolved["resolutions"]) <= 8, "native resolution differs from designated predecessor")
    # Always exercise the unassigned entrypoints, even while testing an assigned checkout.
    return c.canonical({k:v for k,v in policy.items() if k not in keys})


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

    def test_protected_native_producer_workflows(self):
        before,after = (load_json(ROOT / path) for path in NATIVE_ACTIONS[-2:])
        self.assertEqual(before["on"],{"workflow_dispatch":{}})
        self.assertEqual(after["on"],{"issue_comment":{"types":["created"]}})
        self.assertEqual(after["concurrency"],{"group":"canary-native-${{ github.event.issue.number }}",
                                              "cancel-in-progress":False})
        self.assertEqual(before["concurrency"],{"group":"canary-native-before","cancel-in-progress":False})
        permissions = {"contents":"read","actions":"read","checks":"read","pull-requests":"read"}
        self.assertEqual(before["permissions"],permissions)
        self.assertEqual(after["permissions"],permissions)
        self.assertEqual(set(before["jobs"]),{"supervisor","carrier"})
        self.assertEqual(set(after["jobs"]),{"guard","stock"})
        checkout = {"uses":CHECKOUT,"with":{"ref":"${{ github.workflow_sha }}","persist-credentials":False,"fetch-depth":64}}
        gate = "vars.CANARY_NATIVE_PILOT == 'true' && github.repository_id == 1297059298 && github.ref == 'refs/heads/main' && github.run_attempt == 1"
        self.assertEqual(before["jobs"]["supervisor"]["if"],gate)
        self.assertEqual(after["jobs"]["guard"]["if"],gate +
            " && github.event.issue.pull_request && github.event.sender.id == 49759187 && github.event.comment.body == '@droid review --full'")
        configurations = [
            (before,"supervisor","Canary pre-issue supervisor",None,"collect"),
            (before,"carrier","Canary pre-issue observer","supervisor","carrier"),
            (after,"guard","Canary original dispatch guard",None,"guard"),
        ]
        for workflow,job_id,name,needs,mode in configurations:
            with self.subTest(mode=mode,job=name):
                job = workflow["jobs"][job_id]
                self.assertEqual(job["name"],name)
                self.assertEqual(job.get("needs"),needs)
                self.assertEqual(job["runs-on"],"ubuntu-24.04")
                self.assertEqual(job["timeout-minutes"],8)
                self.assertNotIn("permissions",job)
                self.assertEqual(len(job["steps"]),2)
                self.assertEqual(job["steps"][0],checkout)
                step = job["steps"][1]
                expected = {"CI_READ_TOKEN":"${{ github.token }}"}
                if mode == "carrier":
                    expected["OBSERVER_WIRE"] = "${{ needs.supervisor.outputs.wire }}"
                script = "native_gate" if mode == "guard" else "native_producer"
                self.assertEqual(step,dict(run=f"python3 -I -B scripts/{script}.py {mode}",env=expected,
                                           **({"id":"observe"} if mode == "collect" else {})))
        stock = after["jobs"]["stock"]
        self.assertEqual(set(stock),{"name","if","needs","steps","runs-on","timeout-minutes","permissions"})
        self.assertEqual(stock["if"],"github.run_attempt == 1")
        self.assertEqual(stock["permissions"],dict(permissions,**{"id-token":"write"}))
        self.assertEqual((stock["name"],stock["needs"],stock["runs-on"],stock["timeout-minutes"]),
                         ("Factory publish","guard","ubuntu-24.04",15))
        stock_checkout = dict(checkout, **{"with": dict(checkout["with"], **{"fetch-depth": 1})})
        self.assertEqual(stock["steps"][0], stock_checkout,
                         "Factory Prepare needs a protected Git working tree in the stock job")
        fresh = {"name":"Prepare fresh stock result paths",
                 "run":'mkdir -m 700 -- "$RUNNER_TEMP/canary-stock-results"'}
        post_checkout = dict(checkout)
        post_checkout["with"] = dict(checkout["with"],path="canary-stock-observer")
        collector = {"name":"Retain the Factory publication and pass results",
                     "working-directory":"canary-stock-observer",
                     "run":"python3 -I -B scripts/native_gate.py capture","env":{"CI_READ_TOKEN":"${{ github.token }}"}}
        self.assertEqual(stock["steps"][1:],[fresh,{"name":"Publish from the exact stock action",
            "uses":"Factory-AI/droid-action@035954f0d86a72304d87a75a8625aa34699e1274",
            "with":{"factory_api_key":"${{ secrets.FACTORY_API_KEY }}","automatic_review":"false",
                    "automatic_security_review":"false","ci_steward":"false","auto_fix":"false",
                    "include_suggestions":"false","use_sticky_comment":"true","retry_mode":"off",
                    "review_candidates_path":"${{ runner.temp }}/canary-stock-results/review_candidates.json",
                    "review_validated_path":"${{ runner.temp }}/canary-stock-results/review_validated.json",
                    "review_badges":"text","include_agent_prompts":"false","review_category_chips":"false",
                    "review_summary":"comment","review_summary_sections":"verdict,findings,details"}},
                    post_checkout,collector])

    def test_actions_original_binding_and_public_retention(self):
        sys.path.insert(0,str(ROOT/"scripts"))
        try:
            with patch.dict(sys.modules):
                import native_actions as actions
                import native_producer as producer
                import review_contract as c
        finally:
            sys.path.pop(0)
        sha = "a"*40
        w = dict(repository=actions.REPO,repository_id=actions.RID,id=101,path=actions.AFTER_PATH,
                 content_sha256="b"*64)
        env = dict(GITHUB_WORKFLOW_SHA=sha,GITHUB_REPOSITORY=actions.REPO,
                   GITHUB_REPOSITORY_ID=str(actions.RID),GITHUB_REF="refs/heads/main",GITHUB_SHA=sha,
                   GITHUB_WORKFLOW_REF=f"{actions.REPO}/{w['path']}@refs/heads/main",
                   GITHUB_RUN_ATTEMPT="1",GITHUB_RUN_ID="41",GITHUB_EVENT_NAME="issue_comment")
        self.assertEqual(actions.context(env,w),(sha,41))
        for field,replacement in (("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REPOSITORY_ID","1"),
                                  ("GITHUB_SHA","c"*40),("GITHUB_WORKFLOW_REF","refs/heads/topic")):
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,"first Actions attempt"):
                actions.context(dict(env,**{field:replacement}),w)
        actor = 49759187
        ids = dict(run_id=41,run_attempt=1,head_sha=sha)
        names = (actions.SUPERVISOR["after"],actions.JOBS["after"],actions.RETAIN)
        jobs = [dict(ids,id=100+i,name=name,status="completed",conclusion="success",
                     started_at=f"2026-12-16T12:01:0{i}Z",completed_at=f"2026-12-16T12:01:0{i+1}Z",
                     check_run_url=f"{actions.API_ROOT}/check-runs/{700+i}") for i,name in enumerate(names)]
        route = "/actions/runs/41/attempts/1"
        run = dict(id=41,run_attempt=1,check_suite_id=77,head_sha=sha,event="issue_comment",
                   repository={"id":actions.RID},actor={"id":actor},workflow_id=101,path=w["path"],
                   status="completed",conclusion="success")
        rows = {route:run,"/actions/workflows/101":{"id":101,"path":w["path"]},
                route+"/jobs?per_page=100":dict(jobs=jobs,total_count=3)}
        class Public:
            def __call__(self,path):
                return deepcopy(rows[path])
            def page(self,path):
                return self(path),None
        read = Public()
        self.assertEqual(actions.attempt_jobs(c,read,w,sha,41,actor),(run,jobs))
        with patch.dict(run,conclusion="failure"),self.assertRaisesRegex(ValueError,"attempt is not eligible"):
            actions.attempt_jobs(c,read,w,sha,41,actor)
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            actions.one_job(jobs+[dict(jobs[0],id=999)],names[0])
        summary = {"id":700,"body":"Public timer canary fixture."}
        inputs = dict(binding={},producer={},brief_text="public timer",material=[],requested=[],
                      summary=summary,reviews=[],inline=[],files=[])
        schedule = dict(target={"base_sha":sha},workflow=w,actor=actor,
                        scope=actions.digest(c.canonical([inputs[k] for k in ("brief_text","material","requested")])))
        before = {"data":[]}
        after = {"observer":{"run":41,"revision":sha},"observed":"2026-12-16T12:01:01Z"}
        original = dict(assignment=actions.assignment(c,schedule),original=actions.digest(c.canonical(after)),
                        before=actions.digest(c.canonical(before)),inputs=inputs)
        encoded = actions.encode(c,original)
        notes = [dict(title=actions.TITLE,path=actions.PATH,annotation_level="notice",start_line=1,end_line=1,
                      start_column=1,end_column=1,message=line.split("::",2)[2]) for line in encoded]
        check = dict(id=702,name=actions.RETAIN,head_sha=sha,app={"id":15368},check_suite={"id":77},
                     status="completed",conclusion="success",output={"annotations_count":len(notes)})
        rows.update({"/check-runs/702":check,"/check-runs/702/annotations?per_page=100":notes})
        adapter = actions.Readback(c,read,{},None,None)
        with patch.object(adapter,"check_retained") as verified:
            self.assertEqual(adapter.reconstruct(schedule,after,before),inputs)
            verified.assert_called_once_with(schedule,after,inputs,run,jobs)
        with patch.dict(check,check_suite={"id":78}),self.assertRaisesRegex(ValueError,"check identity"):
            adapter.reconstruct(schedule,after,before)
        with self.assertRaisesRegex(ValueError,"binding differs"):
            adapter.reconstruct(schedule,after,{"data":[summary]})
        with patch.dict(os.environ,{},clear=True),patch.object(sys,"argv",["native_producer.py","guard"]):
            with self.assertRaisesRegex(ValueError,"no Actions read token"):
                producer.main()
        # Positive original dispatch uses the opened event command and independently signed attempt;
        # the CLI does not expose command, run, custody or authorization inputs.
        instance = producer.Producer.__new__(producer.Producer)
        instance.schedule = schedule
        instance.run = 41
        instance.profile = {"scope_inputs":{k:inputs[k] for k in ("brief_text","material","requested")}}
        instance.blob = lambda path:b"same protected instructions"
        instance.policy = {}
        instance.configured_scope()
        with patch.object(instance,"blob",lambda path:path.encode()),self.assertRaisesRegex(
                ValueError,"stock guideline or frozen configured scope"):
            instance.guard()
        with patch.dict(sys.modules),patch.object(sys,"path",[str(ROOT/"scripts"),*sys.path]),self.assertRaisesRegex(
                ValueError,"no exact protected evaluator"):
            instance.guard()
        instance.released_stock_evaluator = lambda:None
        instance.env = env
        instance.read = read
        instance.clock = lambda:c.timestamp("2026-12-16T12:01:14Z")
        instance.current = lambda:schedule
        accepted = dict(command=9,run=41,attempt=1,consumed_at="2026-12-16T12:01:12Z")
        issue = dict(role="issue",schedule=actions.assignment(c,schedule),
                     value=dict(pre_issue_receipt_sha256="0"*64,issued_at="2026-12-16T12:01:00Z"))
        schedule.update(expiry="2026-12-16T12:02:00Z",target={"base_sha":sha,"pr":4})
        issue["schedule"] = actions.assignment(c,schedule)
        applied = []
        instance.custody = lambda:(issue,accepted,{})
        instance.command = lambda:9
        instance.adapter = SimpleNamespace(
            source=lambda *_:b"exact workflow",accepted=lambda s,p:accepted)
        w["content_sha256"] = actions.digest(b"exact workflow")
        issue["schedule"] = actions.assignment(c,schedule)
        run.update(status="in_progress",conclusion=None,run_started_at="2026-12-16T12:01:10Z",
                   display_title="Native observation PR 4 comment 9")
        rows["/issues/comments/9"] = dict(id=9,user={"id":actor},body="@droid review --full",
            issue_url=actions.API_ROOT+"/issues/4",created_at="2026-12-16T12:01:09Z",
            updated_at="2026-12-16T12:01:09Z")
        real_authorize = producer.authorize_provider
        def trace(*args,**kwargs):
            result = real_authorize(*args,**kwargs)
            applied.append(result)
            return result
        with patch.object(producer,"authorize_provider",trace):
            instance.guard()
            self.assertEqual(applied,[accepted])
            with patch.dict(rows["/issues/comments/9"],updated_at="2026-12-16T12:01:11Z"):
                with self.assertRaisesRegex(ValueError,"unexpected protected command or run"):
                    instance.guard()
        cli = subprocess.run([sys.executable,"-I","-B",str(ROOT/"scripts/native_producer.py"),"guard"],
                             env={},capture_output=True,timeout=8)
        self.assertEqual((cli.returncode,cli.stdout,cli.stderr),(1,b"",b"Protected canary producer held.\n"))

    def test_unassigned_policy_holds_native_producer_and_app_before_hosted_reads(self):
        policy_path = ".github/review-enrollments.json"

        def blob(path):
            self.assertEqual(path, policy_path)
            return raw

        checkout = (ROOT, None, lambda: None, None, blob)
        trusted, token = "a" * 40, "inert"
        with patch.dict(sys.modules), patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
            import native_producer as producer
            import native_settlement as settlement
            import reviewer_app as app
            import native_exact as native

            raw = check_native_enrollment(ROOT,producer.contract,native,producer,settlement)
            with (patch.object(producer, "_protected_checkout", return_value=checkout),
                  patch.object(settlement, "_protected_checkout", return_value=checkout),
                  patch.object(producer.Read, "page", side_effect=AssertionError("unexpected hosted read")) as read,
                  patch.object(app.API, "request", side_effect=AssertionError("unexpected hosted API call")) as request):
                env = {"GITHUB_WORKFLOW_SHA": trusted, "CI_READ_TOKEN": token}
                with self.assertRaisesRegex(ValueError, "^no positive protected producer assignment$"):
                    producer.Producer(env, producer.Read(producer.contract, token))
                with self.assertRaisesRegex(app.Rejected, "^native assignment is held or absent$"):
                    app.protected_native_gate(app.API(token), 42, sha256(raw).hexdigest(), trusted, None, ready=False)
                read.assert_not_called()
                request.assert_not_called()

    def test_exact_native_enrollment_is_a_single_closed_slot(self):
        with (TemporaryDirectory(prefix="canary-one-slot-") as scratch,
              patch.dict(sys.modules), patch.object(sys,"path",[str(ROOT/"scripts"),*sys.path])):
            import native_exact as n
            import native_producer as producer
            import native_settlement as settlement
            import review_contract as c

            root = Path(scratch)
            paths = (producer.BEFORE_PATH,producer.AFTER_PATH,"test_timer.py",
                     "scripts/native_observer_child.py","scripts/native_settlement.py")
            for path in paths:
                (root/path).parent.mkdir(parents=True,exist_ok=True)
                (root/path).write_bytes((ROOT/path).read_bytes())
            policy = {k:v for k,v in load_json(ROOT/settlement.REPLAY_POLICY).items()
                      if not k.startswith("native_exact_")}
            policy_path = root/settlement.REPLAY_POLICY
            base = c.canonical(policy)
            policy_path.write_bytes(base)
            check = lambda:check_native_enrollment(root,c,n,producer,settlement)
            self.assertEqual(check(),base)
            pr,head,node = 42,"a"*40,"PR_fixture"
            inputs = dict(brief_text="Check the timer expectation.",material=[],requested=[])
            scope = n.digest(c.canonical(list(inputs.values())))
            def workflow(path,identity):
                return dict(id=identity,repository=n.REPO,repository_id=n.RID,path=path,
                            content_sha256=n.digest((root/path).read_bytes()))
            frozen = dict(pr=pr,node=node,head=head,rule=owner_rule(pr),scope=scope,paths=["timer.py"],
                          workflow=workflow(producer.AFTER_PATH,190),actor=producer.OWNER,publisher=123,
                          start="2026-12-16T12:01:00Z",expiry="2026-12-16T12:05:00Z",prior=None)
            observer = dict(before_workflow=workflow(producer.BEFORE_PATH,191),base_timer_sha="b"*40,
                            timer_sha="c"*40,test_sha=n.git_oid("blob",(root/"test_timer.py").read_bytes()),
                            child_sha256=n.digest((root/"scripts/native_observer_child.py").read_bytes()),scope_inputs=inputs)
            replay = dict(schema="canary-exact-replay/v1",slot=[n.RID,pr,node,head],scope_sha256=scope,
                          policy=dict(scope_sha256=scope,max_age_seconds=3600,required_passes=["candidates","validator"],
                                      allowed_pairs=[dict(model="fixture",effort="medium")],
                                      excluded_models=[],excluded_principals=[],model_aliases={},
                                      severity_maps={"factory":{"P1":{"P1":"P1"}}}))

            def install(*, schedule=frozen, observation=observer, projection=replay, assignment=None, **changes):
                params = {"native_exact_notice_version":3, "native_exact_evaluator_sha256":settlement.EVALUATOR_SHA256,
                          "native_exact_settlement_sha256":n.digest((root/"scripts/native_settlement.py").read_bytes())}
                for path,row,pin in ((n.SCHEDULE_PATH,schedule,"schedule_sha256"),
                                     (producer.PROFILE,observation,"native_exact_observer_sha256"),
                                     (settlement.REPLAY_PROFILE,projection,"native_exact_profile_sha256")):
                    data = c.canonical(row)
                    (root/path).write_bytes(data)
                    params[pin] = n.digest(data)
                entry = dict(pr=pr,repository_id=n.RID,state="assigned",schedule_sha256=params.pop("schedule_sha256"))
                if assignment is not None:
                    entry.update(assignment)
                policy_path.write_bytes(c.canonical(dict(policy,**params) |
                                                        {"native_exact_assignment":entry} | changes))

            def scoped(row):
                changed = n.digest(c.canonical([row[k] for k in inputs]))
                return dict(schedule=dict(frozen,scope=changed),observation=dict(observer,scope_inputs=row),
                            projection=dict(replay,scope_sha256=changed,policy=dict(replay["policy"],scope_sha256=changed)))

            install()
            self.assertEqual(check(),base)
            for label,reason,changes in (
                ("second slot","unexpected native policy",{"native_exact_second_pr":43}),
                ("held","no qualified pinned native assignment",{"assignment":{"state":"held"}}),
                ("different PR","not closed canonical assignment",{"assignment":{"pr":43}}),
                ("foreign repository","no qualified pinned native assignment",{"assignment":{"repository_id":1}}),
                ("missing owner rule","no exact owner-verified",{"schedule":dict(frozen,rule={})}),
                ("wrong timer path","invalid one-PR native schedule",{"schedule":dict(frozen,paths=["test_timer.py"])}),
                ("wrong replay head","native replay slot",{"projection":dict(replay,slot=[n.RID,pr,node,"d"*40])}),
                ("bad observer pin","native policy pin differs",{"native_exact_observer_sha256":"0"*64}),
                ("changed scope","native configured scope differs",{"observation":dict(observer,scope_inputs=dict(inputs,material=["other"]))}),
                ("no validator","both passes",{"projection":dict(replay,policy=dict(replay["policy"],required_passes=["candidates"]))}),
                ("ordinary policy","missing ordinary review policy",{"portable_review":"v1"}),
                ("old notice","unexpected native policy",{"native_exact_notice_version":2}),
                ("float notice","unexpected native policy",{"native_exact_notice_version":3.0}),
                ("disabled","unexpected native policy",{"enabled":False}),
                ("policy schema","unexpected native policy",{"schema":"other"}),
                ("policy repository","unexpected native policy",{"repository_id":1}),
                ("float policy repository","unexpected native policy",{"repository_id":float(n.RID)}),
                ("policy name","unexpected native policy",{"repository_names":["elsewhere/canary"]}),
                ("evaluator pin","unbound native evaluator",{"native_exact_evaluator_sha256":"0"*64}),
                ("settlement pin","unbound native evaluator",{"native_exact_settlement_sha256":"0"*64}),
                ("extra assignment field","no qualified pinned native assignment",{"assignment":{"second_pr":43}}),
                ("float repository","no qualified pinned native assignment",{"assignment":{"repository_id":float(n.RID)}}),
                ("float schedule PR","not closed canonical assignment",{"schedule":dict(frozen,pr=float(pr))}),
                ("extra schedule field","invalid one-PR native schedule",{"schedule":dict(frozen,second_pr=43)}),
                ("other actor","invalid one-PR native schedule",{"schedule":dict(frozen,actor=1)}),
                ("float publisher","invalid one-PR native schedule",{"schedule":dict(frozen,publisher=123.0)}),
                ("no publisher","invalid one-PR native schedule",{"schedule":dict(frozen,publisher=0)}),
                ("owner publisher","invalid one-PR native schedule",{"schedule":dict(frozen,publisher=producer.OWNER)}),
                ("bad node","invalid one-PR native schedule",{"schedule":dict(frozen,node="fixture"),
                                                               "projection":dict(replay,slot=[n.RID,pr,"fixture",head])}),
                ("empty window","invalid one-PR native schedule",{"schedule":dict(frozen,expiry=frozen["start"])}),
                ("extra observer field","invalid native observer profile",{"observation":dict(observer,extra=1)}),
                ("bad base timer","invalid native observer profile",{"observation":dict(observer,base_timer_sha="b")}),
                ("other child","invalid native observer profile",{"observation":dict(observer,child_sha256="0"*64)}),
                ("other expectation","invalid native observer profile",{"observation":dict(observer,test_sha="0"*40)}),
                ("wrong workflow","wrong native workflow path",{"schedule":dict(frozen,workflow=observer["before_workflow"])}),
                ("other workflow bytes","protected workflow content differs",{"schedule":dict(frozen,workflow=dict(
                    frozen["workflow"],content_sha256="0"*64))}),
                ("extra scope field","native configured scope differs",scoped(dict(inputs,extra=1))),
                ("no brief","native configured scope differs",scoped(dict(inputs,brief_text=None))),
                ("unlisted material","native configured scope differs",scoped(dict(inputs,material={}))),
                ("oversized input","native input outside byte bound",scoped(dict(inputs,brief_text="x"*30000))),
                ("extra replay field","native replay slot",{"projection":dict(replay,extra=1)}),
                ("replay schema","native replay slot",{"projection":dict(replay,schema="other")}),
                ("replay scope","native replay slot",{"projection":dict(replay,scope_sha256="0"*64)}),
                ("replay policy scope","assigned scope",{"projection":dict(replay,policy=dict(replay["policy"],scope_sha256="0"*64))}),
                ("no review age","invalid protected policy",{"projection":dict(replay,policy=dict(replay["policy"],max_age_seconds=0))}),
                ("resolution pin without prior","prior assignment disagree",{"native_exact_resolutions_sha256":"0"*64}),
            ):
                with self.subTest(label=label),self.assertRaisesRegex((AssertionError,ValueError),reason):
                    install(**changes)
                    check()
            exact,oversized = c.canonical(frozen),c.canonical(dict(frozen,node="x"*30000))
            for data,number,reason in ((exact,pr+1,"no qualified pinned"),(exact,float(pr),"no qualified pinned"),
                                       (oversized,pr,"schedule bytes do not match")):
                entry = dict(pr=number,repository_id=n.RID,state="assigned",schedule_sha256=n.digest(data))
                with self.subTest(enrolled=number,size=len(data)),self.assertRaisesRegex(ValueError,reason):
                    n.load_schedule(c,{"native_exact_assignment":entry},lambda _:data,pr)
            install()
            (root/producer.PROFILE).chmod(0o755)
            with self.assertRaisesRegex(AssertionError,"executable native input"):
                check()
            (root/producer.PROFILE).chmod(0o644)
            spaced = c.canonical(observer)+b" "
            install(native_exact_observer_sha256=n.digest(spaced))
            (root/producer.PROFILE).write_bytes(spaced)
            with self.assertRaisesRegex(AssertionError,"native policy pin differs"):
                check()
            prior_target = dict(repository=n.REPO,repository_id=n.RID,pr=pr,pr_node_id=node,
                                head_sha="d"*40,base_sha="e"*40,merge_base_sha="f"*40,
                                diff_sha256="1"*64,policy_sha256="2"*64)
            prior = dict(schedule={k:v for k,v in frozen.items() if k not in ("pr","node","head","paths")}
                                  | {"target":prior_target},terminal_sha256="3"*64)
            resolution = root/".github/native-exact-resolutions.json"
            resolved = c.canonical(dict(head=head,prior=prior["terminal_sha256"],resolutions=[
                dict(id="timeout",prior_sha256="4"*64,head_sha=head,
                     source_ref=f"https://github.com/{n.REPO}/pull/{pr}#issuecomment-1",evidence="Corrected timeout.")]))
            resolution.write_bytes(resolved)
            pin = {"native_exact_resolutions_sha256":n.digest(resolved)}
            install(schedule=dict(frozen,prior=prior),**pin)
            self.assertEqual(check(),base)
            install(schedule=dict(frozen,prior=dict(prior,schedule=dict(prior["schedule"],
                    target=dict(prior_target,pr=pr+1)))),**pin)
            with self.assertRaisesRegex(AssertionError,"same PR on a different head"):
                check()
            past = prior["schedule"]
            for label,reason,designated,resolution_changes in (
                ("extra designation","invalid native predecessor",dict(prior,extra=1),{}),
                ("bad terminal","invalid native predecessor",dict(prior,terminal_sha256="3"),{"prior":"3"}),
                ("extra prior field","invalid first native",dict(prior,schedule=dict(past,extra=1)),{}),
                ("second predecessor","invalid first native",dict(prior,schedule=dict(past,prior={})),{}),
                ("same head","different head",dict(prior,schedule=dict(past,target=dict(prior_target,head_sha=head))),{}),
                ("prior owner rule","no exact owner-verified",dict(prior,schedule=dict(past,rule={})),{}),
                ("extra resolution field","native resolution differs",prior,{"extra":1}),
                ("other resolved head","native resolution differs",prior,{"head":"d"*40}),
                ("other resolved prior","native resolution differs",prior,{"prior":"4"*64}),
                ("unlisted resolutions","native resolution differs",prior,{"resolutions":{"timeout":1}}),
                ("no resolutions","native resolution differs",prior,{"resolutions":[]}),
                ("nine resolutions","native resolution differs",prior,{"resolutions":[{}]*9}),
                ("resolution without prior","prior assignment disagree",None,{}),
            ):
                with self.subTest(label=label),self.assertRaisesRegex((AssertionError,ValueError),reason):
                    data = c.canonical(dict(c.parse(resolved),**resolution_changes))
                    resolution.write_bytes(data)
                    install(schedule=dict(frozen,prior=designated),
                            **({} if designated is None else {"native_exact_resolutions_sha256":n.digest(data)}))
                    check()
            resolution.unlink()
            install()
            with (root/n.SCHEDULE_PATH).open("ab") as stream:
                stream.write(b" ")
            with self.assertRaisesRegex(ValueError,"protected native schedule bytes do not match"):
                check()
            policy_path.write_bytes(base)
            with self.assertRaisesRegex(AssertionError,"native inputs without a protected assignment"):
                check()
            stray = [root/path for path in (n.SCHEDULE_PATH,producer.PROFILE,settlement.REPLAY_PROFILE)]
            for path in stray:
                path.unlink()
            self.assertEqual(check(),base)
            for path in (*stray,resolution):
                with self.subTest(stray=path.name):
                    path.write_bytes(b"{}")
                    with self.assertRaisesRegex(AssertionError,"native inputs without a protected assignment"):
                        check()
                    path.unlink()

    def test_live_native_rule_requires_exact_owner_proof_and_current_revision(self):
        with patch.dict(sys.modules), patch.object(sys,"path",[str(ROOT/"scripts"),*sys.path]):
            import native_exact as n
            import review_contract as c

        pr = 42
        proof = owner_rule(pr)
        incumbent = load_json(ROOT/".github/review-enrollments.json")
        writer = dict(id=28823862,target="tag",enforcement="active",
                      updated_at=incumbent["portable_review_tag_ruleset_revision"],
                      conditions=dict(ref_name=dict(include=["refs/tags/dev-review/*/*"],exclude=[])),
                      rules=[dict(type=k) for k in ("creation","update","deletion")])
        # In scripts/native_exact.py, owner_rule_proof requires bypass_actors to be exactly [], and verify_owner_rule
        # applies that to the stored proof: omission, null and non-empty are refused (the `wrong` proofs below).
        # check_rules accepts a live read that omits the field only alongside that proof and matching public fields
        # and updated_at; a visible value other than [] is refused (the "bypass visible" cases).
        redacted = {k:v for k,v in proof.items() if k != "bypass_actors"}
        redacted["updated_at"] = "2026-12-16T12:00:00.478Z"
        schedule = dict(rule=proof,target=dict(repository=n.REPO,repository_id=n.RID,pr=pr))
        self.assertEqual(n.owner_rule_proof(c,dict(proof,node_id="synthetic",current_user_can_bypass="never"),pr),
                         proof)
        read = {"/rulesets/28823862":writer,"/rulesets/720":proof}
        n.check_rules(c,read.__getitem__,incumbent,schedule)
        read["/rulesets/720"] = redacted
        n.check_rules(c,read.__getitem__,incumbent,schedule)
        for label,changed in (
            ("missing rule",{}), ("live not an object",None), ("old revision",dict(redacted,updated_at="2026-12-16T12:00:00.477Z")),
            ("new revision",dict(redacted,updated_at="2026-12-16T12:00:00.479Z")),
            ("truncated revision",dict(redacted,updated_at="2026-12-16T12:00:00Z")),
            ("no zone",dict(redacted,updated_at="2026-12-16T12:00:00.478")),
            ("no revision",{k:v for k,v in redacted.items() if k != "updated_at"}),
            ("bypass visible and nonempty",dict(redacted,bypass_actors=[{"actor_id":23}])),
            ("bypass visible but malformed",dict(redacted,bypass_actors=None)),
            ("wrong ID",dict(redacted,id=721)), ("different name",dict(redacted,name="different")),
            ("wrong source",dict(redacted,source="elsewhere/canary")),
            ("inherited source",dict(redacted,source_type="Organization")),
            ("inactive",dict(redacted,enforcement="disabled")),
            ("branch not tag",dict(redacted,target="branch")),
            ("wrong scope",dict(redacted,conditions=owner_rule(pr+1)["conditions"])),
            ("weaker controls",dict(redacted,rules=[dict(type="update")])),
            ("exception to update",dict(redacted,rules=[dict(type="deletion"),dict(
                type="update",parameters=dict(update_allows_fetch_and_merge=True))])),
        ):
            with self.subTest(live=label),self.assertRaises(ValueError):
                read["/rulesets/720"] = changed
                n.check_rules(c,read.__getitem__,incumbent,schedule)
        for wrong in (None, redacted, dict(proof,bypass_actors=[{"actor_id":23}]),
                      dict(proof,updated_at=None), dict(proof,history_version=123),
                      dict(proof,id=28823862), dict(proof,conditions=owner_rule(pr+1)["conditions"]),
                      dict(proof,bypass_actors=None), dict(proof,id=720.0), dict(proof,id=0),
                      dict(proof,source="elsewhere/canary"), dict(proof,source_type="Organization"),
                      dict(proof,name=" "), dict(proof,name="n"*256), dict(proof,target="branch"),
                      dict(proof,enforcement="disabled"), dict(proof,rules=[*proof["rules"],dict(type="creation")]),
                      dict(proof,rules=[dict(type="update")]*2), dict(proof,rules=[dict(type="deletion")]*2)):
            with self.subTest(proof=wrong),self.assertRaises(ValueError):
                n.check_rules(c,lambda _:self.fail("unqualified proof must hold before hosted reads"),incumbent,
                              dict(schedule,rule=wrong))
        with self.assertRaisesRegex(ValueError,"no exact owner-verified"):
            n.owner_rule_proof(c,owner_rule(0),0)
        with self.subTest(number=float(pr)),self.assertRaisesRegex(ValueError,"no exact owner-verified"):
            n.owner_rule_proof(c,owner_rule(float(pr)),float(pr))
        for wrong in (dict(repository_id=1), dict(repository_id=float(n.RID)), dict(repository="elsewhere/canary")):
            with self.subTest(target=wrong),self.assertRaisesRegex(ValueError,"repository differs"):
                n.check_rules(c,lambda _:self.fail("wrong repository must hold before hosted reads"),incumbent,
                              dict(schedule,target=dict(schedule["target"],**wrong)))

        for label,change in (("incumbent ruleset",{"portable_review_tag_ruleset":999}),
                             ("incumbent writer",{"portable_review_tag_writer":1}),
                             ("two review keys",{"portable_review_signers":dict(
                                 incumbent["portable_review_signers"],
                                 other=next(iter(incumbent["portable_review_signers"].values())))})):
            with self.subTest(policy=label),self.assertRaisesRegex(ValueError,"unqualified incumbent writer policy"):
                routes = {"/rulesets/28823862":writer,"/rulesets/999":dict(writer,id=999),"/rulesets/720":redacted}
                n.check_rules(c,routes.__getitem__,dict(incumbent,**change),schedule)

    def test_observe_stock_result_files_projects_only_complete_pairs(self):
        with patch.dict(sys.modules), patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
            from native_stock_results import observe

        target = dict(repository="KleinPerkins/kp-pr-bot-canary", pr=42, head_sha="a" * 40)
        started, generated = "2026-12-19T00:00:01Z", "2026-12-19T00:00:02.123Z"
        validated, closed = "2026-12-19T00:00:03Z", "2026-12-19T00:00:04Z"
        meta = dict(repo=target["repository"], prNumber=target["pr"], headSha=target["head_sha"], baseRef="main")
        accepted = dict(id="finding-a", path="timer.py", side="RIGHT", line=2, startLine=None,
                        commit_id=target["head_sha"], title="Inert title", body="Inert prose",
                        category="correctness", severity="P1", security=False)
        rejected = dict(accepted, id="finding-b", line=4)
        candidates = dict(version=1, meta=dict(meta, generatedAt=generated), comments=[accepted, rejected])
        results = [dict(status="approved", comment=dict(accepted, outside_diff=False,
                        why="Inert explanation", verification="Inert verification")),
                   dict(status="rejected", candidate={k: v for k, v in rejected.items() if k != "id"},
                        reason="Inert rationale")]
        validator = dict(version=1, meta=dict(meta, validatedAt=validated), results=results,
                         reviewSummary={"filesSkipped": []})
        for label, first, second, count in (
            ("empty", dict(candidates, comments=[]), dict(validator, results=[]), 0),
            ("nonempty", candidates, validator, 2),
            ("missing candidates", None, validator, None),
            ("missing validator", candidates, None, None),
            ("skipped files", candidates, dict(validator, reviewSummary={"filesSkipped": ["timer.py"]}), None),
            ("mismatched revision", candidates, dict(validator, meta=dict(validator["meta"], headSha="b" * 40)), None),
            ("mismatched dispositions", candidates, dict(validator, results=results[::-1]), None),
            ("stale candidates", dict(candidates, meta=dict(meta, generatedAt="2026-12-18T00:00:01Z")), validator, None),
        ):
            with self.subTest(label=label), TemporaryDirectory(prefix="canary-stock-results-") as scratch:
                directory = Path(scratch)
                for name, phase in (("review_candidates.json", first), ("review_validated.json", second)):
                    if phase is not None:
                        (directory / name).write_text(json.dumps(phase), encoding="utf-8")
                if count is None:
                    with self.assertRaisesRegex(ValueError, "^stock result collection held$"):
                        observe(directory, target, started, closed)
                else:
                    projection = dict(target, version=1, base_ref="main", count=count)
                    self.assertEqual(observe(directory, target, started, closed),
                                     dict(candidates=dict(projection, at=generated),
                                          validator=dict(projection, at=validated, skipped=0)))

    def test_protected_ownership(self):
        check_ownership(ROOT)

    def test_inert_fixture_surface(self):
        check_surface(ROOT)

    def test_operator_description(self):
        check_docs(ROOT)

    def test_inert_exact_replay_callback(self):
        names = ["scripts/reviewer_app.py", "scripts/review_contract.py",
                 *(path for path in CONSUMER if path.endswith(".py"))]
        policy_path = ".github/review-enrollments.json"
        schedule_path = ".github/native-exact-schedule.json"
        profile_path = ".github/native-exact-replay.json"
        workflow = load_json(ROOT / ".github/workflows/reviewer-app.yml")
        paths = workflow["jobs"]["admit"]["steps"][0]["with"]["sparse-checkout"].splitlines()
        names += ["scripts/native_actions.py", "scripts/native_supervisor.py", "scripts/native_stock_results.py",
                  ".github/native-review.md", GUIDELINES,
                  "scripts/protected_native_signing.py", "scripts/native_gate.py"]
        resolution_path = ".github/native-exact-resolutions.json"
        self.assertCountEqual(paths,names + [policy_path,schedule_path,profile_path,resolution_path])
        paths.remove(resolution_path)  # No protected resolution exists for the unassigned fixture.
        incumbent = load_json(ROOT / policy_path)
        self.assertEqual(incumbent["portable_review"], "v2")
        incumbent = {k:v for k,v in incumbent.items() if not k.startswith("native_exact_")}
        manifest = json.dumps({k: sha256((ROOT / ("scripts/"+v+".py")).read_bytes()).hexdigest()
                               for k,v in EVALUATOR.items()}, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(sha256(manifest).hexdigest(),
                         "e9882f8ad6b5104c955abd391843a6db8d79f3f32e5fef9bf9bda4bdcfa15740")

        with TemporaryDirectory(prefix="canary-v3-replay-") as scratch:
            checkout = Path(scratch).resolve()
            env = {"PATH": os.defpath, "HOME": scratch, "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}

            def git(*args, data=None):
                return subprocess.run(["git", "--no-replace-objects", *args], cwd=checkout, env=env,
                                      input=data, capture_output=True, timeout=5, check=True).stdout

            git("init", "-q", "--template=")
            (checkout / "scripts").mkdir()
            (checkout / ".github").mkdir()
            for path in names:
                (checkout / path).parent.mkdir(parents=True,exist_ok=True)
                (checkout / path).write_bytes((ROOT / path).read_bytes())
            self._v3_cases(checkout, git, paths, incumbent, manifest)

    def _v3_cases(self, checkout, git, paths, incumbent, manifest):
        scripts = checkout / "scripts"
        sys.path.insert(0, str(scripts))
        try:
            with patch.dict(sys.modules):
                import native_exact as native
                import native_profile as legacy
                import native_settlement as settlement
                import review_contract as c
                self._v3_replay(checkout, git, paths, incumbent, manifest, native, legacy, settlement, c)
        finally:
            sys.path.pop(0)

    def _v3_replay(self, checkout, git, paths, incumbent, manifest, native, legacy, settlement, c):
        def digest(raw):
            return sha256(raw).hexdigest()

        canon = c.canonical
        at = "2026-12-16T12:01:08+00:00"
        checkout_policy = checkout / settlement.REPLAY_POLICY
        checkout_profile = checkout / settlement.REPLAY_PROFILE
        checkout_schedule = checkout / native.SCHEDULE_PATH
        source = dict(brief_text="synthetic callback", material=[], requested=[])
        scope = digest(canon(list(source.values())))
        head, node, pr, actor = "a"*40, "PR_fixture", 1, 23
        frozen = dict(pr=pr, node=node, head=head, scope=scope, rule=owner_rule(pr), paths=["fixture.md"], workflow={},
                      actor=actor, publisher=31, start="2026-12-16T12:00:00Z",
                      expiry="2026-12-16T12:05:00Z", prior=None)
        rules = dict(scope_sha256=scope, max_age_seconds=60, required_passes=["fixture"],
                     allowed_pairs=[dict(model="fixture", effort="high")], excluded_models=[],
                     excluded_principals=[], model_aliases={},
                     severity_maps={"factory": {"P1": {"fixture": "P1"}}})
        profile = dict(schema="canary-exact-replay/v1", slot=[native.RID,pr,node,head],
                       scope_sha256=scope, policy=rules)
        policy = dict(incumbent, native_exact_notice_version=3,
                      native_exact_evaluator_sha256=digest(manifest),
                      native_exact_settlement_sha256=digest((checkout/"scripts/native_settlement.py").read_bytes()))
        seen = []
        cases = []

        def snapshot(*, profile_raw=None, schedule_raw=None, omit=False, changes=None, mode=None):
            profile_raw = canon(profile) if profile_raw is None else profile_raw
            schedule_raw = canon(frozen) if schedule_raw is None else schedule_raw
            enrollment = dict(pr=pr, repository_id=native.RID, state="assigned",
                              schedule_sha256=digest(schedule_raw))
            enrolled = dict(policy, native_exact_assignment=enrollment,
                            native_exact_profile_sha256=digest(profile_raw))
            enrolled.update(changes or {})
            checkout_schedule.write_bytes(schedule_raw)
            if omit:
                checkout_profile.unlink(missing_ok=True)
            else:
                checkout_profile.write_bytes(profile_raw)
            checkout_policy.write_bytes(canon(enrolled))
            git("add", "-A")
            if mode is not None:
                git("update-index", "--chmod="+mode, settlement.REPLAY_PROFILE)
            tree = git("write-tree").strip()
            commit = git("hash-object", "-t", "commit", "-w", "--stdin", data=
                         b"tree "+tree+b"\nauthor Fixture <fixture@example.test> 1 +0000\n"
                         b"committer Fixture <fixture@example.test> 1 +0000\n\nInert V3 test input\n").strip().decode()
            git("update-ref", "--no-deref", "HEAD", commit)
            return commit,digest(canon(enrolled))

        def observed(trusted, pin, *, protected=frozen, seen_head=head):
            public = {"": dict(id=native.RID,full_name=native.REPO,default_branch="main",
                               private=False,archived=False),
                      "/pulls/1": dict(number=pr,node_id=node,state="open",merged=False,draft=True,
                                       user=dict(id=actor,type="User"),
                                       head=dict(sha=seen_head,repo=dict(id=native.RID)),
                                       base=dict(sha=trusted,ref="main",repo=dict(id=native.RID))),
                      "/git/ref/heads/main": dict(object=dict(sha=trusted))}

            def read(path):
                row = public[path]
                if path == "/pulls/1":
                    self.assertIs(row["draft"], True)
                return row

            return native.current_schedule(c,read,lambda *_:(trusted,"b"*64),protected,
                                           trusted,pin,actor,ready=False)

        def scope_git(target, replay):
            seen.append(target)
            def git_missing(*_):
                raise OSError("isolated callback has no Git reader")
            return replay(git_missing)

        def offer(trusted, pin, *, current=None):
            read_current = current or (lambda frozen:observed(trusted,pin,protected=frozen))
            return settlement.bind_v3_replay(c,trusted,pin,pr,current=read_current,
                                             scope_git=scope_git,resolutions=lambda *_:())

        def holds(label, reason, action, expected=0):
            with self.subTest(case=label):
                with self.assertRaisesRegex(ValueError,reason):
                    action()
                self.assertEqual(len(seen),expected)
                cases.append(label)

        trusted,pin = snapshot(omit=True)
        holds("unbound","no explicit protected V3",lambda:settlement.bind_v3_replay(c,trusted,pin,pr))
        holds("absent profile","not an exact regular trusted blob",lambda:offer(trusted,pin))
        trusted,pin = snapshot(mode="+x")
        holds("executable Git blob","not an exact regular trusted blob",lambda:offer(trusted,pin))
        trusted,pin = snapshot(profile_raw=canon(dict(schema="canary-native-profile/v1",slots=[{}])))
        holds("legacy profile under correct digest","canonical V3 replay profile",lambda:offer(trusted,pin))
        trusted,pin = snapshot(profile_raw=canon(profile)+b" ")
        holds("noncanonical profile under correct digest","canonical V3 replay profile",lambda:offer(trusted,pin))
        trusted,pin = snapshot(profile_raw=canon(dict(profile,slot=[native.RID,pr,node,"c"*40])))
        holds("profile slot drift","canonical V3 replay profile",lambda:offer(trusted,pin))
        trusted,pin = snapshot(profile_raw=canon(dict(profile,scope_sha256="e"*64)))
        holds("profile scope drift","canonical V3 replay profile",lambda:offer(trusted,pin))
        trusted,pin = snapshot(profile_raw=canon(dict(profile,policy={})))
        holds("invalid evaluator policy","invalid protected policy",lambda:offer(trusted,pin))
        trusted,pin = snapshot(changes={"native_exact_assignment":
                               dict(pr=pr,repository_id=native.RID,state="held",schedule_sha256=digest(canon(frozen)))})
        holds("held assignment","no qualified pinned native assignment",lambda:offer(trusted,pin))
        trusted,pin = snapshot(changes={"native_exact_profile_sha256":"0"*64})
        holds("wrong profile pin","canonical V3 replay profile",lambda:offer(trusted,pin))
        trusted,pin = snapshot(changes={"native_exact_evaluator_sha256":"0"*64})
        holds("wrong evaluator pin","closure differs from V3 policy",lambda:offer(trusted,pin))
        trusted,pin = snapshot(changes={"native_exact_settlement_sha256":"0"*64})
        holds("wrong settlement pin","settlement source differs",lambda:offer(trusted,pin))
        trusted,pin = snapshot(schedule_raw=canon(frozen)+b" ")
        holds("noncanonical schedule","not closed canonical assignment",lambda:offer(trusted,pin))
        trusted,pin = snapshot(schedule_raw=canon(dict(frozen,unknown=True)))
        holds("invalid schedule fields","invalid frozen V3 assignment",lambda:offer(trusted,pin))
        trusted,pin = snapshot(changes={"native_exact_notice_version":2})
        holds("legacy policy default","no pinned V3 policy",lambda:offer(trusted,pin))

        (checkout/".github/native-exact-profile.json").write_bytes(canon(profile))
        trusted,pin = snapshot()
        git("sparse-checkout","set","--no-cone","--stdin",
            data="".join("/"+name+"\n" for name in paths).encode())
        actual_paths = {p.relative_to(checkout).as_posix() for p in checkout.rglob("*")
                        if p.is_file() and ".git" not in p.relative_to(checkout).parts}
        self.assertEqual(actual_paths,set(paths))
        self.assertFalse((checkout/".github/native-exact-profile.json").exists())
        self.assertEqual(git("status","--porcelain"),b"")
        holds("wrong trusted HEAD","checkout revision differs",lambda:offer("3"*40,pin))
        holds("wrong policy pin","no pinned V3 policy",lambda:offer(trusted,"0"*64))
        holds("current PR head drift","current target drifted",
              lambda:offer(trusted,pin,current=lambda frozen:observed(trusted,pin,protected=frozen,seen_head="4"*40)))
        holds("current assignment scope drift","assignment differs",
              lambda:offer(trusted,pin,current=lambda frozen:dict(observed(trusted,pin,protected=frozen),scope="e"*64)))
        holds("legacy decoder rejects V3","not canonical",
              lambda:legacy.Profile(c,dict(native_exact_profile_sha256=digest(canon(profile))),
                                    lambda _:canon(profile),None,{},{}))

        current_change = {}

        def current(protected):
            return dict(observed(trusted,pin,protected=protected),**current_change)

        replay = offer(trusted,pin,current=current)
        self.assertIs(type(replay),settlement.ApprovedReplay)
        for name in EVALUATOR.values():
            self.assertEqual(Path(sys.modules[name].__file__),checkout/"scripts"/(name+".py"))
        actual = []
        evidence = replay.evidence
        binding = dict(repository=native.REPO, repository_id=native.RID, pr=pr, pr_node_id=node,
                       head_sha=head, base_sha=trusted, instructions_sha256="c"*64, rubric_sha256="d"*64,
                       policy_sha256=digest(canon(rules)), inventory_sha256="e"*64,
                       provider="factory", workflow_ref="fixture", workflow_sha="f"*40,
                       run_id=1, run_attempt=1, attempt_id="fixture")
        inputs = dict(source,binding=binding,producer={},summary={},reviews=[],inline=[],files=[])
        def run(s=None):
            return replay(observed(trusted,pin) if s is None else s,inputs,at,(),evidence.GENESIS)

        def trace(frame,event,_):
            if event == "call" and frame.f_code is replay.evaluator.evaluate.__code__:
                actual.append((frame.f_locals["now"],frame.f_locals["attempt_observation"]))

        sys.setprofile(trace)
        try:
            result = run()
            self.assertEqual((result["outcome"],result["record"],result["tip"]),
                             ("incomplete",None,evidence.GENESIS))
            current_change["scope"] = "0"*64
            holds("current assignment changes after bind","current V3 assignment",run,1)
            current_change.clear()
            holds("offered tuple differs","current V3 assignment",
                  lambda:run(dict(observed(trusted,pin),publisher=33)),1)
            raw = checkout_profile.read_bytes()
            checkout_profile.write_bytes(raw+b" ")
            holds("checkout profile drift after bind","checkout bytes differ",run,1)
            checkout_profile.write_bytes(raw)
            readback = checkout/"scripts/native_review_readback.py"
            raw = readback.read_bytes()
            readback.write_bytes(raw+b"\n")
            holds("checkout evaluator drift after bind","checkout bytes differ",run,1)
            readback.write_bytes(raw)
            sibling = readback.with_suffix(".copy")
            readback.rename(sibling)
            readback.symlink_to(sibling.name)
            holds("checkout symlink to identical evaluator","checkout bytes differ",run,1)
            readback.unlink()
            sibling.rename(readback)
        finally:
            sys.setprofile(None)
        self.assertEqual(actual,[(at,True)])
        self.assertEqual(seen,[observed(trusted,pin)["target"]])
        print(f"V3 profile binding: {len(paths)} sparse paths; {len(cases)} holds; 1 evaluator entry",flush=True)

    def test_v3_designated_predecessor(self):
        with TemporaryDirectory(prefix="canary-v3-predecessor-") as scratch:
            root = Path(scratch).resolve()
            (root / "scripts").mkdir()
            (root / ".github").mkdir()
            for path in (*CONSUMER, *NATIVE_ACTIONS[:4], "scripts/reviewer_app.py", "scripts/review_contract.py",
                         "scripts/native_observer_child.py"):
                (root / path).parent.mkdir(parents=True,exist_ok=True)
                (root / path).write_bytes((ROOT / path).read_bytes())
            sys.path.insert(0, str(root / "scripts"))
            try:
                with patch.dict(sys.modules):
                    PredecessorFixture(self, root).exercise()
            finally:
                sys.path.pop(0)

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


TITLE = 'Reconcile the declared timeout with its assertion'
DETAIL = 'A timer uses a changed default.'
WHY = 'The existing expectation may no longer hold.'
VERIFY = 'Verify the timeout contract with the timer test.'


def owner_rule(pr):
    return dict(id=720,source="KleinPerkins/kp-pr-bot-canary",source_type="Repository",
                name="Exact native canary tag protection",updated_at="2026-12-16T04:00:00.478-08:00",
                target="tag",enforcement="active",
                conditions=dict(ref_name=dict(include=[f"refs/tags/dev-review/native-{pr}/*"],exclude=[])),
                bypass_actors=[],rules=[dict(type="deletion"),dict(type="update")])


def fixture_publication(c, pr, head, base, run, observed, expected, summary_id, inline_id=None):
    web = 'https://github.com/KleinPerkins/kp-pr-bot-canary'
    state = dict(head=head,base=base,reviewed=[head],findings=[])
    material = [dict(kind=kind,at='head',path=path,line=line,source_line=source,
                     criterion='Review the timeout',status=status)
                for kind,path,line,source,status in (
                    ('context','timer.py',2,f'limit = {observed}','inspected'),
                    ('test','test_timer.py',1,f'assert configured_limit() == {expected}','inspected-not-run'))]
    typed = 'Factory evidence v1: '+c.canonical(dict(checks=material,limitations=[])).decode()
    evidence = re.sub(r'([\\`*_\[\]{}()|#!>~])',r'\\\1',typed)
    root = f'{web}/pull/{pr}'
    result, inline = 'clean',None
    rows = ['### 🟢 Looks good to merge',f'No issues found in `{head[:7]}`. '+evidence]
    if observed != expected:
        assert type(inline_id) is int and inline_id > 0
        url = f'{root}#discussion_r{inline_id}'
        finding = dict(id='timeout',title=TITLE,severity='P1',body=DETAIL,why=WHY,verification=VERIFY,
                       category='correctness',state='open',path='timer.py',line=2,side='RIGHT',startLine=None,
                       also_at=[],outside_diff=False,threadUrl=url,threadId=inline_id)
        state['findings'] = [dict(id='timeout',sev='P1',finding=finding,state='open',thread=inline_id,
                                  commentId=inline_id,url=url)]
        rows = ['### 🟡 Changes recommended',evidence,'**1 open finding** · `P1: 1`',f'- [{TITLE}]({url})']
        marker = c.canonical(dict(id='timeout',title=TITLE,sev='P1',cat='correctness',head=head)).decode()
        inline = (f'`P1` **{TITLE}**\n\n{DETAIL}\n\n<!-- droid-finding:v1 {marker} -->\n'
                  '<!-- factory-pr-inline-comment: run-type=droid-review -->')
        result = 'blocked'
    body = '\n'.join(['<!-- droid-review-summary:v1 -->',
                      f'<!-- droid-review-state:v1 {c.canonical(state).decode()} -->',*rows,
                      f'<!-- droid-review-completed:v1 head={head} run={run} attempt=1 -->'])
    return body,result,inline,f'{root}#issuecomment-{summary_id}'


class PredecessorFixture:
    def __init__(self, test, root):
        import native_exact as native
        import native_notice as notice
        import native_observer_child as child
        import native_review_publication as publication
        import native_review_scope as scope
        import native_settlement as settlement
        import review_contract as contract
        import review_evidence as evidence

        self.test,self.root = test,root
        self.native,self.notice,self.child,self.publication = native,notice,child,publication
        self.scope,self.settlement,self.c,self.e = scope,settlement,contract,evidence
        self.env = dict(PATH=os.defpath,HOME=str(root),LC_ALL="C",GIT_CONFIG_NOSYSTEM="1",
                        GIT_CONFIG_GLOBAL=os.devnull,GIT_NO_LAZY_FETCH="1",GIT_ALLOW_PROTOCOL="")
        self.git("init","-q","--template=")
        self.incumbent = load_json(ROOT / settlement.REPLAY_POLICY)
        self.evaluator_pin = self.hash(self.c.canonical({
            k:self.hash((root/f"scripts/{name}.py").read_bytes()) for k,name in EVALUATOR.items()}))
        self.workflow_bytes = b'{"permissions":{},"jobs":{"fixture":{"if":"${{ false }}"}}}\n'
        self.workflow = dict(id=190,repository=native.REPO,repository_id=native.RID,
                             path=".github/workflows/native-review.yml",content_sha256=self.hash(self.workflow_bytes))
        self.rule = owner_rule(4)
        live = {k:v for k,v in self.rule.items() if k != "bypass_actors"}
        self.routes = {"/rulesets/720":dict(live,updated_at="2026-12-16T12:00:00.478Z"),
                       "/rulesets/28823862":dict(id=28823862,target="tag",enforcement="active",
                           updated_at=self.incumbent["portable_review_tag_ruleset_revision"],
                           conditions=dict(ref_name=dict(include=["refs/tags/dev-review/*/*"],exclude=[])),
                           rules=[dict(type=k) for k in ("creation","deletion","update")]),
                       "/actions/workflows/190":dict(id=190,path=self.workflow["path"])}
        self.rules = dict(scope_sha256="1"*64,max_age_seconds=3600,required_passes=["candidates","validator"],
                          allowed_pairs=[dict(model="independent-model",effort="medium")],
                          excluded_models=[],excluded_principals=[],model_aliases={},
                          severity_maps={"factory":{p:{meaning:p} for p,meaning in publication.PRIORITY.items()}})
        self.brief = ("## Goal and intent\nReview timeout forwarding.\n\n"
                      "## Linked specification / design decisions\nThe timer is configured in seconds.\n\n"
                      "## Acceptance criteria\n- Review the timeout\n\n"
                      "## Review context\nInspect configured delay and the assertion.\n\n"
                      "## Validation performed\nNo tests executed by the reviewer.\n")
        self.attempts = {}
        self.verified = []
        self.resolutions = []
        self.active = None
        self.now = None

    @staticmethod
    def hash(raw):
        return sha256(raw).hexdigest()

    def git(self,*args,data=None):
        return subprocess.run(["git","--no-replace-objects",*args],cwd=self.root,env=self.env,
                              input=data,check=True,capture_output=True,timeout=5).stdout

    def put(self,path,raw):
        dest = self.root/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(raw)

    def commit(self,label,parent=None):
        self.git("add","-A")
        tree = self.git("write-tree").decode().strip()
        content = (f"tree {tree}\n" + (f"parent {parent}\n" if parent else "") +
                   "author Fixture <fixture@example.test> 1 +0000\n"
                   f"committer Fixture <fixture@example.test> 1 +0000\n\n{label}\n")
        return self.git("hash-object","-t","commit","-w","--stdin",data=content.encode()).decode().strip()

    def timer(self,value):
        self.put("timer.py",self.child.TIMER+f"{value}\n".encode())

    def profile(self,head,value,minute,prior):
        c,n = self.c,self.native
        material = [dict(kind=kind,at="head",path=path,line=line,source_line=text,criterion="Review the timeout")
                    for kind,path,line,text in (("context","timer.py",2,f"limit = {value}"),
                        ("test","test_timer.py",1,"assert configured_limit() == 5"))]
        requested = [{"pass":p,"model":"independent-model","effort":"medium"} for p in self.rules["required_passes"]]
        selection = dict(brief_text=self.brief,material=material,requested=requested)
        scope = self.hash(c.canonical(list(selection.values())))
        stamp = lambda second:f"2026-12-16T12:{minute:02d}:{second:02d}Z"
        frozen = dict(pr=4,node="PR_fixture",head=head,scope=scope,paths=["timer.py"],workflow=self.workflow,
                      rule=self.rule,
                      actor=49759187,publisher=123,start=stamp(0),expiry=stamp(30),prior=prior)
        profile = dict(schema="canary-exact-replay/v1",slot=[n.RID,4,"PR_fixture",head],
                       scope_sha256=scope,policy=self.rules)
        return selection,frozen,profile,stamp

    def install(self,frozen,profile,parent,*,changes=None):
        c,n,s = self.c,self.native,self.settlement
        policy = dict(self.incumbent,native_exact_notice_version=3,
                      native_exact_settlement_sha256=self.hash((self.root/"scripts/native_settlement.py").read_bytes()),
                      native_exact_evaluator_sha256=self.evaluator_pin,native_exact_profile_sha256=self.hash(c.canonical(profile)),
                      native_exact_assignment=dict(pr=4,repository_id=n.RID,state="assigned",
                                                   schedule_sha256=self.hash(c.canonical(frozen))))
        policy.update(changes or {})
        self.put(s.REPLAY_POLICY,c.canonical(policy))
        self.put(s.REPLAY_PROFILE,c.canonical(profile))
        self.put(n.SCHEDULE_PATH,c.canonical(frozen))
        revision = self.commit("Synthetic protected fixture",parent)
        self.git("update-ref","--no-deref","HEAD",revision)
        return revision,policy

    def draft_rows(self,frozen):
        n = self.native
        base,_ = self.active
        pr = dict(number=4,node_id=frozen["node"],state="open",merged=False,draft=True,
                  user=dict(id=frozen["actor"],type="User"),head=dict(sha=frozen["head"],repo=dict(id=n.RID)),
                  base=dict(sha=base,ref="main",repo=dict(id=n.RID)))
        return {"":dict(id=n.RID,full_name=n.REPO,private=False,archived=False,default_branch="main"),
                "/pulls/4":pr,"/git/ref/heads/main":dict(object=dict(sha=base))}

    def git_tuple(self,head,revision,paths,prior):
        plan = self.scope.discover(self.git,revision,head)
        self.native.scope_evidence(self.git,plan["merge_base_sha"],head,paths,prior)
        return plan["merge_base_sha"],plan["diff_sha256"]

    def current(self,frozen):
        base,policy = self.active
        return self.native.current_schedule(self.c,self.draft_rows(frozen).__getitem__,self.git_tuple,
                    frozen,base,self.hash(self.c.canonical(policy)),frozen["actor"],ready=False)

    def source(self,revision,path):
        self.test.assertEqual(path,self.workflow["path"])
        return self.git("show",revision+":"+path)

    def evaluator(self):
        base,policy = self.active
        def scope_git(target,run):
            self.verified.append(target["head_sha"])
            return run(self.git)
        return self.settlement.bind_v3_replay(self.c,base,self.hash(self.c.canonical(policy)),4,
                    current=self.current,scope_git=scope_git,resolutions=lambda s,*_:self.resolutions if s["prior"] else ())

    def publication_inputs(self,schedule,selection,stamp,value,previous):
        e,n,p = self.e,self.native,self.publication
        base,head = (schedule["target"][k] for k in ("base_sha","head_sha"))
        plan = self.scope.discover(self.git,base,head)
        run = 124 if previous else 123
        binding = dict(repository=n.REPO,repository_id=n.RID,pr=4,pr_node_id="PR_fixture",
                       head_sha=head,base_sha=base,provider="factory",workflow_sha=base,
                       workflow_ref=f"{n.REPO}/{self.workflow['path']}@refs/heads/main",run_id=run,run_attempt=1,
                       attempt_id=f"review-{run}",policy_sha256=self.hash(e.canonical(self.rules)),
                       instructions_sha256=self.hash(plan["trusted_instructions"].encode()),rubric_sha256="2"*64,
                       inventory_sha256=self.hash(e.canonical(["timer.py"])))
        body,_,inline_body,url = fixture_publication(self.c,4,head,base,run,value,5,10,11 if not previous else None)
        bot = dict(id=123,type="Bot")
        web = f"https://github.com/{n.REPO}/pull/4"
        summary = dict(id=10,user=bot,issue_url=n.API_ROOT+"/issues/4",html_url=url,body=body,
                       created_at=previous["summary"]["created_at"] if previous else stamp(2),updated_at=stamp(3))
        if previous:
            state = p.marker(summary["body"].splitlines()[1],"droid-review-state:v1")
            earlier = p.marker(previous["summary"]["body"].splitlines()[1],"droid-review-state:v1")
            older, = deepcopy(earlier["findings"])
            older.update(state="resolved",threadId="PRRT_fixture")
            older["finding"].update(state="resolved",fixedIn=head,isNew=False)
            state.update(reviewed=[previous["binding"]["head_sha"],head],findings=[older])
            parts = summary["body"].splitlines()
            parts[1] = "<!-- droid-review-state:v1 "+self.c.canonical(state).decode()+" -->"
            summary["body"] = "\n".join(parts)
        reviews,inline = [],[]
        if not previous:
            reviews = [dict(id=12,user=bot,commit_id=head,state="COMMENTED",submitted_at=stamp(2),
                            html_url=web+"#pullrequestreview-12",
                            body=f"<!-- droid-review:v1 head={head} -->\n\n**Droid found 1 issue**"
                                 f" (1 P1) in \x60{head[:7]}\x60. [Summary]({url})")]
            inline = [dict(id=11,user=bot,commit_id=head,original_commit_id=head,side="RIGHT",line=2,original_line=2,
                           path="timer.py",pull_request_review_id=12,pull_request_url=n.API_ROOT+"/pulls/4",
                           html_url=web+"#discussion_r11",created_at=stamp(2),updated_at=stamp(2),body=inline_body)]
        producer = dict(binding=binding,action_sha=p.ACTION_SHA,publisher_id=123,diff_sha256=plan["diff_sha256"],
                        merge_base_sha=plan["merge_base_sha"],started_at=stamp(1),completed_at=stamp(3),
                        configured_scope_sha256=schedule["scope"],stock_job_id=run+100,
                        pass_completion=dict(binding=binding,action_sha=p.ACTION_SHA,job_id=run+100,
                            candidates=dict(version=1,repository=n.REPO,pr=4,head_sha=head,base_ref="main",
                                            at=stamp(2),count=len(inline)),
                            validator=dict(version=1,repository=n.REPO,pr=4,head_sha=head,base_ref="main",
                                           at=stamp(3),count=len(inline),skipped=0)),
                        terminal=dict(binding=binding,completed_at=stamp(3),status="in_progress",conclusion=None),
                        threads=dict(binding=binding,reviews=[r["id"] for r in reviews],inline=[r["id"] for r in inline],prior=[]))
        if previous:
            producer["sticky_update"] = dict(binding=binding,observed_before=stamp(0),previous=[previous["summary"]],
                                             current=[summary])
        patch = f"@@ -1,2 +1,2 @@\n # The documented timeout is five seconds.\n-limit = 4\n+limit = {value}"
        files = [dict(filename="timer.py",status="modified",sha=plan["paths"][0]["new_blob"],patch=patch,
                      additions=1,deletions=1,changes=2)]
        return dict(selection,binding=binding,producer=producer,summary=summary,reviews=reviews,inline=inline,files=files)

    def role(self,schedule,role,previous,value):
        c,n = self.c,self.native
        record = dict(schema=n.SCHEMA,role=role,target=schedule["target"],schedule=self.notice.assignment(c,schedule),
                      previous=previous,value=value)
        body = c.MARKER+c.canonical(dict(sequence=n.ROLES.index(role)+1,record=record,key_id="fixture",
                                         signature="INERT")).decode()
        seal = self.hash(body.encode())
        name = n.ref(schedule["target"],role)
        self.routes["/git/ref/tags/"+name] = dict(ref="refs/tags/"+name,object=dict(type="tag",sha=seal[:40]))
        self.routes["/git/tags/"+seal[:40]] = dict(tag=name,sha=seal[:40],
                    object=dict(type="commit",sha=schedule["target"]["head_sha"]),message=body)
        return record,seal

    def arrange(self,schedule,selection,stamp,value,previous):
        c,n,m = self.c,self.native,self.notice
        inputs = self.publication_inputs(schedule,selection,stamp,value,previous)
        run = inputs["binding"]["run_id"]
        job,command = run+100,run+200
        base = schedule["target"]["base_sha"]
        _,reservation = self.role(schedule,"reserve","0"*64,None)
        observer = dict(workflow=190,revision=base,run=run,attempt=1,job=909)
        assignment = m.assignment(c,schedule)
        before = dict(schema=m.SCHEMA,phase="before",assignment=assignment,reservation=reservation,
                      previous=schedule["prior"]["terminal_sha256"] if previous else None,
                      observer=dict(observer,workflow=188,run=run+1000),nonce="a"*32,observed=stamp(0),
                      data=[previous["summary"]] if previous else [])
        before_seal = self.hash(c.canonical(m.original(c,before,0,m.stdout_receipt(c,before))))
        issue,issued = self.role(schedule,"issue",reservation,dict(issued_at=stamp(0),pre_issue_receipt_sha256=before_seal))
        issue_id = self.hash(c.canonical(issue))
        accepted = dict(command=command,run=run,attempt=1,consumed_at=stamp(1))
        row = dict(selection="current",id=10,result="clean" if previous else "blocked",observed=value,expected=5,
                   base_limit=4,created=inputs["summary"]["created_at"],updated=stamp(3),command_at=stamp(1),
                   summary_sha256=self.hash(inputs["summary"]["body"].encode()),
                   run_started=stamp(1),run_status="in_progress",run_conclusion=None)
        if previous is None:
            row.update(review=12,inline=11,reviewed_at=stamp(2),inline_at=stamp(2),
                       review_sha256=self.hash(inputs["reviews"][0]["body"].encode()),
                       inline_sha256=self.hash(inputs["inline"][0]["body"].encode()))
        after = dict(before,schema=m.PROVISIONAL,phase="after",observer=observer,observed=stamp(5),issue=issue_id,
                     before=before_seal,accepted=accepted,
                     data=dict(profile_sha256="3"*64,stock_job=job,stock_started=stamp(1),stock_closed=stamp(3),selection=row))
        bound = dict(workflow=190,issue=issue_id,accepted=accepted)
        _,attempt_seal = self.role(schedule,"attempt",issued,bound)
        run_path = f"/actions/runs/{run}/attempts/1"
        self.routes[run_path] = dict(id=run,run_attempt=1,workflow_id=190,path=self.workflow["path"],
                                    repository=dict(id=n.RID),actor=dict(id=schedule["actor"]),event="issue_comment",
                                    head_sha=base,display_title=f"Native observation PR 4 comment {command}",
                                    status="completed",conclusion="success",run_started_at=stamp(1),check_suite_id=991)
        self.routes[f"/issues/comments/{command}"] = dict(id=command,user=dict(id=schedule["actor"]),issue_url=n.API_ROOT+"/issues/4",
                       body="@droid review --full",created_at=stamp(1),updated_at=stamp(1))
        step = dict(name="Publish from the exact stock action",status="completed",conclusion="success",
                    started_at=stamp(1),completed_at=stamp(3))
        self.routes[run_path+"/jobs?per_page=100"] = dict(total_count=1,jobs=[
            dict(name="Factory publish",id=job,run_id=run,run_attempt=1,head_sha=base,status="completed",
                 conclusion="success",steps=[step])])
        self.attempts[assignment] = (before,after,inputs,stamp(6))
        return inputs,issue,bound,attempt_seal

    def read(self,path):
        if path not in self.routes:
            raise ValueError("unknown fixture route")
        return deepcopy(self.routes[path])

    def readers(self,replay,schedule):
        c,m,s = self.c,self.notice,self.settlement
        fixture = self
        def select(current):
            return self.attempts[m.assignment(c,current)]
        def approved(phase,current,data):
            return data == select(current)[phase == "after"]["data"]

        class FixtureReceipts(m.Receipts):
            def read_phase(self,current,phase,*,with_carrier=False,completed_by=None):
                obj = select(current)[phase == "after"]
                m.validate_payload(c,phase,obj,current,approved,provisional=True)
                if completed_by is not None:
                    fixture.test.assertLessEqual(c.timestamp(obj["observed"]),completed_by)
                seal = fixture.hash(c.canonical(m.original(c,obj,0,m.stdout_receipt(c,obj))))
                return (deepcopy(obj),seal,select(current)[3]) if with_carrier else (deepcopy(obj),seal)

        receipt = FixtureReceipts(c,self.read,self.source,None,approved,
                     lambda current,issue:select(current)[1]["accepted"] if select(current)[1]["issue"] == issue else None,
                     lambda:self.now,supervised=True,provisional=True)
        def view(target,inputs,publisher):
            fixture.test.assertEqual(target,schedule["target"])
            fixture.test.assertEqual(publisher,schedule["publisher"])
            retained = select(schedule)[2]
            return {k:deepcopy(retained[k]) for k in ("summary","reviews","inline","files")}
        def reconstruct(current,after,before):
            earlier,later,inputs,_ = select(current)
            fixture.test.assertEqual((before,after),(earlier,later))
            return deepcopy(inputs)
        return s.Bindings(receipt,SimpleNamespace(complete_current_view=view),reconstruct,replay,replay.evidence)

    def seal(self,replay,schedule,stamp,selection,value,old=None):
        c,s,e = self.c,self.settlement,self.e
        self.now = c.timestamp(stamp(10))
        previous,history,tip = old if old is not None else (None,(),e.GENESIS)
        inputs,issue,bound,attempt = self.arrange(schedule,selection,stamp,value,previous)
        readers = self.readers(replay,schedule)
        terminal,result = s.settle(c,receipts=readers.receipts,read=self.read,source=self.source,
                        current=lambda:schedule,now=lambda:self.now,schedule=schedule,issue=issue,bound=bound,
                        reconstruct=lambda a,b:readers.reconstruct(schedule,a,b),current_view=readers.current_view,
                        evaluate=lambda inputs,at:replay(schedule,inputs,at,history,tip))
        record,digest = self.role(schedule,"terminal",attempt,terminal)
        return inputs,result,record,digest

    def draft_entry(self,frozen,schedule,readers,clean_seal):
        import reviewer_app as app
        t,c = self.test,self.c
        prefix = "/repos/" + self.native.REPO
        rows = self.draft_rows(frozen)
        rows["/git/matching-refs/tags/dev-review/4/"] = []
        def request(path):
            t.assertTrue(path.startswith(prefix))
            suffix = path.removeprefix(prefix)
            return rows[suffix] if suffix in rows else self.read(suffix)
        api = SimpleNamespace(writable=False,request=request)
        trusted,policy = self.active
        pin = self.hash(c.canonical(policy))
        verified = []
        def scope_git(target,run):
            verified.append(target["head_sha"])
            return run(self.git)
        def draft(**overrides):
            supplied = dict(receipts=readers.receipts,current_view=readers.current_view,
                            reconstruct=readers.reconstruct,git_scope=self.git_tuple,scope_git=scope_git,
                            resolutions=lambda s,*_:self.resolutions if s["prior"] else ())
            return app.native_draft_settlement(api,4,pin,trusted,lambda:self.now,**(supplied|overrides))
        with patch.object(app,"contract",c), patch.object(app,"deliver",side_effect=AssertionError("write")), \
             patch.object(app,"validate_ci",side_effect=AssertionError("ready CI")):
            with t.assertRaisesRegex(app.Rejected,"explicit read-only"):
                draft(receipts=None)
            with patch.object(api,"writable",True), t.assertRaisesRegex(app.Rejected,"explicit read-only"):
                draft()
            with patch.dict(rows["/pulls/4"],draft=False), t.assertRaisesRegex(ValueError,"remain open"):
                draft()
            t.assertEqual(verified,[])
            t.assertEqual(draft(),dict(status="settled-native-draft-read-only",tuple=schedule["target"],
                                       terminal_sha256=clean_seal,mutated=False))
            t.assertEqual(verified,[frozen["prior"]["schedule"]["target"]["head_sha"],frozen["head"]])
            verified.clear()
            sibling = self.root/"scripts/native_notice.py"
            sibling_raw = sibling.read_bytes()
            sibling.unlink()
            try:
                with t.assertRaisesRegex(ValueError,"cannot materialize exact V3 draft checkout"):
                    draft()
            finally:
                sibling.write_bytes(sibling_raw)
            shallow = self.root/".git/shallow"
            shallow.write_text(trusted+"\n")
            try:
                with t.assertRaisesRegex(ValueError,"cannot read exact V3 checkout inputs"):
                    draft()
            finally:
                shallow.unlink()
            t.assertEqual(verified,[])
        print("V3 draft App: exact passing tuple, read-only; writable, ready, missing sibling and shallow refused",
              flush=True)

    def incumbent_ruleset_readers(self,frozen,schedule):
        import native_producer as producer
        import reviewer_app as app

        t,c,n = self.test,self.c,self.native
        trusted,policy = self.active
        policy_raw = c.canonical(policy)
        pin = self.hash(policy_raw)
        rows = self.draft_rows(frozen)
        rows["/git/matching-refs/tags/dev-review/4/"] = []
        route = "/rulesets/720"
        live = self.routes[route]
        token = "inert-read"

        class ReachedProtectedRole(Exception):
            pass

        def page(client,path,**_):
            t.assertEqual(client.token,token)
            if path.startswith("/git/ref/tags/dev-review/native-4/"):
                raise ReachedProtectedRole
            return (deepcopy(rows[path]) if path in rows else self.read(path)),None

        def git_tuple(head,base,reader_token,*,inspect):
            t.assertEqual(reader_token,token)
            merge = self.git("merge-base",head,base).strip().decode()
            previous = frozen["prior"]["schedule"]["target"]["head_sha"]

            def command(*args,**options):
                if args[0] == "fetch":
                    t.assertEqual(args,("fetch","--no-tags","--no-recurse-submodules","--depth=256",
                                        f"https://github.com/{n.REPO}.git",base,previous))
                    for sha in (base,previous):
                        self.git("cat-file","-e",sha+"^{commit}")
                    return b""
                t.assertIn(options,({},{"no_common_base_ok":True}))
                return self.git(*args)

            return inspect(command,merge)

        instance = producer.Producer.__new__(producer.Producer)
        instance.env,instance.read = {"CI_READ_TOKEN":token},producer.Read(c,token)
        instance.frozen,instance.trusted,instance.policy,instance.pin = frozen,trusted,policy,pin
        instance.blob = lambda path:(self.root/path).read_bytes()

        def ready_app():
            with patch.dict(rows["/pulls/4"],draft=False):
                app.protected_native_gate(app.API(token),4,pin,trusted,lambda:self.now,ready=True)

        with patch.object(producer.Read,"page",autospec=True,side_effect=page), \
             patch.object(app,"git_tuple",git_tuple), \
             patch.object(app,"deliver",side_effect=AssertionError("unexpected write")):
            t.assertEqual(instance.current(),schedule)
            with t.assertRaises(ReachedProtectedRole):
                ready_app()
            for changed in (dict(live,updated_at="2026-12-16T12:00:00.479Z"),
                            dict(live,bypass_actors=[{"actor_id":23}])):
                with patch.dict(self.routes,{route:changed}):
                    for check in (instance.current,ready_app):
                        with t.assertRaisesRegex(ValueError,"live native ruleset differs"):
                            check()
        print("Owner revision: Producer and ready App accept redacted same-instant read; both hold revision or bypass drift",
              flush=True)

    def exercise(self):
        t,c,n,s,e = self.test,self.c,self.native,self.settlement,self.e
        self.timer(4)
        self.put("test_timer.py",b"assert configured_limit() == 5\n")
        self.put(self.workflow["path"],self.workflow_bytes)
        ancestor = self.commit("Common fixture merge base")
        self.timer(10)
        old_head = self.commit("Blocked fixture head",ancestor)
        self.timer(5)
        head = self.commit("Changed fixture head",old_head)
        self.timer(4)
        old_selection,old_frozen,old_profile,old_stamp = self.profile(old_head,10,0,None)
        self.active = self.install(old_frozen,old_profile,ancestor)
        old_revision = self.active[0]
        old_replay = self.evaluator()
        old_schedule = self.current(old_frozen)
        previous,blocked,old_record,seal = self.seal(old_replay,old_schedule,old_stamp,old_selection,10)
        t.assertEqual(blocked["outcome"],"blocked")
        finding, = blocked["open_blockers"]
        self.resolutions = [dict(id=finding["finding"]["id"],prior_sha256=finding["finding_sha256"],
                                 head_sha=head,source_ref=previous["summary"]["html_url"],
                                 evidence="The changed source sets the declared five-second timer.")]
        prior = dict(schedule=old_schedule,terminal_sha256=seal)
        selection,frozen,profile,stamp = self.profile(head,5,1,prior)
        self.active = self.install(frozen,profile,old_revision)
        replay = self.evaluator()
        schedule = self.current(frozen)
        _,clean,_,clean_seal = self.seal(replay,schedule,stamp,selection,5,(previous,(blocked["record"],),blocked["tip"]))
        t.assertEqual(clean["outcome"],"pass")
        t.assertEqual(clean["open_blockers"],[])
        t.assertNotEqual(old_revision,self.active[0])
        self.verified.clear()
        readers = self.readers(replay,schedule)
        settlement = s.Settlement(c,self.read,self.source,lambda:self.current(frozen),lambda:self.now,readers)
        exact = n.Exact(c,self.read,self.active[1],lambda:self.current(frozen),lambda:self.now,settlement,self.source)
        calls = []
        def trace(frame,event,_):
            if event == "call" and frame.f_code is replay.evaluator.evaluate.__code__:
                enabled = frame.f_locals["attempt_observation"]
                calls.append((frame.f_locals["now"],enabled,frame.f_locals["history_tip"]))
        def mock_decode(body,keys,sequence):
            row = c.parse(body.removeprefix(c.MARKER))
            t.assertEqual((row["signature"],row["sequence"]),("INERT",sequence))
            t.assertEqual(keys,c.review_keys(self.incumbent))
            return row["record"]
        with patch.object(c,"decode_record",mock_decode):
            self.draft_entry(frozen,schedule,readers,clean_seal)
            self.incumbent_ruleset_readers(frozen,schedule)
            sys.setprofile(trace)
            try:
                got,sealed = exact.terminal(schedule["target"])
            finally:
                sys.setprofile(None)
            t.assertEqual((c.verdict(got["report"]),sealed),("pass",clean_seal))
            t.assertEqual(calls,[(c.timestamp(old_stamp(10)).isoformat(),True,e.GENESIS),
                                 (c.timestamp(stamp(10)).isoformat(),True,blocked["tip"])])
            t.assertEqual(self.verified,[old_head,head])
            t.assertEqual(settlement.earlier,{blocked["tip"]:(blocked["record"],previous["summary"])})
            t.assertEqual(exact.linked(old_schedule)[0],old_record)
            with t.assertRaisesRegex(ValueError,"current V3 assignment changed"):
                replay(old_schedule,{},old_stamp(10),(),e.GENESIS)
            with t.assertRaisesRegex(ValueError,"not the designated sealed assignment"):
                replay.predecessor(old_schedule,"0"*64,{},old_stamp(10),(),e.GENESIS)
            with t.assertRaisesRegex(ValueError,"not the designated sealed assignment"):
                replay.predecessor(dict(old_schedule,actor=42),seal,{},old_stamp(10),(),e.GENESIS)
            old_ref = "/git/ref/tags/"+n.ref(old_schedule["target"],"terminal")
            with patch.dict(self.routes,{old_ref:dict(self.routes[old_ref],ref="refs/tags/other")}):
                with t.assertRaisesRegex(ValueError,"exact protected ref differs"):
                    exact.terminal(schedule["target"])
            with patch.dict(self.routes):
                self.role(old_schedule,"terminal",old_record["previous"],dict(old_record["value"],common="0"*64))
                with t.assertRaisesRegex(ValueError,"designated prior terminal differs"):
                    exact.terminal(schedule["target"])
            with t.assertRaisesRegex(ValueError,"same PR on a different head"):
                exact.predecessor(dict(schedule,prior=dict(prior,schedule=dict(old_schedule,prior=prior))))
        t.assertEqual(self.verified,[old_head,head])
        with patch.object(c,"decode_record",mock_decode), patch.object(self,"resolutions",[]):
            with t.assertRaisesRegex(ValueError,"no authoritative common settlement"):
                exact.terminal(schedule["target"])
            t.assertEqual(exact.linked(old_schedule)[0],old_record)
            t.assertEqual(settlement.earlier[blocked["tip"]][0],blocked["record"])
        t.assertEqual(self.verified,[old_head,head,old_head,head])
        self.verified.clear()

        def refused_source(revision,parent,reason,*,pin=None):
            target = dict(old_schedule["target"],base_sha=revision,
                          policy_sha256=pin or old_schedule["target"]["policy_sha256"])
            offered = dict(old_schedule,target=target)
            changed = dict(frozen,prior=dict(schedule=offered,terminal_sha256=seal))
            self.active = self.install(changed,profile,parent)
            candidate = self.evaluator()
            with t.assertRaisesRegex(ValueError,reason):
                candidate.predecessor(offered,seal,{},old_stamp(10),(),e.GENESIS)
            t.assertEqual(self.verified,[])

        refused_source("0"*40,old_revision,"cannot read designated retained V3 source")
        foreign = self.commit("Unrelated retained fixture")
        refused_source(foreign,old_revision,"cannot read designated retained V3 source")
        refused_source(old_revision,old_revision,"no pinned V3 policy",pin="0"*64)
        self.install(old_frozen,old_profile,ancestor)
        (self.root/s.REPLAY_PROFILE).unlink()
        missing_profile = self.commit("Retained fixture without profile",ancestor)
        refused_source(missing_profile,missing_profile,"not an exact regular trusted blob")
        readback = self.root/"scripts/native_review_readback.py"
        raw = readback.read_bytes()
        readback.write_bytes(raw+b"\n")
        mixed,_ = self.install(old_frozen,old_profile,ancestor)
        readback.write_bytes(raw)
        refused_source(mixed,mixed,"retained V3 evaluator closure differs")
        settle_file = self.root/"scripts/native_settlement.py"
        raw = settle_file.read_bytes()
        settle_file.write_bytes(raw+b"\n")
        different,old_policy = self.install(old_frozen,old_profile,ancestor)
        settle_file.write_bytes(raw)
        refused_source(different,different,"retained V3 settlement source differs",
                       pin=self.hash(c.canonical(old_policy)))
        print("V3 predecessor join: 1 retained P1 blocker, 1 changed-head clean, 2 clock-exact evaluator passes; "
              "6 retained-source holds and unresolved blocker preserved",
              flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)

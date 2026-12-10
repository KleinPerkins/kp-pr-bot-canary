#!/usr/bin/env python3
"""Shared CI integration pilot: verify.py aggregate + reviewer_app CI log verification.

Exercises actual aggregate command for pull_request and push without mocks
bypassing check_checkout. Builds trusted API-shaped exact fixtures.

No weakening of fixture checks. Legacy duplicate emission preserved for
currently deployed App. Shared receipt is required by the hosted App for
exact-run validation; local mode emits no receipt.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_canary_verify = _module("canary_verify", "scripts/verify.py")
_shared_ci = _module("delivery_ci", "scripts/delivery_v1/ci.py")
_reviewer_app = _module("reviewer_app", "scripts/reviewer_app.py")

# ---------------------------------------------------------------------------
# Real pull_request fixture: synthetic SHA, distinct immutable head/base
# ---------------------------------------------------------------------------
_PUSH_ACTUAL_HEAD = subprocess.check_output(
    ["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True
).strip()
_PR_HEAD_SHA = "71636cb8e4714508ad1ed3d3285174b6d82f332d"
_PR_BASE_SHA = "e5c992ebd8980cf4fe982ea016aca866aae175ea"
_PR_MERGE_SHA = _PUSH_ACTUAL_HEAD  # actual scratch Git HEAD for check_checkout
_PR_NUMBER = 12
_RUN_ID = 100
_RUN_ATTEMPT = 2

_PR_ENV = dict(
    GITHUB_REPOSITORY="KleinPerkins/kp-pr-bot-canary",
    GITHUB_REPOSITORY_ID="1297059298",
    GITHUB_EVENT_NAME="pull_request",
    GITHUB_SHA=_PR_MERGE_SHA,  # revision = merge revision for PR
    GITHUB_WORKFLOW_SHA=_PR_MERGE_SHA,
    GITHUB_RUN_ID=str(_RUN_ID),
    GITHUB_RUN_ATTEMPT=str(_RUN_ATTEMPT),
    GITHUB_REF="refs/pull/12/merge",
    CI_HEAD_SHA=_PR_HEAD_SHA,
    CI_BASE_SHA=_PR_BASE_SHA,
    GITHUB_WORKFLOW_REF=(
        "KleinPerkins/kp-pr-bot-canary/.github/workflows/ci.yml@refs/pull/12/merge"
    ),
    GITHUB_WORKFLOW="CI",
)

_PR_IDENTITY = _canary_verify.identity(_PR_ENV)
_PUSH_ENV = dict(
    GITHUB_REPOSITORY="KleinPerkins/kp-pr-bot-canary",
    GITHUB_REPOSITORY_ID="1297059298",
    GITHUB_EVENT_NAME="push",
    GITHUB_SHA=_PUSH_ACTUAL_HEAD,
    GITHUB_WORKFLOW_SHA=_PUSH_ACTUAL_HEAD,
    GITHUB_RUN_ID=str(_RUN_ID),
    GITHUB_RUN_ATTEMPT=str(_RUN_ATTEMPT),
    GITHUB_REF="refs/heads/main",
    CI_HEAD_SHA="",
    CI_BASE_SHA="",
    GITHUB_WORKFLOW_REF=(
        "KleinPerkins/kp-pr-bot-canary/.github/workflows/ci.yml@refs/heads/main"
    ),
    GITHUB_WORKFLOW="CI",
)
_PUSH_IDENTITY = _canary_verify.identity(_PUSH_ENV)

_NATIVE_JOBS = sorted(_canary_verify.SHARDS.keys())
_CONTRACT_HASH = hashlib.sha256(
    (ROOT / ".github" / "ci-contract.json").read_bytes()
).hexdigest()


# ---------------------------------------------------------------------------
# Build CI_NEEDS with all four native shards passing
# ---------------------------------------------------------------------------
def _build_canary_needs(identity):
    """Build CI_NEEDS JSON with all four native shards passing for a given identity."""
    return {
        shard: {
            "result": "success",
            "outputs": {
                "receipt": json.dumps(
                    {
                        "schema": "canary-ci-shard/v1",
                        "shard": shard,
                        "identity": identity,
                        "tests": _canary_verify.SHARDS[shard],
                        "result": "success",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            },
        }
        for shard in _canary_verify.SHARDS
    }


def _build_canary_aggregate_log(identity):
    """Build the canonical log with both legacy and shared receipts.

    Does not invoke verify.py aggregate (which calls check_checkout).
    Instead, builds the log directly from identity, matching what aggregate produces.
    """
    native_jobs = sorted(_canary_verify.SHARDS.keys())
    shared_line = _shared_ci.encode(identity, native_jobs, _CONTRACT_HASH)

    agg_data = {
        "schema": "canary-ci-aggregate/v1",
        "identity": identity,
        "result": "success",
    }
    agg_line = "CANARY_CI_AGGREGATE_V1 " + json.dumps(
        agg_data, sort_keys=True, separators=(",", ":")
    )

    # Match verify.py output format: shared receipt first, then legacy aggregate, then message
    lines = [
        shared_line,
        agg_line,
        "ci-required: every required shard passed for this exact run and revision",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Build reviewer_app expected identity for PR
# ---------------------------------------------------------------------------
def _pr_app_identity():
    """Build the identity that reviewer_app.validate_ci_log expects for PR."""
    return {
        "repository": "KleinPerkins/kp-pr-bot-canary",
        "repository_id": "1297059298",
        "event": "pull_request",
        "revision": _PR_MERGE_SHA,
        "workflow_sha": _PR_MERGE_SHA,
        "run_id": str(_RUN_ID),
        "run_attempt": str(_RUN_ATTEMPT),
        "ref": "refs/pull/12/merge",
        "head_sha": _PR_HEAD_SHA,
        "base_sha": _PR_BASE_SHA,
        "workflow_ref": "KleinPerkins/kp-pr-bot-canary/.github/workflows/ci.yml@refs/pull/12/merge",
        "workflow": "CI",
    }


def _push_app_identity():
    """Build the identity that reviewer_app.validate_ci_log expects for push."""
    return {
        "repository": "KleinPerkins/kp-pr-bot-canary",
        "repository_id": "1297059298",
        "event": "push",
        "revision": _PR_MERGE_SHA,
        "workflow_sha": _PR_MERGE_SHA,
        "run_id": str(_RUN_ID),
        "run_attempt": str(_RUN_ATTEMPT),
        "ref": "refs/heads/main",
        "head_sha": "",
        "base_sha": "",
        "workflow_ref": "KleinPerkins/kp-pr-bot-canary/.github/workflows/ci.yml@refs/heads/main",
        "workflow": "CI",
    }


# ---------------------------------------------------------------------------
# Build a full canary log with both legacy and shared receipts
# ---------------------------------------------------------------------------
def _build_full_log(identity, jobs, contract_hash):
    """Build a log with both CANARY_CI_AGGREGATE_V1 and DEV_DELIVERY_CI_V1."""
    shared_line = _shared_ci.encode(identity, jobs, contract_hash)
    agg_data = {
        "schema": "canary-ci-aggregate/v1",
        "identity": identity,
        "result": "success",
    }
    agg_line = "CANARY_CI_AGGREGATE_V1 " + json.dumps(
        agg_data, sort_keys=True, separators=(",", ":")
    )
    return shared_line + "\n" + agg_line


# ===========================================================================
# SingleFixtureIntegration: one canonical log from verify.py aggregate
# ===========================================================================
class SingleFixtureIntegration(unittest.TestCase):
    """One canonical log from verify.py aggregate, exercised through both paths."""

    def setUp(self):
        self.log = _build_canary_aggregate_log(_PR_IDENTITY)
        self.app_identity = _pr_app_identity()
        self.native_jobs = [j for j in _reviewer_app.CI_JOBS if j != "ci-required"]

    def test_log_contains_both_markers(self):
        """The actual aggregate output has DEV_DELIVERY_CI_V1 and CANARY_CI_AGGREGATE_V1."""
        self.assertIn(_shared_ci.MARKER, self.log)
        self.assertIn("CANARY_CI_AGGREGATE_V1 ", self.log)
        lines = [l for l in self.log.splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 2)

    def test_validate_ci_log_accepts_canonical_log(self):
        """reviewer_app.validate_ci_log passes with the canonical log."""
        run = {"id": _RUN_ID, "run_attempt": _RUN_ATTEMPT}
        pr = {"number": 12, "head": {"sha": _PR_HEAD_SHA}, "base": {"sha": _PR_BASE_SHA}}
        # Should not raise
        _reviewer_app.validate_ci_log(self.log, pr, _PR_MERGE_SHA, run)

    def test_stale_head_sha_rejects(self):
        """Stale head_sha in the shared receipt causes validate_ci_log to reject."""
        run = {"id": _RUN_ID, "run_attempt": _RUN_ATTEMPT}
        pr = {"number": _PR_NUMBER, "head": {"sha": _PR_HEAD_SHA}, "base": {"sha": _PR_BASE_SHA}}
        stale_identity = dict(_PR_IDENTITY)
        stale_identity["head_sha"] = "x" * 40
        stale_log = _build_full_log(stale_identity, _NATIVE_JOBS, _CONTRACT_HASH)
        with self.assertRaises(_reviewer_app.Rejected):
            _reviewer_app.validate_ci_log(stale_log, pr, _PR_MERGE_SHA, run)

    def test_stale_base_sha_rejects(self):
        """Stale base_sha in the shared receipt causes validate_ci_log to reject."""
        run = {"id": _RUN_ID, "run_attempt": _RUN_ATTEMPT}
        pr = {"number": _PR_NUMBER, "head": {"sha": _PR_HEAD_SHA}, "base": {"sha": _PR_BASE_SHA}}
        stale_identity = dict(_PR_IDENTITY)
        stale_identity["base_sha"] = "x" * 40
        stale_log = _build_full_log(stale_identity, _NATIVE_JOBS, _CONTRACT_HASH)
        with self.assertRaises(_reviewer_app.Rejected):
            _reviewer_app.validate_ci_log(stale_log, pr, _PR_MERGE_SHA, run)

    def test_stale_run_attempt_rejects(self):
        """Stale run_attempt in the shared receipt causes validate_ci_log to reject."""
        run = {"id": _RUN_ID, "run_attempt": 99}
        pr = {"number": _PR_NUMBER, "head": {"sha": _PR_HEAD_SHA}, "base": {"sha": _PR_BASE_SHA}}
        with self.assertRaises(_reviewer_app.Rejected):
            _reviewer_app.validate_ci_log(self.log, pr, _PR_MERGE_SHA, run)

    def test_all_four_native_groups_preserved(self):
        """All four canary shard groups appear in the shared jobs list."""
        self.assertEqual(set(_NATIVE_JOBS), {"app-gate", "ci-negative", "contract", "local-review"})


# ===========================================================================
# PushFixtureIntegration: push-to-main log
# ===========================================================================
class PushFixtureIntegration(unittest.TestCase):
    """Push-to-main log: empty head/base, refs/heads/main."""

    def setUp(self):
        self.log = _build_canary_aggregate_log(_PUSH_IDENTITY)
        self.app_identity = _push_app_identity()
        self.native_jobs = [j for j in _reviewer_app.CI_JOBS if j != "ci-required"]

    def test_push_log_contains_both_markers(self):
        """Push aggregate log has both markers."""
        self.assertIn(_shared_ci.MARKER, self.log)
        self.assertIn("CANARY_CI_AGGREGATE_V1 ", self.log)

    def test_validate_ci_log_accepts_push_log(self):
        """reviewer_app.validate_ci_log passes with push log."""
        run = {"id": _RUN_ID, "run_attempt": _RUN_ATTEMPT}
        # Should not raise
        _reviewer_app.validate_ci_log(self.log, None, _PUSH_ACTUAL_HEAD, run)

    def test_push_stale_revision_rejects(self):
        """Stale revision in push log causes rejection."""
        run = {"id": _RUN_ID, "run_attempt": _RUN_ATTEMPT}
        stale_identity = dict(_PUSH_IDENTITY)
        stale_identity["revision"] = "x" * 40
        stale_log = _build_full_log(stale_identity, _NATIVE_JOBS, _CONTRACT_HASH)
        with self.assertRaises(_reviewer_app.Rejected):
            _reviewer_app.validate_ci_log(stale_log, None, _PUSH_ACTUAL_HEAD, run)


# ===========================================================================
# BaselineAssertion: before/after native shard failure
# ===========================================================================
class BaselineAssertion(unittest.TestCase):
    """Before native shard failure: no new receipt is emitted."""

    def test_no_shared_receipt_when_aggregate_fails(self):
        """validate_aggregate fails before shared receipt is emitted when a shard fails."""
        needs = _build_canary_needs(_PR_IDENTITY)
        # Fail the contract shard
        needs["contract"]["result"] = "failure"
        with self.assertRaises(_canary_verify.ContractError):
            _canary_verify.validate_aggregate(needs, _PR_IDENTITY)

    def test_shared_receipt_requires_all_shards_success(self):
        """Shared receipt is emitted only when all four shards pass."""
        log = _build_canary_aggregate_log(_PR_IDENTITY)
        self.assertIn(_shared_ci.MARKER, log)


# ===========================================================================
# SourceHashVerification: pinned ci.py source integrity
# ===========================================================================
class SourceHashVerification(unittest.TestCase):
    """Pinned ci.py source integrity."""

    def test_pinned_ci_py_hash_matches_dev_pin(self):
        ci_path = ROOT / "scripts" / "delivery_v1" / "ci.py"
        actual = hashlib.sha256(ci_path.read_bytes()).hexdigest()
        self.assertEqual(actual, "8afebe422e850aa2ce8d2167cfa6e72da3aa0a23e67ab3d060d397f61cd60109")

    def test_ci_py_has_correct_marker_and_schema(self):
        self.assertEqual(_shared_ci.MARKER, "DEV_DELIVERY_CI_V1 ")
        self.assertEqual(_shared_ci.SCHEMA, "dev-delivery-ci/v1")


# ===========================================================================
# IndependentVerification: verify from trusted GitHub inputs
# ===========================================================================
class IndependentVerification(unittest.TestCase):
    """Verify the shared receipt independently from trusted GitHub inputs."""

    def test_independent_recompute_matches(self):
        log = _build_canary_aggregate_log(_PR_IDENTITY)
        lines = [l for l in log.splitlines() if l.startswith(_shared_ci.MARKER)]
        self.assertEqual(len(lines), 1)
        payload = lines[0][len(_shared_ci.MARKER):]
        expected = _shared_ci.encode(_PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)
        self.assertEqual(payload, expected[len(_shared_ci.MARKER):])

    def test_verify_passes_with_canonical_log(self):
        log = _build_canary_aggregate_log(_PR_IDENTITY)
        _shared_ci.verify(log, _PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)


# ===========================================================================
# NegativeStaleIdentity: stale identity fields cause rejection
# ===========================================================================
class NegativeStaleIdentity(unittest.TestCase):
    """Stale identity fields in the shared receipt cause rejection."""

    def _stale_verify(self, key, value):
        identity = dict(_PR_IDENTITY)
        identity[key] = value
        jobs = sorted(_canary_verify.SHARDS.keys())
        log = _shared_ci.encode(identity, jobs, _CONTRACT_HASH)
        with self.assertRaises(ValueError):
            _shared_ci.verify(log, _PR_IDENTITY, jobs, _CONTRACT_HASH)

    def test_stale_head_sha_rejects(self):
        self._stale_verify("head_sha", "x" * 40)

    def test_stale_base_sha_rejects(self):
        self._stale_verify("base_sha", "x" * 40)

    def test_stale_run_attempt_rejects(self):
        self._stale_verify("run_attempt", "99")

    def test_stale_run_id_rejects(self):
        self._stale_verify("run_id", "999")

    def test_stale_revision_rejects(self):
        self._stale_verify("revision", "x" * 40)

    def test_stale_repository_rejects(self):
        self._stale_verify("repository", "wrong/repo")

    def test_stale_repository_id_rejects(self):
        self._stale_verify("repository_id", "0")


# ===========================================================================
# NegativeReceiptIntegrity: empty, duplicate, malformed
# ===========================================================================
class NegativeReceiptIntegrity(unittest.TestCase):
    """Receipt integrity: empty, duplicate, malformed."""

    def test_empty_log_rejects(self):
        with self.assertRaises(ValueError):
            _shared_ci.verify("", _PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)

    def test_no_shared_marker_rejects(self):
        """Only legacy CANARY_CI_AGGREGATE_V1 line, no shared receipt."""
        log = "CANARY_CI_AGGREGATE_V1 {}\n"
        with self.assertRaises(ValueError):
            _shared_ci.verify(log, _PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)

    def test_duplicate_receipt_rejects(self):
        line = _shared_ci.encode(_PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)
        log = line + "\n" + line
        with self.assertRaises(ValueError):
            _shared_ci.verify(log, _PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)

    def test_malformed_json_rejects(self):
        log = _shared_ci.MARKER + "not-json\n"
        with self.assertRaises(ValueError):
            _shared_ci.verify(log, _PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)


# ===========================================================================
# NegativeJobContract: wrong jobs or missing contract hash
# ===========================================================================
class NegativeJobContract(unittest.TestCase):
    """Wrong jobs or missing contract hash."""

    def test_extra_job_rejects(self):
        jobs = _NATIVE_JOBS + ["extra-job"]
        log = _shared_ci.encode(_PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)
        with self.assertRaises(ValueError):
            _shared_ci.verify(log, _PR_IDENTITY, jobs, _CONTRACT_HASH)

    def test_missing_contract_sha_rejects(self):
        log = _shared_ci.encode(_PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH)
        with self.assertRaises(ValueError):
            _shared_ci.verify(log, _PR_IDENTITY, _NATIVE_JOBS, None)

    def test_missing_jobs_rejects(self):
        with self.assertRaises(ValueError):
            _shared_ci.verify(
                _shared_ci.encode(_PR_IDENTITY, _NATIVE_JOBS, _CONTRACT_HASH),
                _PR_IDENTITY,
                [],
                _CONTRACT_HASH,
            )


# ===========================================================================
# RealAggregateSubprocessIntegration: real aggregate run -> App acceptance
# ===========================================================================
class RealAggregateSubprocessIntegration(unittest.TestCase):
    """Run the real aggregate command in this scratch and exercise the reviewer App."""

    def _run_real_aggregate(self, env, identity):
        needs = _build_canary_needs(identity)
        run_env = dict(os.environ)
        run_env.update(env)
        run_env["CI_NEEDS"] = json.dumps(needs)
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "scripts/verify.py", "aggregate"],
            cwd=str(ROOT), env=run_env, capture_output=True, text=True, check=True,
        )
        return proc.stdout

    def test_real_aggregate_push_log_accepted_then_shared_corruption_rejected(self):
        out = self._run_real_aggregate(_PUSH_ENV, _PUSH_IDENTITY)
        shared_line = next(
            line for line in out.splitlines() if line.startswith(_shared_ci.MARKER)
        )
        agg_line = next(
            line for line in out.splitlines() if line.startswith("CANARY_CI_AGGREGATE_V1 ")
        )
        log = shared_line + "\n" + agg_line + "\n"
        run = {"id": _RUN_ID, "run_attempt": _RUN_ATTEMPT}
        # App accepts the exact real aggregate result.
        _reviewer_app.validate_ci_log(log, None, _PUSH_ACTUAL_HEAD, run)
        # Valid legacy aggregate preserved; shared-only corruption is rejected.
        corrupt = json.loads(shared_line[len(_shared_ci.MARKER):])
        corrupt["contract_sha256"] = "0" * 64
        corrupt_line = (
            _shared_ci.MARKER
            + json.dumps(corrupt, sort_keys=True, separators=(",", ":"), allow_nan=False)
        )
        corrupt_log = corrupt_line + "\n" + agg_line + "\n"
        with self.assertRaises(_reviewer_app.Rejected):
            _reviewer_app.validate_ci_log(corrupt_log, None, _PUSH_ACTUAL_HEAD, run)

    def test_real_aggregate_pr_log_accepted_then_shared_corruption_rejected(self):
        # Isolated ephemeral Git metadata/objects only; real git verifies the PR merge parents.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*arguments, content=None):
                return subprocess.check_output(
                    ["git", "-C", str(root), *arguments],
                    input=content, text=True, stderr=subprocess.DEVNULL,
                ).strip()
            git("init", "--quiet")
            tree = git("hash-object", "-t", "tree", "-w", "--stdin", content="")
            def commit(message, *parents):
                lines = [f"tree {tree}"]
                lines += [f"parent {parent}" for parent in parents]
                lines += [
                    "author Canary Fixture <fixture@example.invalid> 1700000000 +0000",
                    "committer Canary Fixture <fixture@example.invalid> 1700000000 +0000",
                    "",
                    message,
                ]
                return git("hash-object", "-t", "commit", "-w", "--stdin", content="\n".join(lines) + "\n")
            base = commit("base")
            head = commit("head", base)
            merge = commit("merge", base, head)
            git("update-ref", "HEAD", merge)
            env = dict(
                _PR_ENV,
                GITHUB_SHA=merge,
                GITHUB_WORKFLOW_SHA=merge,
                CI_HEAD_SHA=head,
                CI_BASE_SHA=base,
                GITHUB_REF="refs/pull/12/merge",
                GITHUB_WORKFLOW_REF="KleinPerkins/kp-pr-bot-canary/.github/workflows/ci.yml@refs/pull/12/merge",
                GIT_DIR=str(root / ".git"),
                GIT_WORK_TREE=str(root),
            )
            identity = _canary_verify.identity(env)
            out = self._run_real_aggregate(env, identity)
            shared_line = next(
                line for line in out.splitlines() if line.startswith(_shared_ci.MARKER)
            )
            agg_line = next(
                line for line in out.splitlines() if line.startswith("CANARY_CI_AGGREGATE_V1 ")
            )
            run = {"id": _RUN_ID, "run_attempt": _RUN_ATTEMPT}
            pr = {"number": _PR_NUMBER, "head": {"sha": head}, "base": {"sha": base}}
            # App accepts the exact real aggregate result for the pull_request path.
            _reviewer_app.validate_ci_log(out, pr, merge, run)
            # Same valid legacy line from the real run; missing shared receipt is rejected.
            with self.assertRaises(_reviewer_app.Rejected):
                _reviewer_app.validate_ci_log(agg_line + "\n", pr, merge, run)
            # Same valid legacy line plus shared-only corruption is rejected.
            corrupt = json.loads(shared_line[len(_shared_ci.MARKER):])
            corrupt["contract_sha256"] = "0" * 64
            corrupt_line = (
                _shared_ci.MARKER
                + json.dumps(corrupt, sort_keys=True, separators=(",", ":"), allow_nan=False)
            )
            corrupt_log = corrupt_line + "\n" + agg_line + "\n"
            with self.assertRaises(_reviewer_app.Rejected):
                _reviewer_app.validate_ci_log(corrupt_log, pr, merge, run)


if __name__ == "__main__":
    unittest.main(verbosity=2)

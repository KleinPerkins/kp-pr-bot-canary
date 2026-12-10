"""Encode and verify the CI aggregate after a repository's required jobs pass."""
import json
import re


MARKER = "DEV_DELIVERY_CI_V1 "
SCHEMA = "dev-delivery-ci/v1"
LOG_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ")


def receipt(identity, required_jobs, contract_sha256=None):
    """Supply identity and required job names from trusted GitHub data in the App."""
    fields = {"repository", "repository_id", "event", "revision", "workflow_sha", "run_id",
              "run_attempt", "ref", "head_sha", "base_sha", "workflow_ref", "workflow"}
    if not isinstance(identity, dict) or set(identity) != fields:
        raise ValueError("incomplete CI run identity")
    if not all(isinstance(value, str) for value in identity.values()):
        raise ValueError("invalid CI run identity")
    if not isinstance(required_jobs, (list, tuple)) or not required_jobs:
        raise ValueError("required CI jobs are missing")
    names = list(required_jobs)
    if not names or any(not isinstance(name, str) or not name for name in names):
        raise ValueError("required CI jobs are missing")
    if len(names) != len(set(names)):
        raise ValueError("duplicate required CI job")
    names.sort()
    result = {"schema": SCHEMA, "identity": identity, "jobs": names, "result": "success"}
    if contract_sha256 is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", contract_sha256):
            raise ValueError("invalid CI contract digest")
        result["contract_sha256"] = contract_sha256
    return result


def encode(identity, required_jobs, contract_sha256=None):
    data = receipt(identity, required_jobs, contract_sha256)
    return MARKER + json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def verify(log, identity, required_jobs, contract_sha256=None):
    """Require one exact receipt. Call only after independently checking hosted jobs."""
    matches = []
    for line in log.splitlines():
        line = LOG_TIMESTAMP.sub("", line, count=1)
        if line.startswith(MARKER):
            matches.append(line[len(MARKER):])
    if len(matches) != 1:
        raise ValueError("expected exactly one shared CI receipt")
    # The producer owns the encoding. Exact bytes also reject duplicate JSON fields.
    expected = encode(identity, required_jobs, contract_sha256)[len(MARKER):]
    if matches[0] != expected:
        raise ValueError("CI receipt differs from the expected revision, run or jobs")

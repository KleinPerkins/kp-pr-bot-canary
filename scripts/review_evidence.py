"""Offline, provider-neutral repository review evidence v1.

Producer authentication, protected current observations, history-tip authority,
CI and delivery are caller responsibilities. This module performs no I/O.
"""
from datetime import datetime
from hashlib import sha256
import json
import math
from pathlib import PurePosixPath
import re

SCHEMA = "repository-review-evidence/v1"
RECORD_SCHEMA = "repository-review-history/v1"
GENESIS = "0" * 64
MAX_EVIDENCE_BYTES = 60_000
MAX_SOURCE_BYTES = 1_048_576
MAX_RECORD_BYTES = 240_000
MAX_REPORT_ROWS = 40
PRIORITIES = ("P0", "P1", "P2", "P3")
EFFORTS = {"medium", "high"}
STATUSES = {"completed", "skipped", "failed", "interrupted", "cancelled", "partial", "unknown"}
BINDING_FIELDS = {
    "repository", "repository_id", "pr", "pr_node_id", "head_sha", "base_sha",
    "instructions_sha256", "rubric_sha256", "policy_sha256", "inventory_sha256",
    "provider", "workflow_ref", "workflow_sha", "run_id", "run_attempt", "attempt_id",
}
POLICY_FIELDS = {
    "scope_sha256", "max_age_seconds", "required_passes", "allowed_pairs",
    "excluded_models", "excluded_principals", "model_aliases", "severity_maps",
}
EVIDENCE_FIELDS = {
    "schema", "binding", "started_at", "completed_at", "source_ref", "status",
    "coverage", "requested", "observed", "findings", "resolutions",
}
FINDING_FIELDS = {"id", "source_label", "source_meaning", "source_ref", "path", "line", "title"}
STRUCTURED_DETAIL = {"trigger", "observed", "expected", "consequence", "acceptance"}
COMBINED_DETAIL = {"body", "why", "verification"}
RESOLUTION_FIELDS = {"id", "prior_sha256", "head_sha", "source_ref", "evidence"}
RECORD_FIELDS = {
    "schema", "previous", "evidence", "evidence_sha256", "findings",
    "applied_resolutions", "outcome",
}


class Invalid(ValueError):
    """Malformed, unauthenticated-by-construction or incompatible input."""


def _require(ok, reason):
    if not ok:
        raise Invalid(reason)


def canonical(value):
    """Compact sorted-key UTF-8 JSON; no nonfinite numbers or invalid Unicode."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def digest(raw):
    """Lowercase SHA-256 of exact bytes."""
    return sha256(raw).hexdigest()


def parse_json(raw, *, max_bytes=MAX_EVIDENCE_BYTES):
    """Decode one bounded strict JSON value, raising Invalid on failure."""
    _require(type(max_bytes) is int and 0 < max_bytes <= MAX_SOURCE_BYTES, "invalid parse bound")
    _require(type(raw) is bytes and 0 < len(raw) <= max_bytes, "JSON size or type")

    def unique(pairs):
        row = {}
        for key, value in pairs:
            _require(key not in row, "duplicate JSON field")
            row[key] = value
        return row

    def finite(value):
        number = float(value)
        _require(math.isfinite(number), "nonfinite JSON number")
        return number

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                           parse_constant=finite, parse_float=finite)
        canonical(value)  # Reject escaped unpaired surrogates, including in extensions.
        return value
    except Invalid:
        raise
    except (ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        raise Invalid("invalid JSON") from exc


def _fields(value, required, optional=()):
    return type(value) is dict and required <= set(value) <= required | set(optional)


def _text(value, limit=256):
    return (type(value) is str and bool(value.strip()) and len(value) <= limit
            and all(c >= " " or c in "\n\t" for c in value))


def _token(value, limit=256):
    return _text(value, limit) and not any(c.isspace() for c in value)


def _independent_effort(value):
    return value is None or (type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value) is not None)


def _hex(value, length):
    return type(value) is str and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None


def _id(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) is not None


def _positive(value):
    return type(value) is int and 0 < value <= 2**63-1


def _list(values, validator, limit=128):
    return (type(values) in (list, tuple) and len(values) <= limit
            and all(validator(value) for value in values))


def _sequence(values, validator, limit=128):
    return _list(values, validator, limit) and len(values) == len(set(values))


def _time(value):
    _require(type(value) is str and re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)", value
    ) is not None, "invalid UTC timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Invalid("invalid UTC timestamp") from exc


def _binding(value):
    _require(_fields(value, BINDING_FIELDS), "invalid binding fields")
    _require(_token(value["repository"]) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value["repository"])
             and all(_positive(value[k]) for k in ("repository_id", "pr", "run_attempt"))
             and all(_token(value[k]) for k in ("pr_node_id", "provider", "workflow_ref", "attempt_id"))
             and (_positive(value["run_id"]) or
                  (_token(value["run_id"]) and ":" in value["run_id"]))
             and all(_hex(value[k], 40) for k in ("head_sha", "base_sha", "workflow_sha"))
             and all(_hex(value[k], 64) for k in ("instructions_sha256", "rubric_sha256",
                                                  "policy_sha256", "inventory_sha256")), "invalid binding types")


def _policy(policy):
    _require(_fields(policy, POLICY_FIELDS, {"effort_mode"}) and _hex(policy["scope_sha256"], 64)
             and _positive(policy["max_age_seconds"]) and policy["max_age_seconds"] <= 86400,
             "invalid protected policy")
    mode = policy.get("effort_mode", "native")
    _require(mode in ("native", "independent"), "invalid protected effort mode")
    independent = mode == "independent"
    _require(_sequence(policy["required_passes"], _id) and policy["required_passes"],
             "invalid required passes")
    _require(all(_sequence(policy[k], _token) for k in ("excluded_models", "excluded_principals")),
             "invalid exclusions")
    aliases = policy["model_aliases"]
    _require(type(aliases) is dict and len(aliases) <= 128
             and all(_token(k) and _token(v) and v not in aliases for k, v in aliases.items()),
             "invalid model aliases")
    _require(all(model not in aliases for model in policy["excluded_models"]), "noncanonical exclusion")
    rows = policy["allowed_pairs"]
    _require(_list(rows, lambda x: _fields(x, {"model", "effort"}) and _token(x["model"])
                   and x["model"] not in aliases
                   and (_independent_effort(x["effort"]) if independent else x["effort"] in EFFORTS))
             and rows, "invalid allowed pairs")
    _require(not independent or len(rows) == 1, "independent attempt requires one configured pair")
    allowed = {(row["model"], row["effort"]) for row in rows}
    _require(len(allowed) == len(rows), "duplicate allowed pair")
    maps = policy["severity_maps"]
    _require(type(maps) is dict and maps and len(maps) <= 128, "invalid severity maps")
    for provider, labels in maps.items():
        _require(_token(provider) and type(labels) is dict and labels and len(labels) <= 128, "invalid severity provider")
        for label, meanings in labels.items():
            _require(_text(label, 64) and type(meanings) is dict and meanings and len(meanings) <= 128,
                     "invalid source label")
            for meaning, priority in meanings.items():
                _require(_text(meaning, 128) and priority in PRIORITIES, "invalid meaning mapping")
                if provider == "factory" and label in PRIORITIES[:3]:
                    _require(priority == label, "Factory blocking priority cannot be remapped")
    return allowed, independent


def _settings(value, policy, allowed, independent):
    excluded_models = set(policy["excluded_models"])
    excluded_principals = set(policy["excluded_principals"])
    aliases = policy["model_aliases"]
    passes = set(policy["required_passes"])
    requested = value["requested"]
    _require(_list(requested, lambda r: _fields(r, {"pass", "model", "effort"})
                   and _id(r["pass"]) and _token(r["model"])
                   and (_independent_effort(r["effort"]) if independent else r["effort"] in EFFORTS)),
             "invalid requested settings")
    ids = [row["pass"] for row in requested]
    _require(len(ids) == len(set(ids)) and set(ids) == passes, "missing or duplicate requested pass")
    pairs = {(aliases.get(row["model"], row["model"]), row["effort"]) for row in requested}
    _require(len(pairs) == 1, "different model/effort requested across passes")
    model, effort = next(iter(pairs))
    _require((model, effort) in allowed and model not in excluded_models, "disallowed request")
    observed = value["observed"]
    _require(_list(observed, lambda r: _fields(r, {"pass"}, {"model", "effort", "reviewer_id"})
                   and _id(r["pass"]) and all(r.get(k) is None or _token(r[k])
                                              for k in ("model", "reviewer_id"))
                   and (_independent_effort(r.get("effort")) if independent else
                        r.get("effort") is None or _token(r["effort"]))), "invalid observation")
    ids = [row["pass"] for row in observed]
    _require(len(ids) == len(set(ids)) and set(ids) <= passes, "foreign or duplicate observed pass")
    for row in observed:
        model = aliases.get(row.get("model"), row.get("model"))
        effort = row.get("effort")
        _require(row.get("reviewer_id") not in excluded_principals and model not in excluded_models,
                 "excluded observed reviewer or model")
        _require(any((model is None or model == m) and (independent or effort is None or effort == e)
                     and m not in excluded_models for m, e in allowed), "disallowed observed substitution")


def _finding(row, *, normalized=False):
    fields = FINDING_FIELDS | ({"priority"} if normalized else set())
    combined = _fields(row, fields | {"combined_detail"})
    _require((combined or _fields(row, fields | STRUCTURED_DETAIL))
             and _id(row["id"]) and _text(row["source_label"], 64)
             and _text(row["source_meaning"], 128) and _text(row["source_ref"], 1000)
             and _positive(row["line"]), "invalid finding identity or source")
    path = row["path"]
    _require(_text(path, 400) and not any(ord(c) < 32 or c == chr(92) for c in path)
             and not PurePosixPath(path).is_absolute() and str(PurePosixPath(path)) == path
             and path != "." and ".." not in PurePosixPath(path).parts, "invalid finding path")
    details = row["combined_detail"] if combined else {k: row[k] for k in STRUCTURED_DETAIL}
    _require(_text(row["title"], 140) and "\n" not in row["title"]
             and _fields(details, COMBINED_DETAIL if combined else STRUCTURED_DETAIL)
             and all(_text(v, 1600) for v in details.values()), "nonactionable finding")
    if normalized:
        _require(row["priority"] in PRIORITIES, "invalid normalized priority")


def _resolution(row):
    _require(_fields(row, RESOLUTION_FIELDS) and _id(row["id"]) and _hex(row["prior_sha256"], 64)
             and _hex(row["head_sha"], 40) and _text(row["source_ref"], 1000)
             and _text(row["evidence"], 1600), "invalid resolution")


def _decode(raw):
    data = parse_json(raw)
    _require(_fields(data, EVIDENCE_FIELDS, {"extensions"}) and data["schema"] == SCHEMA,
             "invalid evidence schema or fields")
    _binding(data["binding"])
    _require(_text(data["source_ref"], 1000) and type(data["status"]) is str and data["status"] in STATUSES,
             "invalid result source or status")
    coverage = data["coverage"]
    _require(_fields(coverage, {"state", "limitations"}) and coverage["state"] in ("complete", "incomplete")
             and _list(coverage["limitations"], lambda x: _text(x, 1600)), "invalid coverage")
    _require("extensions" not in data or type(data["extensions"]) is dict, "extensions must be an object")
    ids = set()
    for key, check in (("findings", _finding), ("resolutions", _resolution)):
        report = data[key]
        _require(type(report) is list and len(report) <= MAX_REPORT_ROWS, "invalid report list")
        for row in report:
            check(row)
            _require(row["id"] not in ids, "duplicate finding/resolution ID")
            ids.add(row["id"])
    return data


def _attempt(binding):
    return tuple(binding[k] for k in ("repository_id", "pr_node_id", "attempt_id"))


def _run(binding):
    return tuple(binding[k] for k in ("repository_id", "provider", "run_id", "run_attempt"))


def _active(row, binding):
    value = {"finding": row, "head_sha": binding["head_sha"], "provider": binding["provider"],
             "attempt_id": binding["attempt_id"]}
    return dict(value, finding_sha256=digest(canonical(value)))


def _project(active, row):
    evidence = row["evidence"]
    binding = evidence["binding"]
    for fix in row["applied_resolutions"]:
        previous = active.get(fix["id"])
        _require(previous is not None and previous["finding_sha256"] == fix["prior_sha256"]
                 and previous["head_sha"] != fix["head_sha"] == binding["head_sha"], "unsafe resolution or prior binding")
        del active[fix["id"]]
    for finding in row["findings"]:
        previous = active.get(finding["id"])
        _require(previous is None or previous["finding"]["priority"] == "P3" or finding["priority"] != "P3",
                 "blocking finding cannot be downgraded to P3")
        active[finding["id"]] = _active(finding, binding)


def _read_history(history, tip, expected):
    _require(type(history) in (list, tuple) and _hex(tip, 64), "invalid history or authoritative tip")
    head = GENESIS
    attempts, runs, active = {}, {}, {}
    for raw in history:
        row = parse_json(raw, max_bytes=MAX_RECORD_BYTES)
        _require(_fields(row, RECORD_FIELDS) and row["schema"] == RECORD_SCHEMA and row["previous"] == head
                 and canonical(row) == raw and row["outcome"] in ("pass", "blocked", "incomplete"), "history chain invalid")
        data = _decode(canonical(row["evidence"]))
        _require(row["evidence_sha256"] == digest(canonical(data)), "history evidence digest differs")
        binding = data["binding"]
        _require(all(binding[k] == expected[k] for k in ("repository_id", "pr", "pr_node_id")), "foreign history")
        attempt, run = _attempt(binding), _run(binding)
        _require(attempt not in attempts and run not in runs, "duplicate historical attempt/run")
        attempts[attempt] = runs[run] = row["evidence_sha256"]
        _require(type(row["findings"]) is list and len(row["findings"]) == len(data["findings"])
                 and type(row["applied_resolutions"]) is list, "invalid history projection")
        for item, original in zip(row["findings"], data["findings"]):
            _finding(item, normalized=True)
            _require({k: v for k, v in item.items() if k != "priority"} == original, "history source finding differs")
        for fix in row["applied_resolutions"]:
            _resolution(fix)
            _require(fix in data["resolutions"] and row["outcome"] != "incomplete", "invalid history resolution")
        _project(active, row)
        _require(row["outcome"] == _outcome(data, active), "history outcome differs from evidence")
        head = digest(raw)
    _require(head == tip, "authoritative history tip differs")
    return attempts, runs, active


def _result(outcome, reason, tip, active, record=None):
    rows = sorted(active.values(), key=lambda x: x["finding"]["id"])
    return {"outcome": outcome, "reason": reason, "record": record, "tip": tip,
            "open_blockers": [r for r in rows if r["finding"]["priority"] != "P3"],
            "p3": [r for r in rows if r["finding"]["priority"] == "P3"]}


def _complete(data):
    return (data["status"] == "completed" and data["coverage"]["state"] == "complete"
            and not data["coverage"]["limitations"])


def _outcome(data, active):
    if not _complete(data):
        return "incomplete"
    return "blocked" if any(r["finding"]["priority"] != "P3" for r in active.values()) else "pass"


def evaluate(raw, *, expected, inventory, policy, history, history_tip, now, verified_resolutions=()):
    """Return a decision and optional append-only record; never write or approve.

    The caller authenticates the source, independently reads expected current
    scope, and protects the history tip/append. A decision is advisory to the
    repository's existing CI and Reviewer App gates, never authorization itself.
    """
    active = {}
    try:
        _binding(expected)
        allowed, independent = _policy(policy)
        _require(expected["policy_sha256"] == digest(canonical(policy)), "policy digest mismatch")
        _require(_sequence(inventory, lambda x: _text(x, 400), 100_000)
                 and list(inventory) == sorted(inventory)
                 and expected["inventory_sha256"] == digest(canonical(list(inventory))), "inventory digest mismatch")
        current = _time(now)
        attempts, runs, active = _read_history(history, history_tip, expected)
        if raw is None:
            return _result("incomplete", "missing usable result", history_tip, active)
        data = _decode(raw)
        _require(data["binding"] == expected, "result differs from expected exact binding")
        normalized_bytes = canonical(data)
        _require(len(normalized_bytes) <= MAX_EVIDENCE_BYTES, "canonical evidence exceeds bound")
        payload = digest(normalized_bytes)
        attempt, run = _attempt(expected), _run(expected)
        if attempt in attempts or run in runs:
            _require(attempts.get(attempt) == runs.get(run) == payload, "conflicting attempt/run replay")
            return _result("duplicate", "identical attempt already retained", history_tip, active)
        start, stop = _time(data["started_at"]), _time(data["completed_at"])
        _require(start <= stop <= current and (current-start).total_seconds() <= policy["max_age_seconds"],
                 "stale, future or reversed result")
        _settings(data, policy, allowed, independent)
        provider = expected["provider"]
        mapping = policy["severity_maps"].get(provider)
        _require(mapping is not None, "unsupported severity provider")
        findings = []
        for row in data["findings"]:
            priority = mapping.get(row["source_label"], {}).get(row["source_meaning"])
            _require(priority is not None, "unmapped source label or meaning")
            findings.append(dict(row, priority=priority))
        complete = _complete(data)
        _require(_list(verified_resolutions, lambda x: type(x) is dict, MAX_REPORT_ROWS), "invalid verified resolutions")
        verified = {}
        for item in verified_resolutions:
            _resolution(item)
            _require(item["id"] not in verified, "duplicate verified resolution")
            verified[item["id"]] = item
        applied = []
        for fix in data["resolutions"]:
            previous = active.get(fix["id"])
            _require(previous is not None and fix["prior_sha256"] == previous["finding_sha256"]
                     and fix["head_sha"] == expected["head_sha"] != previous["head_sha"],
                     "unsafe resolution or prior binding")
            if complete:
                _require(verified.get(fix["id"]) == fix, "resolution lacks independent verification")
                applied.append(fix)
        row = {"schema": RECORD_SCHEMA, "previous": history_tip, "evidence": data,
               "evidence_sha256": payload, "findings": findings, "applied_resolutions": applied}
        projected = dict(active)
        _project(projected, row)
        outcome = _outcome(data, projected)
        row["outcome"] = outcome
        record = canonical(row)
        _require(len(record) <= MAX_RECORD_BYTES, "history record exceeds bound")
        reason = {"incomplete": "review did not complete full scope", "blocked": "unresolved P0-P2 finding",
                  "pass": "complete review without a current or unresolved blocker"}[outcome]
        return _result(outcome, reason, digest(record), projected, record)
    except Invalid as exc:
        return _result("invalid", str(exc), history_tip, active)
    except (TypeError, ValueError, RecursionError, OverflowError):
        return _result("invalid", "invalid evidence, policy or history data", history_tip, active)

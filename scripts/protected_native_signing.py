"""In-process bridge for protected callers, not an evidence intake or delivery service."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re

import review_contract as contract

ROUTE = 'factory-native-protected'
RUBRIC_HASH = contract.digest(contract.RUBRIC.encode())
ASSIGNMENT = set('assignment_id tuple author_id head_repository_id head_ref base_ref '
                 'scope_sha256 native_policy_sha256 rubric_sha256 '
                 'event workflow_id workflow_ref workflow_sha command_id publisher_id publisher_type '
                 'reserved_at expires_at'.split())
PUBLICATION = set('run_id run_attempt job_id publication_id publication_sha256 evidence_sha256 '
                  'started_at published_at completed_at explicit_clean report'.split())


def require(condition, message):
    contract.require(condition, message)


def positive(value):
    return type(value) is int and value > 0


def _binding(value, current, now):
    require(isinstance(value, dict) and set(value) == ASSIGNMENT, 'native assignment shape')
    require(contract.validate_tuple(value['tuple']) == current, 'native assignment target drift')
    require(contract.matching(value['assignment_id'], '[0-9a-f]{64}'), 'invalid native assignment identity')
    require(all(positive(value[k]) for k in ('author_id', 'workflow_id', 'command_id', 'publisher_id')),
            'invalid native authority identity')
    require(value['author_id'] != value['publisher_id'] and value['publisher_type'] in ('Bot', 'User'),
            'native reviewer not independent')
    require(value['rubric_sha256'] == RUBRIC_HASH
            and all(contract.matching(value[k], '[0-9a-f]{64}') for k in ('scope_sha256', 'native_policy_sha256')),
            'native scope or policy missing')
    require(positive(value['head_repository_id']) and value['head_repository_id'] == current['repository_id']
            and value['base_ref'] == 'refs/heads/main'
            and contract.matching(value['head_ref'], r'refs/heads/[A-Za-z0-9_./-]+')
            and value['head_ref'] != 'refs/heads/main', 'invalid native head ref')
    require(value['event'] == 'issue_comment'
            and contract.matching(value['workflow_ref'], re.escape(current['repository'])
                              + r'/\.github/workflows/[A-Za-z0-9_.-]+\.yml@refs/heads/main')
            and value['workflow_sha'] == current['base_sha'], 'native workflow is not from exact protected base')
    start, expiry = (contract.timestamp(value[k]) for k in ('reserved_at', 'expires_at'))
    require(start <= now <= expiry <= start + timedelta(hours=24), 'native assignment not fresh')
    return start


def _read(current, raw_policy, read, verified_readback, clock, prior):
    current = contract.validate_tuple(deepcopy(current))
    require(contract.digest(raw_policy) == current['policy_sha256'], 'protected policy bytes changed')
    policy = contract.parse(raw_policy)
    keys = contract.review_keys(policy)
    require(policy.get('enabled') is True and policy.get('portable_review') == 'v2'
            and policy.get('repository_id') == current['repository_id']
            and current['repository'] in policy.get('repository_names', []) and keys,
            'native bridge requires current signed review policy')
    contract.verify_review_ref_guard(read, policy)
    refs = contract.signed_records(read, current['pr'])
    if prior:
        require(bool(refs), 'signed native review absent')
        signed = refs[-1]
        history = refs[:-1]
    else:
        signed = None
        history = refs
    prefix = contract.digest(contract.canonical(history))
    # This callable runs from protected source and must perform fresh independent readback.
    # No IPC, workflow input, file loader, or author-facing entrypoint is provided here.
    captured = verified_readback(deepcopy(current), prefix)
    require(isinstance(captured, tuple) and len(captured) == 3, 'independent native readback unavailable')
    contract.verify_review_ref_guard(read, policy)
    require(contract.signed_records(read, current['pr']) == refs, 'protected review history changed during readback')
    now = clock()
    assignment, observed, value = deepcopy(captured)
    reserved = _binding(assignment, current, now)
    _binding(observed, current, now)
    require(assignment == observed, 'native assignment, source or scope drift')
    require(isinstance(value, dict) and set(value) == PUBLICATION, 'native evidence shape')
    require(all(positive(value[k]) for k in ('run_id', 'run_attempt', 'job_id', 'publication_id'))
            and value['run_attempt'] == 1, 'native run is unbound or a retry')
    require(all(contract.matching(value[k], '[0-9a-f]{64}')
                for k in ('publication_sha256', 'evidence_sha256')), 'native publication evidence missing')
    started, published, completed = (contract.timestamp(value[k])
                                       for k in ('started_at', 'published_at', 'completed_at'))
    require(reserved <= started <= published <= completed <= now
            and now - started <= timedelta(hours=24), 'native publication chronology or freshness')
    report = contract.validate_report(value['report'])
    clean = not contract.blockers(report)
    require(report['coverage'] == 'complete' and value['explicit_clean'] is clean,
            'native review incomplete, silent or contradictory')
    identity = [current['repository_id'], assignment['workflow_id'], value['run_id']]
    run_key = contract.digest(contract.canonical(identity))[:32]
    older = contract.published_records(history, now, None, keys)
    require(all(row['id'] != run_key and row['tuple']['head_sha'] != current['head_sha']
                for _, row, _ in older), 'native review replay or same-head reroll')
    carried, queue = [], []
    if older:
        previous, carried = contract.choose_record(history, older[-1][1]['tuple'], now, None,
                                                   passing=False, historical=True, keys=keys)
        queue = previous['p3']
    require({row['id'] for row in report['resolutions']} <= {row['id'] for row in carried + queue},
            'native resolution has no protected ancestor')
    record = {
        'schema': contract.SCHEMA, 'id': run_key, 'tuple': current, 'route': ROUTE,
        'started_at': value['started_at'], 'completed_at': value['completed_at'], 'rubric_sha256': RUBRIC_HASH,
        'capture_sha256': contract.digest(contract.canonical(
            ['protected-native-signing/v1', assignment, value, prefix])),
        'report': report, 'p3': contract.pending_p3(queue, report),
    }
    contract.validate_record(record, current, now)
    require(len(history) < 99, 'native signed history full')
    return record, history, signed, keys


def append(current, raw_policy, read, verified_readback, sign, publish, *, clock=lambda: datetime.now(timezone.utc)):
    """Use the existing writer and signer adapters, in the protected signer process only."""
    state = _read(current, raw_policy, read, verified_readback, clock, False)
    record, history, _, keys = state
    sequence = len(history) + 1
    require(_read(current, raw_policy, read, verified_readback, clock, False) == state,
            'native evidence changed before signing')
    envelope = sign(deepcopy(record), sequence)
    body = contract.MARKER + contract.canonical(envelope).decode()
    require(len(body.encode()) <= contract.MAX_RECORD and contract.decode_record(body, keys, sequence) == record,
            'native signer did not produce the exact enrolled signed record')
    require(_read(current, raw_policy, read, verified_readback, clock, False) == state,
            'native evidence changed before publication')
    # Existing writer creates an append-only ref; never retry on an ambiguous response.
    publish(sequence, current['head_sha'], body)
    actual, prefix, tip, _ = _read(current, raw_policy, read, verified_readback, clock, True)
    require(actual == record and prefix == history and tip['body'] == body,
            'native signed annotation or readback changed after publication')
    return record


def require_current_app_receipt(current, raw_policy, receipt, read, verified_readback, *,
                                clock=lambda: datetime.now(timezone.utc)):
    """Additional gate for a native-assigned PR, never a substitute for App admission or CI."""
    require(isinstance(receipt, dict) and receipt.get('route') == ROUTE,
            'native assignment requires a native receipt, not incumbent admission')
    record, history, tip, keys = _read(current, raw_policy, read, verified_readback, clock, True)
    latest, _ = contract.choose_record(history + [tip], current, clock(), None, keys=keys)
    require(record == latest == receipt, 'current protected native binding differs from App receipt')
    return record['capture_sha256']

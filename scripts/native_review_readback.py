"""Shared read-side review decision; no provider call, persistence, or delivery."""
from functools import lru_cache
from subprocess import SubprocessError

from native_review_publication import PRIORITY, project
from native_review_scope import ScopeError, UnsupportedScope, blob, discover, need
import review_evidence as evidence


class GitUnavailable(ScopeError):
    pass


def scope_unavailable(binding, policy, history, tip, now, reason):
    try:
        evidence._binding(binding)
        evidence._policy(policy)
        evidence._time(now)
        if binding['policy_sha256'] != evidence.digest(evidence.canonical(policy)):
            raise evidence.Invalid('policy digest mismatch')
        _, _, active = evidence._read_history(history, tip, binding)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return evidence._result('invalid', 'invalid binding, policy or retained history', tip, {})
    return evidence._result('incomplete', reason, tip, active)


def prior_threads(producer, history, tip, binding):
    selection = producer.get('threads')
    prior = selection.get('prior') if type(selection) is dict else None
    if type(prior) is not list or not 0 < len(prior) <= 300:
        return {}
    evidence._read_history(history, tip, binding)
    result = {}
    for raw in history:
        data = evidence.parse_json(raw, max_bytes=evidence.MAX_RECORD_BYTES)['evidence']
        selected = data['binding']
        publication = data.get('extensions', {}).get('publication')
        if (selected['head_sha'] == binding['head_sha'] and selected['provider'] == binding['provider']
                and data['status'] != 'unknown' and type(publication) is dict
                and evidence._hex(publication.get('final_observation_sha256'), 64)):
            result[evidence._run(selected)] = {
                'binding': selected, 'completed_at': data['completed_at'],
                'threads': publication.get('threads'),
            }
    return result


def evaluate(git, *, binding, producer, summary, reviews, inline, files, brief_text, material, requested,
             policy, history, history_tip, now, verified_resolutions=(), git_unavailable=None,
             attempt_observation=False):
    """Use protected readers; declare a custom operational Git error such as local_review.CaptureError."""
    need(type(attempt_observation) is bool, 'invalid attempt observation mode')
    errors = (OSError, SubprocessError)
    if git_unavailable is not None:
        need(isinstance(git_unavailable, type) and issubclass(git_unavailable, Exception)
             and git_unavailable.__module__ != 'builtins', 'declare only the adapter-specific Git failure type')
        errors += (git_unavailable,)

    def read(*args):
        try:
            return git(*args)
        except errors:
            raise GitUnavailable('exact Git objects could not be read') from None

    try:
        evidence._binding(binding)
        scope = discover(read, binding['base_sha'], binding['head_sha'])
    except (GitUnavailable, UnsupportedScope) as error:
        reason = 'exact Git scope is unavailable' if isinstance(error, GitUnavailable) else 'Git scope is unsupported'
        result = scope_unavailable(binding, policy, history, history_tip, now, reason)
        result['p3_history'] = result.pop('p3')
        return result
    except (ScopeError, evidence.Invalid):
        result = evidence._result('invalid', 'malformed Git scope evidence', history_tip, {})
        result['p3_history'] = result.pop('p3')
        return result
    inventory = [row['path'] for row in scope['paths']]

    fetch = lru_cache(maxsize=16)(lambda oid: blob(read, oid))

    def source(at, name):
        oid = scope['source_catalog'][at].get(name)
        need(oid is not None, 'exact source context is absent or not a regular file')
        return fetch(oid)

    need(all(policy['severity_maps']['factory'].get(label, {}).get(meaning) == label
             for label, meaning in PRIORITY.items()), 'native policy does not preserve review priorities')
    try:
        observation = {}
        if attempt_observation:
            # Only the protected settlement caller may select the V3 dialect, never the publication.
            evidence._time(now)
            observation['attempt_observation_at'] = now
        raw = project(binding=binding, scope=scope, producer=producer, summary=summary, reviews=reviews,
                      inline=inline, files=files, brief_text=brief_text, material=material, source=source,
                      requested=requested,
                      verified_resolutions=verified_resolutions,
                      prior_history=prior_threads(producer, history, history_tip, binding), **observation)
    except (ScopeError, evidence.Invalid, TypeError, KeyError, IndexError, AttributeError):
        raw = None
    def assess(observation):
        return evidence.evaluate(observation, expected=binding, inventory=inventory, policy=policy, history=history,
                                 history_tip=history_tip, now=now, verified_resolutions=verified_resolutions)

    result = assess(raw)
    try:
        projected = evidence.parse_json(raw) if raw is not None else None
    except evidence.Invalid:
        projected = None
    provisional = projected is not None and (
        projected['status'] == 'unknown' or projected['extensions']['publication']['final_observation_sha256'] is None)
    if provisional:
        retained = assess(None)
        known = {row['finding_sha256'] for row in retained['open_blockers']}
        retained['provisional_blockers'] = [row for row in result['open_blockers'] if row['finding_sha256'] not in known]
        if retained['outcome'] == 'incomplete':
            retained['reason'] = 'terminal run or final publication collection is unverified'
        result = retained
    result['p3_history'] = result.pop('p3')
    return result

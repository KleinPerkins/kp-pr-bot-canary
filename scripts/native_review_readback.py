"""Shared read-side review decision; no provider call, persistence, or delivery."""
import re
from functools import lru_cache
from subprocess import SubprocessError

from native_review_publication import PRIORITY, body, marker, project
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


def immutable_stock_fields(wrapper):
    # Python equality treats JSON integers, floats and booleans with equal values alike.
    return evidence.canonical([
        {k: v for k, v in wrapper.items() if k not in ('state', 'finding', 'threadId')},
        {k: v for k, v in wrapper['finding'].items()
         if k not in ('state', 'fixedIn', 'isNew', 'pendingThreadAction')},
    ])


def stock_history(state, origin, *, binding, producer, summary, history, active, fixes):
    """Recognize only the designated preceding publication's resolved wrappers."""
    need(bool(history), 'missing retained stock predecessor')
    row = evidence.parse_json(history[-1], max_bytes=evidence.MAX_RECORD_BYTES)
    data = row['evidence']
    old = data['binding']
    h, previous = binding['head_sha'], old['head_sha']
    publication = data['extensions']['publication']
    prior, = producer['sticky_update']['previous']
    raw = body(prior)
    lines = [line for line in raw.splitlines() if line.strip()]
    keys = ('repository', 'repository_id', 'pr', 'pr_node_id', 'provider', 'workflow_ref')
    need(row['outcome'] == 'blocked' and evidence._complete(data)
         and all(old[k] == binding[k] for k in keys)
         and old['workflow_sha'] == old['base_sha'] and old['run_attempt'] == 1
         and old['run_id'] != binding['run_id'] and old['attempt_id'] != binding['attempt_id']
         and h != previous and state['reviewed'] == [previous, h]
         and lines[-1] == f"<!-- droid-review-completed:v1 head={previous} run={old['run_id']} attempt=1 -->"
         and data['source_ref'] == prior['html_url'] == summary['html_url']
         and publication['summary_id'] == prior['id'] and publication['created_at'] == prior['created_at']
         and publication['updated_at'] == origin['updated_at']
         and publication['body_sha256'] == origin['body_sha256']
         and evidence._hex(publication['final_observation_sha256'], 64)
         and evidence._time(data['completed_at']) <= evidence._time(origin['observed_at']),
         'stock predecessor differs from the designated retained publication')
    old_state = marker(lines[1], 'droid-review-state:v1')
    need(old_state['base'] == old['base_sha'] and type(old_state['findings']) is list
         and 0 < len(old_state['findings']) == len(row['findings']) <= evidence.MAX_REPORT_ROWS,
         'unaccounted predecessor findings')
    by_source = {finding['source_ref']: finding for finding in row['findings']}
    expected, matched = {}, set()
    for wrapper in old_state['findings']:
        detail = wrapper['finding']
        finding = by_source[wrapper['url']]
        ident = finding['id']
        need(wrapper['id'] not in expected and ident not in matched
             and detail['state'] == wrapper['state'] == 'open'
             and active.get(ident) == evidence._active(finding, old), 'predecessor finding is not active')
        expected[wrapper['id']] = wrapper, ident
        matched.add(ident)
    verified = {fix['id']: fix for fix in fixes}
    need(len(verified) == len(fixes) and matched == verified.keys(), 'stock resolutions are unverified')
    opened = []
    seen = set()
    for wrapper in state['findings']:
        ident = wrapper['id']
        need(ident not in seen, 'duplicate stock finding')
        seen.add(ident)
        if ident not in expected:
            need(wrapper['state'] == 'open', 'unrelated historical stock finding')
            opened.append(wrapper)
            continue
        before, normalized = expected[ident]
        fix = verified[normalized]
        evidence._resolution(fix)
        detail = wrapper['finding']
        # Stock fetches thread nodes before posting. The first post has only the REST comment ID.
        node = wrapper.get('threadId')
        need(fix['head_sha'] == h and fix['prior_sha256'] == active[normalized]['finding_sha256']
             and wrapper['state'] == detail['state'] == 'resolved' and detail['fixedIn'] == h
             and detail.get('isNew', False) is False and detail.get('pendingThreadAction') is None
             and type(node) is str and re.fullmatch(r'[A-Za-z0-9+/_-]{1,126}={0,2}', node)
             and ('threadId' not in before or before['threadId'] == node)
             and immutable_stock_fields(wrapper) == immutable_stock_fields(before),
             'resolved stock finding differs from retained evidence or verified fix')
    need(expected.keys() <= seen, 'missing resolved stock finding')
    return opened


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

    stock_replay = False

    def retained(state, origin):
        nonlocal stock_replay
        attempts, runs, active = evidence._read_history(history, history_tip, binding)
        attempt = attempts.get(evidence._attempt(binding))
        run = runs.get(evidence._run(binding))
        prefix = history
        stock_replay = attempt is not None or run is not None
        if stock_replay:
            need(attempt is not None and attempt == run, 'conflicting stock attempt/run replay')
            for index, entry in enumerate(history):
                row = evidence.parse_json(entry, max_bytes=evidence.MAX_RECORD_BYTES)
                if row['evidence_sha256'] == attempt:
                    # Rebuild only the original projection context. Assess against the full retained chain.
                    prefix = history[:index]
                    _, _, active = evidence._read_history(prefix, row['previous'], binding)
                    break
        return stock_history(state, origin, binding=binding, producer=producer, summary=summary,
                             history=prefix, active=active, fixes=verified_resolutions)

    try:
        observation = {}
        if attempt_observation:
            # Only the protected settlement caller may select the V3 dialect, never the publication.
            evidence._time(now)
            observation['attempt_observation_at'] = now
        raw = project(binding=binding, scope=scope, producer=producer, summary=summary, reviews=reviews,
                      inline=inline, files=files, brief_text=brief_text, material=material, source=source,
                      requested=requested,
                      verified_resolutions=verified_resolutions, stock_history=retained,
                      prior_history=prior_threads(producer, history, history_tip, binding), **observation)
    except (ScopeError, evidence.Invalid, TypeError, KeyError, IndexError, AttributeError):
        raw = None
    def assess(observation):
        return evidence.evaluate(observation, expected=binding, inventory=inventory, policy=policy, history=history,
                                 history_tip=history_tip, now=now, verified_resolutions=verified_resolutions)

    result = assess(raw)
    if stock_replay and raw is None and result['outcome'] == 'incomplete':
        result.update(outcome='invalid', reason='conflicting stock attempt/run replay')
    try:
        projected = evidence.parse_json(raw) if raw is not None else None
    except evidence.Invalid:
        projected = None
    provisional = projected is not None and (
        projected['status'] == 'unknown' or projected['extensions']['publication']['final_observation_sha256'] is None)
    if provisional and not stock_replay:
        retained = assess(None)
        known = {row['finding_sha256'] for row in retained['open_blockers']}
        retained['provisional_blockers'] = [row for row in result['open_blockers'] if row['finding_sha256'] not in known]
        if retained['outcome'] == 'incomplete':
            retained['reason'] = 'terminal run or final publication collection is unverified'
        result = retained
    result['p3_history'] = result.pop('p3')
    return result

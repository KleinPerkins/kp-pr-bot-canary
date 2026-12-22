"""Normalize independently bound stock Factory publication without authorizing delivery."""
from collections import Counter
import re

import review_evidence as E
from native_review_diff import loci
from native_review_material import CLEAN_VERDICT, assess, brief, covers_changes, material_request
from native_review_scope import need, path


ACTION_SHA = '035954f0d86a72304d87a75a8625aa34699e1274'
SUMMARY = '<!-- droid-review-summary:v1 -->'
COMPLETION = re.compile(r'<!-- droid-review-completed:v1 head=([0-9a-f]{40}) run=[1-9][0-9]* attempt=1 -->')
INLINE_OWNER = '<!-- factory-pr-inline-comment: run-type=droid-review -->'
PRIORITY = {'P0': 'critical', 'P1': 'major', 'P2': 'material', 'P3': 'minor'}
OPEN = re.compile(r'\*\*(\d+) open findings?\*\*(?: · `P[0-3]: \d+`)*\Z')
PARENT_COUNT = r'\*\*Droid found ([1-9]\d*) issues?\*\* \(([1-9]\d* P[0-3](?:, [1-9]\d* P[0-3])*)\)'
LINK = re.compile(r'- \[([^\n]+)\]\((https://github\.com/[^)\n]+#discussion_r\d+)\)\Z')
BLOCKING_VERDICT = '### 🔴 Blocking issues found'
VERDICTS = {'### 🟡 Changes recommended', BLOCKING_VERDICT}
ESCAPE = re.compile(r'([\\`*_\[\]{}()|#!>~])')


def marker(line, kind):
    prefix = f'<!-- {kind} '
    need(line.startswith(prefix) and line.endswith(' -->')
         and line.count('<!--') == line.count('-->') == 1, 'invalid stock marker')
    obj = E.parse_json(line[len(prefix):-4].encode())
    need(type(obj) is dict, 'invalid stock marker object')
    return obj


def rendered(text):
    return ESCAPE.sub(r'\\\1', ' '.join(text.split()))


def body(row):
    value = row.get('body')
    need(type(value) is str and 0 < len(value.encode()) <= E.MAX_EVIDENCE_BYTES,
         'missing or invalid stock publication body')
    return value


def exact_actor(row, actor):
    user = row.get('user')
    return (type(user) is dict and type(user.get('id')) is int
            and user['id'] == actor and user.get('type') == 'Bot')


def index(rows):
    need(type(rows) in (tuple, list) and len(rows) <= 300
         and all(type(row) is dict and E._positive(row.get('id')) for row in rows)
         and len({row['id'] for row in rows}) == len(rows), 'bounded unique publication rows required')
    return {row['id']: row for row in rows}


def _finding(wrapped, inline, parent, sticky, h, trigger, actor, patches, begin, end, source_catalog):
    detail = wrapped['finding']
    need(detail.get('state') == wrapped.get('state') == 'open' and detail.get('id') == wrapped.get('id')
         and detail.get('severity') == wrapped.get('sev') and detail['severity'] in PRIORITY
         and detail.get('outside_diff') is False and detail.get('also_at') == []
         and ('optionalSuggestion' not in detail or type(detail['optionalSuggestion']) is bool),
         'ambiguous finding')
    row = inline[wrapped['thread']]
    parent = parent[row['pull_request_review_id']]
    prefix = trigger['url']
    name, side, line = path(row['path']), row['side'], row['line']
    url = f"{prefix}#discussion_r{row['id']}"
    part = patches.get(name, {}).get((side, line))
    parent_lines = [line for line in body(parent).splitlines() if line.strip()]
    declaration = (re.fullmatch(PARENT_COUNT + r' in `' + h[:7] + r'`\. \[Summary\]\('
                                + re.escape(sticky['html_url']) + r'\)', parent_lines[1])
                   if len(parent_lines) == 2 else None)
    need(part is not None and side in ('RIGHT', 'LEFT') and E._positive(line)
         and exact_actor(row, actor) and exact_actor(parent, actor)
         and row.get('pull_request_url') == trigger['api_url']
         and row.get('commit_id') == row.get('original_commit_id') == parent.get('commit_id') == h
         and parent.get('state') == 'COMMENTED'
         and parent.get('html_url') == f"{prefix}#pullrequestreview-{parent['id']}"
         and len(parent_lines) == 2 and parent_lines[0] == f'<!-- droid-review:v1 head={h} -->'
         and declaration is not None
         and begin <= E._time(row['created_at']) <= E._time(row['updated_at']) <= end
         and begin <= E._time(parent['submitted_at']) <= end
         and row['original_line'] == line == detail.get('line')
         and side == detail.get('side') and name == detail.get('path')
         and all(row.get(k) is None for k in ('start_line', 'start_side', 'original_start_line'))
         and detail.get('startLine') is None
         and wrapped['commentId'] == detail['threadId'] == row['id']
         and wrapped['url'] == detail['threadUrl'] == row['html_url'] == url,
         'finding does not belong to the exact current publication and changed locus')
    lines = [line for line in body(row).splitlines() if line.strip()]
    need(len(lines) == 4 and lines[-1] == INLINE_OWNER, 'unsupported stock inline layout')
    m = marker(lines[2], 'droid-finding:v1')
    need(m == {'id': detail['id'], 'sev': detail['severity'], 'cat': detail['category'],
               'head': h, 'title': detail['title']}
         and lines[0] == f"`{detail['severity']}` **{rendered(detail['title'])}**"
         and lines[1] == rendered(detail['body']), 'stock inline content disagrees with its structured finding')
    anchor = source_catalog['base' if side == 'LEFT' else 'head'].get(part)
    need(E._hex(anchor, 40), 'missing immutable finding blob')
    need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', detail['id']), 'unsupported stock finding ID')
    root = [*trigger['identity'], detail['id'], side, part, anchor, line,
            detail['category'], detail['title'], detail['body'], detail['why'], detail['verification']]
    finding = dict(id='native-' + E.digest(E.canonical(root))[:56], source_label=detail['severity'],
                   source_meaning=PRIORITY[detail['severity']], path=part, line=line,
                   title=detail['title'], source_ref=url,
                   combined_detail={field: detail[field] for field in ('body', 'why', 'verification')})
    E._finding(finding)
    return finding, parent['id'], declaration.groups()


def completed_passes(receipt, binding, job, begin, published):
    """Validate the protected projection of both original stock result files."""
    common = {'version', 'repository', 'pr', 'head_sha', 'base_ref', 'at', 'count'}
    try:
        need(type(receipt) is dict and receipt.keys() ==
             {'binding', 'action_sha', 'job_id', 'candidates', 'validator'}, 'missing stock pass results')
        E._binding(receipt['binding'])
        need(receipt['binding'] == binding and receipt['action_sha'] == ACTION_SHA
             and E._positive(job) and E._positive(receipt['job_id']) and receipt['job_id'] == job,
             'stock pass results belong to a different attempt')
        candidate, validator = receipt['candidates'], receipt['validator']
        for result, fields in ((candidate, common), (validator, common | {'skipped'})):
            need(type(result) is dict and result.keys() == fields
                 and type(result['version']) is int and result['version'] == 1
                 and result['repository'] == binding['repository']
                 and type(result['pr']) is int and result['pr'] == binding['pr']
                 and result['head_sha'] == binding['head_sha'] and result['base_ref'] == 'main'
                 and type(result['count']) is int and 0 <= result['count'] <= E.MAX_REPORT_ROWS,
                 'unsupported, incomplete or foreign stock result')
        need(candidate['count'] == validator['count'] and type(validator['skipped']) is int
             and validator['skipped'] == 0
             and begin <= E._time(candidate['at']) <= E._time(validator['at']) <= published,
             'stock results do not cover the complete ordered pair')
    except (ValueError, TypeError, KeyError):
        return None
    return {'job_id': receipt['job_id'], 'result_counts': [candidate['count'], validator['count']],
            'candidates_at': candidate['at'], 'validator_at': validator['at']}


def terminal_status(producer, binding, end):
    terminal = producer.get('terminal')
    if (type(terminal) is not dict or terminal.keys() != {'binding', 'completed_at', 'status', 'conclusion'}
            or terminal['status'] != 'completed'):
        return 'unknown'
    try:
        E._binding(terminal['binding'])
        if terminal['binding'] != binding or E._time(terminal['completed_at']) != end:
            return 'unknown'
    except E.Invalid:
        return 'unknown'
    conclusion = terminal['conclusion']
    if type(conclusion) is not str:
        return 'unknown'
    return {'success': 'completed', 'failure': 'failed', 'cancelled': 'cancelled',
            'timed_out': 'interrupted', 'skipped': 'skipped'}.get(conclusion, 'unknown')


def success_observation(terminal, binding, end, checked_at):
    fields = ('schema', 'receipt_observed_at', 'carrier_closed_at', 'attempt_success_observed_at', 'original_sha256')
    if (type(terminal) is not dict or terminal.keys() != {'binding', 'status', 'conclusion', *fields}
            or terminal['schema'] != 'canary-same-attempt-success-observation/v1'
            or terminal['binding'] != binding or terminal['status'] != 'completed' or terminal['conclusion'] != 'success'
            or binding['repository'] != 'KleinPerkins/kp-pr-bot-canary' or binding['repository_id'] != 1297059298
            or binding['workflow_ref'] != 'KleinPerkins/kp-pr-bot-canary/.github/workflows/native-review.yml@refs/heads/main'
            or not E._hex(terminal['original_sha256'], 64)):
        return None
    try:
        E._binding(terminal['binding'])
        if not (end <= E._time(terminal['receipt_observed_at']) <= E._time(terminal['carrier_closed_at'])
                <= E._time(terminal['attempt_success_observed_at']) <= E._time(checked_at)):
            return None
    except E.Invalid:
        return None
    return {key: terminal[key] for key in fields}


def sticky_origin(witness, binding, summary, actor, begin, posted, marker_end):
    need(type(witness) is dict and witness.keys() == {'binding', 'observed_before', 'previous', 'current'},
         'missing independently observed sticky selection')
    E._binding(witness['binding'])
    current = witness['current']
    need(witness['binding'] == binding and type(current) is list and len(current) == 1
         and type(current[0]) is dict and E._positive(current[0].get('id')) and current[0] == summary
         and exact_actor(current[0], actor)
         and type(witness['previous']) is list and len(witness['previous']) == 1,
         'sticky selection is ambiguous or is not bound to the exact attempt')
    prior = witness['previous'][0]
    need(type(prior) is dict and E._positive(prior.get('id')) and prior['id'] == summary['id']
         and exact_actor(prior, actor)
         and prior['issue_url'] == summary['issue_url'] and prior['html_url'] == summary['html_url']
         and E._time(prior['created_at']) == posted
         and posted <= E._time(prior['updated_at']) <= E._time(witness['observed_before']) < begin,
         'previous sticky identity or observation differs')
    original = body(prior)
    lines = [line for line in original.splitlines() if line.strip()]
    end = COMPLETION.fullmatch(lines[-1]) if len(lines) >= 4 else None
    need(end is not None and lines[0] == SUMMARY and lines[-1] != marker_end
         and sum(COMPLETION.fullmatch(line) is not None for line in lines) == 1,
         'previous sticky publication is not independently distinguishable')
    state = marker(lines[1], 'droid-review-state:v1')
    need(state.get('head') == end[1] and state.get('reviewed') == [end[1]] and E._hex(state.get('base'), 40),
         'previous sticky state disagrees with its completion')
    return {'body_sha256': E.digest(original.encode()), 'updated_at': prior['updated_at'],
            'observed_at': witness['observed_before']}


def thread_digests(rows):
    return {str(key): E.digest(E.canonical(row)) for key, row in rows.items()}


def publication_digest(summary, reviews, inline, files, threads, sticky_update):
    return E.digest(E.canonical([summary, reviews, inline, files, threads, sticky_update]))


def final_publication(producer, binding, summary, reviews, inline, files):
    receipt = producer.get('publication_final')
    if (type(receipt) is not dict or receipt.keys() != {'binding', 'status', 'observation_sha256'}
            or receipt['status'] != 'final' or not E._hex(receipt['observation_sha256'], 64)):
        return None
    try:
        E._binding(receipt['binding'])
        if receipt['binding'] == binding:
            actual = publication_digest(summary, reviews, inline, files, producer.get('threads'),
                                        producer.get('sticky_update'))
            if actual == receipt['observation_sha256']:
                return actual
    except (ValueError, TypeError, OverflowError, RecursionError):
        pass
    return None


def selected_threads(selection, binding, begin, parents, comments, prior_history):
    """Reconcile authenticated attempt selections with independently observed PR rows."""
    gap = 'Review threads are missing exact attempt attribution or conflict with independent history.'
    try:
        need(type(selection) is dict and selection.keys() == {'binding', 'reviews', 'inline', 'prior'},
             'missing exact thread selection')
        E._binding(selection['binding'])
        need(selection['binding'] == binding, 'thread selection belongs to another attempt')
        current = []
        for name in ('reviews', 'inline'):
            ids = selection[name]
            need(type(ids) is list and len(ids) <= 300 and all(E._positive(i) for i in ids)
                 and len(ids) == len(set(ids)), 'invalid current thread IDs')
            current.append(set(ids))
    except (ValueError, TypeError, KeyError):
        return {}, {}, [gap]

    gaps = []
    historical = [set(), set()]
    prior = selection['prior']
    if type(prior) is not list or len(prior) > 300:
        gaps.append(gap)
        prior = []
    keys = ('repository', 'repository_id', 'pr', 'pr_node_id', 'head_sha', 'provider', 'workflow_ref')
    runs, attempts = {E._run(binding)}, {E._attempt(binding)}
    for witness in prior:
        try:
            need(type(witness) is dict and witness.keys() == {'binding', 'completed_at', 'reviews', 'inline'},
                 'invalid historic thread selection')
            other, end = witness['binding'], E._time(witness['completed_at'])
            E._binding(other)
            run, attempt = E._run(other), E._attempt(other)
            need(all(other[k] == binding[k] for k in keys) and end < begin
                 and other['base_sha'] == other['workflow_sha'] and other['run_attempt'] == 1
                 and run not in runs and attempt not in attempts, 'history is not a distinct earlier attempt')
            before = index(witness['reviews']), index(witness['inline'])
            retained = prior_history.get(run, {})
            need(retained.get('binding') == other and E._time(retained.get('completed_at')) == end
                 and retained.get('threads') == {'reviews': thread_digests(before[0]),
                                                 'inline': thread_digests(before[1])},
                 'previous thread attribution does not match retained history')
            for i, (old, observed) in enumerate(zip(before, (parents, comments))):
                need(not old.keys() & (historical[i] | current[i]), 'competing historic thread attribution')
                need(all(observed.get(key) == row for key, row in old.items()), 'historic thread is unavailable or edited')
            need(all(E._time(row['submitted_at']) <= end for row in before[0].values())
                 and all(row['pull_request_review_id'] in before[0]
                         and E._time(row['created_at']) <= E._time(row['updated_at']) <= end
                         for row in before[1].values()), 'historical thread is not contained in its attempt')
        except (ValueError, TypeError, KeyError):
            gaps.append(gap)
        else:
            runs.add(run)
            attempts.add(attempt)
            for seen, old in zip(historical, before):
                seen.update(old)

    if any(chosen | old != observed.keys()
           for chosen, old, observed in zip(current, historical, (parents, comments))):
        gaps.append(gap)
    return ({key: parents[key] for key in current[0] & parents.keys()},
            {key: comments[key] for key in current[1] & comments.keys()}, gaps)


def project(*, binding, scope, producer, summary, reviews, inline, files, brief_text, material, source, requested,
            verified_resolutions=(), prior_history=None, attempt_observation_at=None, stock_history=None):
    """`producer`, `binding`, and `scope` must come from protected independent readers.

    `producer['terminal']` is the independently observed run outcome, not publication content.
    `producer['configured_scope_sha256']` comes from the protected assignment, not stock inputs.
    `producer['pass_completion']` comes from the original result files, selected in the exact
    stock job by a protected reader. A green job, fixture or intended settings cannot supply it.
    `producer['sticky_update']` binds unique authenticated before and current selections to this run.
    `producer['threads']` binds the current review and inline IDs, and immutable prior observations.
    `producer['publication_final']` attests that collection of the exact observed publication is final.
    `source(at, path)` supplies merge-base or head Git blob bytes decoded as text.
    No transport, authority claims, acknowledgment, or merge action happens here.
    """
    E._binding(binding)
    E._binding(producer['binding'])
    h, b = binding['head_sha'], binding['base_sha']
    repo, pr = binding['repository'], binding['pr']
    pr_url = f'https://github.com/{repo}/pull/{pr}'
    api = f'https://api.github.com/repos/{repo}'
    manifest = scope['paths']
    inventory = sorted(row['path'] for row in manifest)
    accepted_citations = material_request(material)
    need(type(brief_text) is str and 0 < len(brief_text.encode()) <= 32_768, 'bounded frozen PR brief required')
    configured = E.digest(E.canonical([brief_text, material, requested]))
    need((scope['head_sha'], scope['base_sha']) == (h, b)
         and E.digest(scope['trusted_instructions'].encode()) == binding['instructions_sha256']
         and E.digest(E.canonical(inventory)) == binding['inventory_sha256']
         and binding['provider'] == 'factory' and binding['workflow_sha'] == b
         and binding['run_attempt'] == 1 and E._positive(binding['run_id'])
         and producer['action_sha'] == ACTION_SHA
         and producer['binding'] == binding and producer['diff_sha256'] == scope['diff_sha256']
         and producer['merge_base_sha'] == scope['merge_base_sha']
         and producer.get('configured_scope_sha256') == configured
         and type(producer.get('publisher_id')) is int and producer['publisher_id'] > 0,
         'producer or scope is not bound to the exact protected assignment')
    actor = producer['publisher_id']
    marker_end = f"<!-- droid-review-completed:v1 head={h} run={binding['run_id']} attempt=1 -->"
    lines = [line for line in body(summary).splitlines() if line.strip()]
    begin, end = E._time(producer['started_at']), E._time(producer['completed_at'])
    posted, updated = E._time(summary['created_at']), E._time(summary['updated_at'])
    need(E._positive(summary.get('id')) and exact_actor(summary, actor)
         and summary['issue_url'] == f'{api}/issues/{pr}'
         and summary['html_url'] == f"{pr_url}#issuecomment-{summary['id']}"
         and posted <= updated and begin <= updated <= end and len(lines) >= 4
         and lines[0] == SUMMARY and lines[-1] == marker_end
         and sum(COMPLETION.fullmatch(line) is not None for line in lines) == 1,
         'summary is not the exact current producer publication')
    state = marker(lines[1], 'droid-review-state:v1')
    need(state.get('head') == h and state.get('base') == b
         and type(state.get('findings')) is list and len(state['findings']) <= E.MAX_REPORT_ROWS,
         'stock structured state is stale or malformed')
    origin = None
    if posted < begin:
        origin = sticky_origin(producer.get('sticky_update'), binding, summary, actor, begin, posted, marker_end)
    else:
        need('sticky_update' not in producer, 'new publication contradicts independently observed sticky selection')
    open_rows = state['findings']
    if state.get('reviewed') != [h] or (attempt_observation_at is not None and verified_resolutions):
        need(origin is not None and stock_history is not None, 'retained stock history is unverified')
        open_rows = stock_history(state, origin)
    inventory_set = set(inventory)
    need(len(files) == len(inventory_set) == len(inventory)
         and {row['filename'] for row in files} == inventory_set, 'publication file inventory differs')
    frozen = {row['path']: row for row in manifest}
    observation = None
    if attempt_observation_at is None:
        outcome = terminal_status(producer, binding, end)
    else:
        observation = success_observation(producer.get('terminal'), binding, end, attempt_observation_at)
        outcome = 'completed' if observation is not None else 'unknown'
    gaps = [] if outcome == 'completed' else ['Independent successful completion of this exact run is unverified.']
    passes = completed_passes(producer.get('pass_completion'), binding, producer.get('stock_job_id'), begin, updated)
    if passes is None:
        gaps.append('Both original stock pass results are not verified for this attempt.')
    unsettled = False
    patches = {}
    try:
        brief(brief_text, material)
    except ValueError:
        unsettled = True
        gaps.append('Frozen PR brief and selected criteria differ.')
    for row in files:
        item = frozen[row['filename']]
        try:
            need(row.get('status') == {'A': 'added', 'D': 'removed', 'M': 'modified', 'R': 'renamed'}[item['change']]
                 and row.get('previous_filename') == item['previous_path']
                 and row['sha'] == (item['new_blob'] or item['old_blob']), 'changed file differs')
            patches[item['path']] = loci(row, source, scope['patches'][item['path']])
        except (KeyError, TypeError, ValueError):
            unsettled = True
            gaps.append('A changed patch differs from the complete immutable source.')
    parents, comments = index(reviews), index(inline)
    parents = {key: row for key, row in parents.items() if row.get('commit_id') == h and exact_actor(row, actor)}
    comments = {key: row for key, row in comments.items() if row.get('commit_id') == h and exact_actor(row, actor)}
    parents, comments, thread_gaps = selected_threads(producer.get('threads'), binding, begin, parents, comments,
                                                      prior_history or {})
    unsettled |= bool(thread_gaps)
    gaps.extend(thread_gaps)
    findings, linked, parent_claims, parent_severity = [], set(), {}, {}
    finding_keys = set()
    trigger = {'url': pr_url, 'api_url': f'{api}/pulls/{pr}',
               'identity': (binding['repository_id'], pr, binding['pr_node_id'])}
    for wrapped in open_rows:
        try:
            found, parent_id, claim = _finding(wrapped, comments, parents, summary, h, trigger, actor, patches,
                                               begin, updated, scope['source_catalog'])
            finding_key = found['id']
            need(found['source_ref'] not in linked and finding_key not in finding_keys, 'duplicate inline finding')
        except (KeyError, TypeError, ValueError, IndexError, AttributeError):
            unsettled = True
            gaps.append('A structured finding lacks exact independent attribution or evidence.')
        else:
            findings.append(found)
            linked.add(found['source_ref'])
            finding_keys.add(finding_key)
            parent_claims[parent_id] = claim
            parent_severity.setdefault(parent_id, Counter())[found['source_label']] += 1
    for parent_id, levels in parent_severity.items():
        claimed_total, claimed_levels = parent_claims[parent_id]
        parts = claimed_levels.split(', ')
        if claimed_total != str(sum(levels.values())) or len(parts) != len(levels) or set(parts) != {
                f'{count} {level}' for level, count in levels.items()}:
            gaps.append('A parent review disagrees with its attributed inline finding count or severity.')
    visible = lines[2:-1]
    links = [(m[1], m[2]) for line in visible if (m := LINK.fullmatch(line))]
    counts = [line for line in visible if OPEN.fullmatch(line)]
    lead = f'No issues found in `{h[:7]}`.'
    clean = bool(len(visible) > 1 and visible[0] == CLEAN_VERDICT
                 and (visible[1] == lead or visible[1].startswith(lead + ' '))
                 and visible.count(CLEAN_VERDICT) == 1 and not any(line in VERDICTS for line in visible))
    if open_rows:
        severity = Counter(row['source_label'] for row in findings)
        if visible[:1] == [BLOCKING_VERDICT] and not any(severity[level] for level in ('P0', 'P1', 'P2')):
            gaps.append('The blocking summary has no attributable blocking finding.')
        count = len(findings)
        expected_count = f"**{count} open finding{'s' if count != 1 else ''}**" + ''.join(
            f' · `{level}: {severity[level]}`' for level in PRIORITY if severity[level])
        expected_links = {(rendered(row['title']), row['source_ref']) for row in findings}
        if (not visible or visible[0] not in VERDICTS or sum(line in VERDICTS for line in visible) != 1
                or any(line == CLEAN_VERDICT or line == lead or line.startswith(lead + ' ') for line in visible)
                or set(links) != expected_links or len(links) != len(expected_links) or counts != [expected_count]):
            gaps.append('Visible findings do not match the selected inline findings.')
    elif not clean or links or counts:
        gaps.append('Explicit current-head clean assessment is missing.')
    if set(parents) != set(parent_claims) or len(comments) != len(findings):
        unsettled = True
        gaps.append('Current publication contains unaccounted inline or parent reviews.')
    prose = [line for line in visible if line not in VERDICTS and not LINK.fullmatch(line)
             and not OPEN.fullmatch(line)]

    def material_source(at, name):
        nonlocal unsettled
        try:
            return source(at, name)
        except (ValueError, KeyError):
            unsettled = True
            raise

    material_gaps, notes = assess(accepted_citations, '\n'.join(prose), material_source,
                                  clean_lead=lead if clean and not open_rows else None)
    if not covers_changes(notes, manifest, patches):
        gaps.append('Published context lacks an exact changed locus or pure-rename destination citation, '
                    'or the change includes unsupported Git mode metadata.')
    finalized = None if unsettled else final_publication(producer, binding, summary, reviews, inline, files)
    if finalized is None:
        gaps.append('Independent final publication collection for this exact run is unverified.')
    gaps = list(dict.fromkeys(gaps + material_gaps))
    need(type(verified_resolutions) in (tuple, list) and len(verified_resolutions) <= E.MAX_REPORT_ROWS,
         'malformed verified resolution input')
    for fix in verified_resolutions:
        E._resolution(fix)
        need(fix['head_sha'] == h, 'verified resolution does not belong to the selected head')
    return E.canonical(dict(
        schema=E.SCHEMA, binding=binding, started_at=producer['started_at'], completed_at=producer['completed_at'],
        source_ref=summary['html_url'], status='partial' if gaps and outcome == 'completed' else outcome,
        coverage=dict(state='incomplete' if gaps else 'complete', limitations=gaps),
        requested=requested, observed=producer.get('observed', []), findings=findings,
        resolutions=[] if gaps else list(verified_resolutions),
        extensions={'publication': {'summary_id': summary['id'], 'body_sha256': E.digest(body(summary).encode()),
                                    'created_at': summary['created_at'], 'updated_at': summary['updated_at'],
                                    'final_observation_sha256': finalized,
                                    'diff_sha256': scope['diff_sha256'], 'configured_scope_sha256': configured,
                                    'threads': {
                                        'reviews': thread_digests({i: parents[i] for i in parent_claims}),
                                        'inline': thread_digests({i: r for i, r in comments.items()
                                                                  if r.get('html_url') in linked}),
                                    },
                                    'assessment': notes, **({'pass_completion': passes} if passes is not None else {}),
                                    **({'sticky_origin': origin} if origin else {}),
                                    **({'same_attempt_success_observation': observation}
                                       if observation is not None else {})}},
    ))

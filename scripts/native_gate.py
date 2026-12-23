"""Bind stock Factory reviews of the assigned trial PR to the existing signed history.

guard and capture run in the protected native workflow. sign runs on the signer host.
The reviewer App calls app_gate.
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import protected_native_signing as bridge
import review_contract as contract
sys.path.pop(0)

REPOSITORY = 'KleinPerkins/kp-pr-bot-canary'
REPOSITORY_ID = 1297059298
OWNER_ID = 49759187
PREFIX = '/repos/' + REPOSITORY
POLICY_PATH = '.github/review-enrollments.json'
WORKFLOW = '.github/workflows/native-review.yml'
INSTRUCTIONS = '.github/native-review.md'
COMMAND = '@droid review --full'
ACTION_SHA = '035954f0d86a72304d87a75a8625aa34699e1274'
GUARD_JOB = 'Canary original dispatch guard'
STOCK_JOB = 'Factory publish'
PUBLISH_STEP = 'Publish from the exact stock action'
DISPATCH_TITLE = 'canary-native-dispatch'
CAPTURE_TITLE = 'canary-native-publication'
PIECE = 2000
# The only fix that clears a blocker on timer.py. Factory's own "resolved" mark is not trusted.
TIMER = {'timer.py': b'# The documented timeout is five seconds.\nlimit = 5\n',
         'test_timer.py': b'assert configured_limit() == 5\n'}
SUMMARY = '<!-- droid-review-summary:v1 -->'
COMPLETION = re.compile(r'<!-- droid-review-completed:v1 head=([0-9a-f]{40}) run=([1-9][0-9]*) attempt=1 -->')
INLINE_OWNER = '<!-- factory-pr-inline-comment: run-type=droid-review -->'
CLEAN = '### 🟢 Looks good to merge'
ADVISORY = '### 🟡 Changes recommended'
VERDICTS = (ADVISORY, '### 🔴 Blocking issues found')
INSTALLED = ('native_gate.py', 'protected_native_signing.py', 'review_contract.py', 'reviewer_app.py',
             'review_broker.py', 'review_runner.py', 'create_review_pr.py', 'local_review.py')


def require(condition, message):
    contract.require(condition, message)


def positive(value):
    return type(value) is int and value > 0


def fingerprint(value):
    return contract.digest(contract.canonical(value))


def pages(read, path, key=None):
    rows = []
    for page in range(1, 11):
        value = read(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        batch = value[key] if key else value
        require(isinstance(batch, list), 'invalid GitHub list')
        rows += batch
        if len(batch) < 100:
            return rows
    raise contract.Invalid('GitHub list exceeds bound')


def blob(read, path, ref):
    value = read(f'/contents/{path}?ref={ref}')
    require(value.get('type') == 'file' and value.get('encoding') == 'base64', 'source file unavailable')
    return base64.b64decode(value['content'])


def emit_notice(title, value):
    encoded = base64.urlsafe_b64encode(contract.canonical(value)).decode()
    pieces = [encoded[i:i + PIECE] for i in range(0, len(encoded), PIECE)]
    require(len(pieces) <= 10, 'observation exceeds the notice budget')
    for index, piece in enumerate(pieces, 1):
        print(f'::notice title={title}::{index}/{len(pieces)} {piece}')


def read_notice(read, job, title):
    check = job['check_run_url'].rsplit('/', 1)[-1]
    require(check.isdecimal(), 'invalid job check')
    pieces, total = {}, set()
    for row in pages(read, f'/check-runs/{check}/annotations'):
        if row.get('title') != title:
            continue
        match = re.fullmatch(r'([1-9][0-9]?)/([1-9][0-9]?) ([A-Za-z0-9_=-]+)', row.get('message') or '')
        require(match is not None and int(match[1]) not in pieces, f'invalid or repeated {title} notice')
        pieces[int(match[1])] = match[3]
        total.add(int(match[2]))
    require(len(total) == 1 and sorted(pieces) == list(range(1, total.pop() + 1)), f'exactly one {title} notice required')
    return contract.parse(base64.urlsafe_b64decode(''.join(pieces[i] for i in sorted(pieces))))


def workflow_id(read):
    value = read('/actions/workflows/native-review.yml')
    require(value.get('path') == WORKFLOW and value.get('state') == 'active' and positive(value.get('id')),
            'native workflow identity differs')
    return value['id']


def review_runs(read, number):
    """Owner runs for this PR whose jobs were not all skipped."""
    title = f'Native observation PR {number} comment '
    rows = pages(read, f'/actions/workflows/{workflow_id(read)}/runs?event=issue_comment', 'workflow_runs')
    return [run for run in rows if str(run.get('display_title', '')).startswith(title)
            and (run.get('actor') or {}).get('id') == OWNER_ID and run.get('conclusion') != 'skipped']


def run_jobs(read, run_id):
    rows = pages(read, f'/actions/runs/{run_id}/attempts/1/jobs', 'jobs')
    jobs = {}
    for name in (GUARD_JOB, STOCK_JOB):
        # A run cancelled while queued has no jobs.
        matching = [job for job in rows if job.get('name') == name]
        require(len(matching) <= 1 and all(job.get('run_id') == run_id for job in matching), 'native run jobs differ')
        jobs[name] = matching[0] if matching else {}
    return jobs


def publish_step(job):
    matching = [step for step in job.get('steps') or [] if step.get('name') == PUBLISH_STEP]
    require(len(matching) <= 1, 'ambiguous Factory publish step')
    return matching[0] if matching and matching[0].get('conclusion') != 'skipped' else None


def trial_policy(policy):
    trial = policy.get('native_trial')
    require(isinstance(trial, dict) and set(trial) == {'head_ref', 'publisher_id'}
            and contract.matching(trial['head_ref'], r'refs/heads/[A-Za-z0-9_./-]+')
            and trial['head_ref'] != 'refs/heads/main' and positive(trial['publisher_id']),
            'no valid native trial assignment')
    return trial


def trial_files(read, number):
    files = pages(read, f'/pulls/{number}/files')
    require([(row['filename'], row['status']) for row in files] == [('timer.py', 'modified')],
            'the trial PR may change only timer.py')
    return files


def dispatch(read, current, raw_policy, run_id, command_id):
    """Re-derive the protected dispatch binding for one native run from GitHub."""
    current = contract.validate_tuple(dict(current))
    require(contract.digest(raw_policy) == current['policy_sha256'], 'protected policy bytes changed')
    trial = trial_policy(contract.parse(raw_policy))
    number = current['pr']
    pr = read(f'/pulls/{number}')
    require(pr.get('state') == 'open' and pr.get('number') == number and pr.get('node_id') == current['pr_node_id']
            and pr['user']['id'] == OWNER_ID
            and pr['head']['repo']['id'] == pr['base']['repo']['id'] == REPOSITORY_ID
            and 'refs/heads/' + pr['head']['ref'] == trial['head_ref'] and pr['head']['sha'] == current['head_sha']
            and pr['base']['ref'] == 'main' and pr['base']['sha'] == current['base_sha'],
            'PR is not the assigned trial PR at this head and base')
    require(read('/git/ref/heads/main')['object']['sha'] == current['base_sha'], 'main moved')
    files = trial_files(read, number)
    workflow = workflow_id(read)
    run = read(f'/actions/runs/{run_id}')
    require(run.get('id') == run_id and run.get('workflow_id') == workflow
            and str(run.get('path', '')).split('@')[0] == WORKFLOW and run.get('event') == 'issue_comment'
            and run.get('run_attempt') == 1 and run.get('head_sha') == current['base_sha']
            and run['actor']['id'] == run['triggering_actor']['id'] == OWNER_ID
            and run.get('display_title') == f'Native observation PR {number} comment {command_id}',
            'not the first protected owner dispatch')
    comment = read(f'/issues/comments/{command_id}')
    require(comment['user']['id'] == OWNER_ID and comment['body'] == COMMAND
            and comment['created_at'] == comment['updated_at']
            and comment['issue_url'].endswith(f'/issues/{number}'), 'review command differs')
    instructions = contract.digest(blob(read, INSTRUCTIONS, current['base_sha']))
    return {
        'assignment_id': fingerprint([REPOSITORY_ID, number, current['head_sha'], run_id]),
        'tuple': current, 'author_id': pr['user']['id'], 'head_repository_id': REPOSITORY_ID,
        'head_ref': trial['head_ref'], 'base_ref': 'refs/heads/main',
        'scope_sha256': fingerprint([[row['filename'], row['status'], row['sha']] for row in files]),
        'native_policy_sha256': fingerprint({'trial': trial, 'action': ACTION_SHA, 'instructions': instructions}),
        'rubric_sha256': bridge.RUBRIC_HASH, 'event': 'issue_comment', 'workflow_id': workflow,
        'workflow_ref': f'{REPOSITORY}/{WORKFLOW}@refs/heads/main', 'workflow_sha': current['base_sha'],
        'command_id': command_id, 'publisher_id': trial['publisher_id'], 'publisher_type': 'Bot',
        'reserved_at': run['created_at'],
        'expires_at': (contract.timestamp(run['created_at']) + timedelta(hours=24)).isoformat(),
    }


def lines(text):
    return [line for line in text.splitlines() if line.strip()]


def marker(line, kind):
    prefix = f'<!-- {kind} '
    require(line.startswith(prefix) and line.endswith(' -->'), 'invalid Factory marker')
    value = contract.parse(line[len(prefix):-4])
    require(isinstance(value, dict), 'invalid Factory marker')
    return value


def by(row, publisher):
    user = row.get('user') or {}
    return user.get('id') == publisher and user.get('type') == 'Bot'


def publication(read, current, run_id, publisher):
    """The stable fields of what Factory published for this head and run."""
    number, head = current['pr'], current['head_sha']
    summaries = [row for row in pages(read, f'/issues/{number}/comments')
                 if by(row, publisher) and lines(row.get('body') or '')[:1] == [SUMMARY]]
    require(len(summaries) == 1, 'exactly one Factory sticky summary required')
    text = lines(summaries[0]['body'])
    require(text[-1] == f'<!-- droid-review-completed:v1 head={head} run={run_id} attempt=1 -->'
            and len(COMPLETION.findall(summaries[0]['body'])) == 1,
            'Factory summary is not from this run and head')

    def pick(row, keys):
        return dict({key: row.get(key) for key in keys}, user={'id': row['user']['id'], 'type': row['user']['type']})

    reviews = [pick(row, ('id', 'commit_id', 'state', 'body', 'submitted_at'))
               for row in pages(read, f'/pulls/{number}/reviews') if by(row, publisher) and row.get('commit_id') == head]
    # Inline comments from earlier heads stay: a finding that persists keeps its original comment.
    inline = [pick(row, ('id', 'original_commit_id', 'path', 'original_line', 'side', 'body',
                         'pull_request_review_id', 'in_reply_to_id', 'created_at'))
              for row in pages(read, f'/pulls/{number}/comments') if by(row, publisher)]
    return {'summary': pick(summaries[0], ('id', 'body', 'created_at', 'updated_at')),
            'reviews': sorted(reviews, key=lambda row: row['id']), 'inline': sorted(inline, key=lambda row: row['id'])}


def report_finding(detail, anchored_line):
    def text(value, fallback=None):
        value = value if isinstance(value, str) and value.strip() else fallback
        require(isinstance(value, str) and value.strip(), 'Factory finding text is missing')
        return value.replace('\r', '')[:1600]

    # Factory may leave these two empty, and leaves no line on a finding outside the diff.
    why = text(detail.get('why'), detail.get('body'))
    check = text(detail.get('verification'), 'Fix the defect this finding describes and confirm it directly.')
    require(isinstance(detail['title'], str), 'Factory finding title is missing')
    line = detail.get('line') or anchored_line or 1
    return {'id': 'native-' + fingerprint([detail['path'], detail['id']])[:40], 'severity': detail['severity'],
            'path': detail['path'], 'line': line, 'title': ' '.join(detail['title'].split())[:140],
            'trigger': why, 'observed': text(detail['body']), 'expected': check, 'consequence': why,
            'acceptance': check}


def parse_publication(value, current):
    """Open findings, refusing anything that is not an explicit, fully accounted result."""
    head = current['head_sha']
    text = lines(value['summary']['body'])
    require(len(text) >= 4 and text[0] == SUMMARY, 'unsupported Factory summary')
    state = marker(text[1], 'droid-review-state:v1')
    # Factory records the merge base of a full review, or the base tip when it cannot compute one.
    require(state.get('head') == head and state.get('base') in (current['merge_base_sha'], current['base_sha'])
            and isinstance(state.get('findings'), list), 'Factory state belongs to another revision')
    inline = {row['id']: row for row in value['inline'] if row.get('in_reply_to_id') is None}
    findings, used = [], set()
    for row in state['findings']:
        # An earlier blocker stays in the signed history until the direct check clears it.
        if row.get('state') in ('resolved', 'dismissed'):
            continue
        require(row.get('state') == 'open', 'unsupported Factory finding state')
        detail = row['finding']
        require(detail['id'] == row['id'] and detail['severity'] == row['sev']
                and detail['severity'] in ('P0', 'P1', 'P2', 'P3'), 'ambiguous Factory finding')
        anchor = inline.get(row.get('commentId'))
        if anchor is None and detail.get('outside_diff') is True:
            findings.append(report_finding(detail, None))
            continue
        require(anchor is not None and anchor['path'] == detail['path'], 'open Factory finding has no inline comment')
        body = lines(anchor['body'])
        marks = [marker(line, 'droid-finding:v1') for line in body if line.startswith('<!-- droid-finding:v1 ')]
        require(len(marks) == 1 and marks[0].get('id') == detail['id'] and marks[0].get('sev') == detail['severity']
                and marks[0].get('head') == anchor['original_commit_id'] and body[-1] == INLINE_OWNER
                and (anchor['original_commit_id'] != head or anchor['original_line'] == detail.get('line')),
                'Factory inline comment disagrees with its finding')
        used.add(anchor['id'])
        findings.append(report_finding(detail, anchor['original_line']))
    require({key for key, row in inline.items() if row['original_commit_id'] == head} <= used,
            'unaccounted Factory inline comment')
    verdict = text[2]
    require([line for line in text if line == CLEAN or line in VERDICTS] == [verdict], 'Factory verdict is unclear')
    if contract.blockers({'findings': findings}):
        require(verdict in VERDICTS, 'Factory verdict contradicts its findings')
    elif findings:
        require(verdict == ADVISORY, 'Factory verdict contradicts its findings')
    else:
        lead = f'No issues found in `{head[:7]}`.'
        require(verdict == CLEAN and (text[3] == lead or text[3].startswith(lead + ' ')),
                'no explicit clean assessment for this head')
    return findings


def check_passes(passes, current, started, closed):
    candidate, validator = passes['candidates'], passes['validator']
    for row in (candidate, validator):
        require((row['repository'], row['pr'], row['head_sha'], row['base_ref'])
                == (REPOSITORY, current['pr'], current['head_sha'], 'main'), 'review pass belongs to another revision')
    require(validator['skipped'] == 0 and type(candidate['count']) is int and candidate['count'] == validator['count']
            and contract.timestamp(started) <= contract.timestamp(candidate['at'])
            <= contract.timestamp(validator['at']) <= contract.timestamp(closed) + timedelta(seconds=1),
            'both review passes are not complete inside the publish job')


def direct_check(read, current):
    trial_files(read, current['pr'])
    return all(blob(read, path, current['head_sha']) == expected for path, expected in TIMER.items())


def signed_history(read, policy, number):
    keys = contract.review_keys(policy)
    contract.verify_review_ref_guard(read, policy)
    rows = contract.signed_records(read, number)
    records = [contract.decode_record(row['body'], keys, row['id']) for row in rows]
    return rows, records, keys


def readback(read, raw_policy, keep=None, *, clock=lambda: datetime.now(timezone.utc)):
    """The independent readback that protected_native_signing requires."""
    def verified(current, prefix):
        policy = contract.parse(raw_policy)
        trial = trial_policy(policy)
        number, head = current['pr'], current['head_sha']
        rows = contract.signed_records(read, number)
        history = next((rows[:k] for k in range(len(rows) + 1) if fingerprint(rows[:k]) == prefix), None)
        require(history is not None, 'signed history changed during readback')
        matches = []
        for run in review_runs(read, number):
            require(run.get('status') == 'completed', 'a native review run is still in progress')
            jobs = run_jobs(read, run['id'])
            step = publish_step(jobs[STOCK_JOB])
            if step is None:
                continue
            assignment = read_notice(read, jobs[GUARD_JOB], DISPATCH_TITLE)
            if assignment['tuple']['head_sha'] == head:
                matches.append((run, jobs, step, assignment))
        require(len(matches) == 1, 'exactly one native review run must exist for this head')
        run, jobs, step, assignment = matches[0]
        stock = jobs[STOCK_JOB]
        require(run.get('run_attempt') == 1 and run.get('conclusion') == 'success'
                and jobs[GUARD_JOB].get('conclusion') == stock.get('conclusion') == step.get('conclusion') == 'success',
                'the native run did not succeed on its first attempt')
        observed = dispatch(read, current, raw_policy, run['id'], assignment['command_id'])
        captured = read_notice(read, stock, CAPTURE_TITLE)
        require(set(captured) == {'run_id', 'job_id', 'head_sha', 'base_sha', 'publication_sha256', 'passes'}
                and (captured['run_id'], captured['job_id'], captured['head_sha'], captured['base_sha'])
                == (run['id'], stock['id'], head, current['base_sha']), 'capture belongs to another run')
        check_passes(captured['passes'], current, step['started_at'], stock['completed_at'])
        published = publication(read, current, run['id'], trial['publisher_id'])
        require(fingerprint(published) == captured['publication_sha256'],
                'the Factory publication changed since the run')
        findings = parse_publication(published, current)
        resolutions = []
        if history:
            keys = contract.review_keys(policy)
            older = contract.published_records(history, clock(), None, keys)
            _, carried = contract.choose_record(history, older[-1][1]['tuple'], clock(), None,
                                                passing=False, historical=True, keys=keys)
            if carried and direct_check(read, current):
                present = {finding['id'] for finding in findings}
                resolutions = [
                    {'id': row['id'], 'evidence': f'Direct check of {head}: timer.py sets limit = 5, '
                                                  'test_timer.py is unchanged and no other file changed.'}
                    for row in carried
                    if row['path'] == 'timer.py' and row['reviewed_head'] != head and row['id'] not in present]
        report = {'coverage': 'complete', 'findings': findings, 'resolutions': resolutions,
                  'summary': f'Factory review run {run["id"]} of {head}: {len(findings)} open finding(s).'}
        value = {'run_id': run['id'], 'run_attempt': 1, 'job_id': stock['id'],
                 'publication_id': published['summary']['id'], 'publication_sha256': captured['publication_sha256'],
                 'evidence_sha256': fingerprint(captured), 'started_at': step['started_at'],
                 'published_at': published['summary']['updated_at'], 'completed_at': stock['completed_at'],
                 'explicit_clean': not contract.blockers(report), 'report': report}
        if keep is not None:
            keep[:] = [assignment, value, published]
        return assignment, observed, value
    return verified


# The retained copies sit beside the review history, under the same tag rule, outside its namespace.
def archive_name(number, sequence):
    return f'{contract.tag_prefix(number)[:-1]}-publication/{sequence}'


def archives(read, number):
    prefix = f'{contract.tag_prefix(number)[:-1]}-publication/'
    result = {}
    for ref in read('/git/matching-refs/tags/' + prefix):
        name = ref['ref'].removeprefix('refs/tags/')
        require(contract.matching(name, re.escape(prefix) + r'[1-9][0-9]?') and ref['object']['type'] == 'tag',
                'invalid retained publication ref')
        annotation = read('/git/tags/' + ref['object']['sha'])
        require(annotation['tag'] == name, 'retained publication identity differs')
        result[int(name[len(prefix):])] = annotation['message']
    return result


def verify_archives(read, number, rows, records):
    """Every signed round must still have the publication its signature was made from."""
    retained = archives(read, number)
    for index, record in enumerate(records):
        require(index + 1 in retained, 'an original Factory publication is not retained')
        value = contract.parse(retained[index + 1])
        require(set(value) == {'schema', 'sequence', 'assignment', 'value', 'publication'}
                and value['sequence'] == index + 1
                and fingerprint(value['publication']) == value['value']['publication_sha256']
                and fingerprint(['protected-native-signing/v1', value['assignment'], value['value'],
                                 fingerprint(rows[:index])]) == record['capture_sha256'],
                'a retained Factory publication differs from its signed record')


def app_gate(current, raw_policy, pr, receipt, read, now):
    """Extra admission for the trial PR. Other PRs are unaffected."""
    policy = contract.parse(raw_policy)
    trial = trial_policy(policy)
    rows = contract.signed_records(read, current['pr'])
    routes = [contract.decode_record(row['body'])['route'] for row in rows]
    if 'refs/heads/' + str(pr['head'].get('ref')) != trial['head_ref'] and bridge.ROUTE not in routes:
        return
    rows, records, _ = signed_history(read, policy, current['pr'])
    require(all(record['route'] == bridge.ROUTE for record in records),
            'the trial PR accepts only Factory-native review records')
    verify_archives(read, current['pr'], rows, records)
    require(direct_check(read, current), 'the direct timer check fails on this head')
    bridge.require_current_app_receipt(current, raw_policy, receipt, read,
                                       readback(read, raw_policy, clock=lambda: now), clock=lambda: now)


def review_tuple(pr, base, raw_policy, git_tuple):
    head = pr['head']['sha']
    merge_base, diff = git_tuple(head, base)
    return contract.validate_tuple({
        'repository': REPOSITORY, 'repository_id': REPOSITORY_ID, 'pr': pr['number'], 'pr_node_id': pr['node_id'],
        'head_sha': head, 'base_sha': base, 'merge_base_sha': merge_base, 'diff_sha256': diff,
        'policy_sha256': contract.digest(raw_policy)})


def guard(env, read, git_tuple):
    """Refuse a review request before Factory runs, and record what it is bound to."""
    require(env.get('GITHUB_EVENT_NAME') == 'issue_comment' and env.get('GITHUB_RUN_ATTEMPT') == '1'
            and env.get('GITHUB_REPOSITORY') == REPOSITORY, 'not a first owner dispatch')
    event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())
    number, command_id, run_id = event['issue']['number'], event['comment']['id'], int(env['GITHUB_RUN_ID'])
    base = read('/git/ref/heads/main')['object']['sha']
    require(env.get('GITHUB_WORKFLOW_SHA') == base, 'the workflow is not current main')
    raw_policy = blob(read, POLICY_PATH, base)
    policy = contract.parse(raw_policy)
    pr = read(f'/pulls/{number}')
    require(pr.get('draft') is True, 'the trial PR must be a draft while it is reviewed')
    current = review_tuple(pr, base, raw_policy, git_tuple)
    assignment = dispatch(read, current, raw_policy, run_id, command_id)
    rows, records, _ = signed_history(read, policy, number)
    require(all(record['route'] == bridge.ROUTE for record in records),
            'the trial PR accepts only Factory-native review records')
    require(all(record['tuple']['head_sha'] != current['head_sha'] for record in records),
            'this head already has a signed review')
    for run in review_runs(read, number):
        if run['id'] == run_id:
            continue
        jobs = run_jobs(read, run['id'])
        if publish_step(jobs[STOCK_JOB]) is not None:
            earlier = read_notice(read, jobs[GUARD_JOB], DISPATCH_TITLE)
            require(earlier['tuple']['head_sha'] != current['head_sha'], 'this head already had a review run')
    # Factory edits its one summary in place, so an unsigned round would be lost by the next one.
    signed = {record['id'] for record in records}
    workflow = assignment['workflow_id']
    for comment in pages(read, f'/issues/{number}/comments'):
        if by(comment, assignment['publisher_id']):
            for _, earlier_run in COMPLETION.findall(comment.get('body') or ''):
                require(fingerprint([REPOSITORY_ID, workflow, int(earlier_run)])[:32] in signed,
                        'sign the previous Factory review before requesting another')
    emit_notice(DISPATCH_TITLE, assignment)


def capture(env, read, observe, *, sleep=time.sleep):
    """In the publish job, retain the digest of what Factory just published and both pass results."""
    require(env.get('GITHUB_RUN_ATTEMPT') == '1', 'not a first attempt')
    run_id = int(env['GITHUB_RUN_ID'])
    for _ in range(6):
        jobs = run_jobs(read, run_id)
        step = publish_step(jobs[STOCK_JOB])
        if step is not None and step.get('status') == 'completed':
            break
        sleep(5)
    require(step is not None and step.get('conclusion') == 'success', 'the Factory publish step did not succeed')
    assignment = read_notice(read, jobs[GUARD_JOB], DISPATCH_TITLE)
    current = assignment['tuple']
    # Step times are truncated to the second, the result files are not.
    started, closed = (contract.timestamp(step[key]).astimezone(timezone.utc)
                       for key in ('started_at', 'completed_at'))
    passes = observe(Path(env['RUNNER_TEMP']) / 'canary-stock-results', current, started.isoformat(),
                     (closed + timedelta(seconds=1)).isoformat())
    require(read(f"/pulls/{current['pr']}")['head']['sha'] == current['head_sha'], 'the PR head changed during review')
    published = publication(read, current, run_id, assignment['publisher_id'])
    findings = parse_publication(published, current)
    emit_notice(CAPTURE_TITLE, {'run_id': run_id, 'job_id': jobs[STOCK_JOB]['id'], 'head_sha': current['head_sha'],
                                'base_sha': current['base_sha'], 'publication_sha256': fingerprint(published),
                                'passes': passes})
    print(f'Factory published {len(findings)} open finding(s) for {current["head_sha"]}.')


def sign(number, *, read, writer, git_tuple, signer, publish_signed, root=ROOT):
    """Sign the latest Factory round. writer.call(method, path, payload) reaches GitHub as the tag writer."""
    base = read('/git/ref/heads/main')['object']['sha']
    for name in INSTALLED:
        require(blob(read, 'scripts/' + name, base) == (root / name).read_bytes(),
                f'installed {name} differs from protected main')
    raw_policy = blob(read, POLICY_PATH, base)
    policy = contract.parse(raw_policy)
    require(policy.get('portable_review_tag_writer') == writer.app_id,
            'this App is not the protected review tag writer')
    require(signer[0] in (contract.review_keys(policy) or {}), 'signing key is not enrolled on protected main')
    pr = read(f'/pulls/{number}')
    require(pr.get('state') == 'open' and pr['base']['ref'] == 'main' and pr['base']['sha'] == base,
            'PR is closed or behind main')
    current = review_tuple(pr, base, raw_policy, git_tuple)
    keep, published = [], []

    def publish(sequence, head, body):
        assignment, value, factory = keep
        name = archive_name(number, sequence)
        message = contract.canonical({'schema': 'canary-native-publication/v1', 'sequence': sequence,
                                      'assignment': assignment, 'value': value, 'publication': factory}).decode()
        existing = archives(read, number).get(sequence)
        if existing is None:
            prefix = writer.prefix
            annotation = writer.call('POST', prefix + '/git/tags',
                                     {'tag': name, 'message': message, 'object': head, 'type': 'commit'})
            require(annotation.get('tag') == name, 'retained publication creation is unconfirmed')
            writer.call('POST', prefix + '/git/refs', {'ref': 'refs/tags/' + name, 'sha': annotation['sha']})
        require(archives(read, number).get(sequence) == message,
                'a different publication is already retained for this round')
        publish_signed(writer, writer.prefix, number, sequence, head, body)
        published.append(sequence)

    record = bridge.append(current, raw_policy, read, readback(read, raw_policy, keep),
                           lambda record, sequence: contract.sign_record(record, *signer, sequence), publish)
    return {'status': 'signed', 'sequence': published[0], 'head_sha': current['head_sha'],
            'verdict': contract.verdict(record['report']), 'findings': len(record['report']['findings']),
            'resolved': len(record['report']['resolutions']), 'capture_sha256': record['capture_sha256']}


def signer_clients(args):
    """GitHub access for the host command: Actions reads are anonymous, the rest use the writer App."""
    sys.path.insert(0, str(ROOT))
    import review_broker
    import reviewer_app
    sys.path.pop(0)

    class Writer(review_broker.Installation):
        def call(self, method, path, payload=None):
            if method != 'GET' and isinstance(payload, dict):
                name = payload.get('tag') or str(payload.get('ref', '')).removeprefix('refs/tags/')
                if contract.matching(name, r'dev-review/[1-9][0-9]{0,8}-publication/[1-9][0-9]?'):
                    require(method == 'POST' and path in (self.prefix + '/git/tags', self.prefix + '/git/refs'),
                            'write is outside publication retention')
                    return self.request(method, path, self.installation_token(), payload)
            return super().call(method, path, payload)

    writer = Writer(REPOSITORY, args.app_id, args.installation_id, args.app_key)
    cache = {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), review_broker.runner.NoRedirect())

    def anonymous(path):
        # The writer App has no actions or checks permission; these reads are public.
        # Finished first-attempt jobs and their annotations do not change, which keeps within the rate limit.
        fixed = path.startswith('/check-runs/') or '/attempts/1/jobs' in path
        if path in cache:
            return cache[path]
        request = urllib.request.Request('https://api.github.com' + PREFIX + path, headers={
            'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'})
        with opener.open(request, timeout=30) as response:
            raw = response.read(8_000_001)
        require(len(raw) <= 8_000_000, 'GitHub response exceeds bound')
        value = contract.parse(raw)
        if fixed:
            cache[path] = value
        return value

    def read(path):
        if path.startswith(('/actions/', '/check-runs/')):
            return anonymous(path)
        return writer.call('GET', PREFIX + path)

    def git_tuple(head, base):
        return reviewer_app.git_tuple(head, base, writer.installation_token())

    return read, writer, git_tuple, review_broker.runner.publish_signed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    modes.add_parser('guard')
    modes.add_parser('capture')
    host = modes.add_parser('sign')
    host.add_argument('--pr', type=int, required=True)
    host.add_argument('--key-id', required=True)
    host.add_argument('--key', type=Path, required=True)
    host.add_argument('--app-id', type=int, required=True)
    host.add_argument('--installation-id', type=int, required=True)
    host.add_argument('--app-key', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.mode == 'sign':
        require(os.getuid() != 0, 'run the signer as its service user, not root')
        read, writer, git_tuple, publish_signed = signer_clients(args)
        result = sign(args.pr, read=read, writer=writer, git_tuple=git_tuple,
                      signer=(args.key_id, args.key), publish_signed=publish_signed)
        print(json.dumps(result, sort_keys=True))
        return
    sys.path.insert(0, str(ROOT))
    import reviewer_app
    token = os.environ.get('CI_READ_TOKEN')
    api = reviewer_app.API(token)

    def read(path):
        return api.request(PREFIX + path)

    if args.mode == 'guard':
        guard(os.environ, read, lambda head, base: reviewer_app.git_tuple(head, base, token))
    else:
        from native_stock_results import observe
        capture(os.environ, read, observe)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RuntimeError,
            subprocess.SubprocessError) as error:
        # Errors carry control reasons, never payloads or credentials.
        print(json.dumps({'status': 'rejected', 'reason': str(error)[:300]}))
        raise SystemExit(1)

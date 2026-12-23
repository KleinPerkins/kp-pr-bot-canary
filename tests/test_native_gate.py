"""One offline blocked-then-clean trial round through the production code.

GitHub is an in-memory double. Signing and verification use a throwaway SSH key.
"""
import base64
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import native_gate as gate
import native_stock_results
import review_contract as contract
import reviewer_app
sys.path.pop(0)

PREFIX = '/repos/' + gate.REPOSITORY
BOT = {'id': 138933559, 'type': 'Bot'}
OWNER = {'id': gate.OWNER_ID, 'type': 'User'}
BASE, BLOCKED, FIXED, MERGE = 'b' * 40, '1' * 40, '2' * 40, 'e' * 40
NUMBER = 1
TITLE = 'Timer limit does not match its test'


def stamp(minutes=0):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')


def finding(head, inline_id=901, severity='P1'):
    detail = dict(id='timeout', title=TITLE, severity=severity, body='The limit is 3 seconds.',
                  why='The test expects 5.', verification='Run test_timer.py.', category='correctness',
                  state='open', path='timer.py', line=2, side='RIGHT', startLine=None, outside_diff=False)
    wrapped = dict(id='timeout', sev=severity, finding=detail, state='open', thread=inline_id, commentId=inline_id)
    mark = json.dumps(dict(id='timeout', title=TITLE, sev=severity, cat='correctness', head=head))
    body = (f'`{severity}` **{TITLE}**\n\nThe limit is 3 seconds.\n\n<!-- droid-finding:v1 {mark} -->\n'
            + gate.INLINE_OWNER)
    return wrapped, body


def summary(head, run, rows, verdict, *visible):
    state = dict(head=head, base=BASE, reviewed=[head], findings=rows)
    return '\n'.join([gate.SUMMARY, f'<!-- droid-review-state:v1 {json.dumps(state)} -->', verdict, *visible,
                      f'<!-- droid-review-completed:v1 head={head} run={run} attempt=1 -->'])


class World:
    """The parts of GitHub that the guard, capture, signer and App read and write."""

    def __init__(self, scratch):
        self.scratch = Path(scratch)
        key = self.scratch / 'signing-key'
        subprocess.run([contract.SSH_KEYGEN, '-q', '-t', 'ed25519', '-N', '', '-C', 'test', '-f', str(key)],
                       check=True, capture_output=True)
        key.chmod(0o600)
        policy = contract.parse((ROOT / gate.POLICY_PATH).read_bytes())
        policy['portable_review_signers'] = {'test-signer': ' '.join(Path(f'{key}.pub').read_text().split()[:2])}
        self.signer = ('test-signer', key)
        self.policy = policy
        self.raw = json.dumps(policy).encode()
        (self.scratch / '.github').mkdir()
        (self.scratch / gate.POLICY_PATH).write_bytes(self.raw)
        self.head, self.draft, self.main = BLOCKED, True, BASE
        self.timer = {BLOCKED: b'# The documented timeout is five seconds.\nlimit = 3\n',
                      FIXED: gate.TIMER['timer.py']}
        self.commands, self.runs, self.jobs, self.annotations = {}, {}, {}, {}
        self.comments, self.reviews, self.inline = [], [], []
        self.tags, self.refs = {}, {}
        self.anonymous = 0

    def pull(self):
        return dict(number=NUMBER, node_id='PR_trial', state='open', draft=self.draft, merged=False,
                    user=OWNER, mergeable=True, mergeable_state='blocked',
                    head=dict(sha=self.head, ref='trial/native-timer', repo={'id': gate.REPOSITORY_ID}),
                    base=dict(sha=self.main, ref='main', repo={'id': gate.REPOSITORY_ID}))

    def contents(self, path, ref):
        if path == gate.POLICY_PATH:
            data = self.raw
        elif path == 'timer.py':
            data = self.timer[ref]
        elif path == 'test_timer.py':
            data = gate.TIMER[path]
        else:
            data = (ROOT / path).read_bytes()
        return dict(type='file', encoding='base64', content=base64.encodebytes(data).decode())

    def route(self, url):
        parts = urlsplit(url)
        path, query = parts.path, dict(parse_qsl(parts.query))
        page = lambda rows: rows if int(query.get('page', 1)) == 1 else []
        if path == '/git/ref/heads/main':
            return {'object': {'sha': self.main}}
        if path.startswith('/contents/'):
            return self.contents(path.removeprefix('/contents/'), query['ref'])
        if path == f'/pulls/{NUMBER}':
            return self.pull()
        if path == f'/pulls/{NUMBER}/files':
            return page([dict(filename='timer.py', status='modified', sha=self.head)])
        if path == f'/pulls/{NUMBER}/reviews':
            return page(self.reviews)
        if path == f'/pulls/{NUMBER}/comments':
            return page(self.inline)
        if path == f'/issues/{NUMBER}/comments':
            return page(self.comments)
        if match := re.fullmatch(r'/issues/comments/(\d+)', path):
            return self.commands[int(match[1])]
        if path == '/actions/workflows/native-review.yml':
            return dict(id=7, path=gate.WORKFLOW, state='active')
        if path == '/actions/workflows/7/runs':
            return {'workflow_runs': page(list(self.runs.values()))}
        if match := re.fullmatch(r'/actions/runs/(\d+)', path):
            return self.runs[int(match[1])]
        if match := re.fullmatch(r'/actions/runs/(\d+)/attempts/1/jobs', path):
            if int(match[1]) in self.jobs:
                return {'jobs': page(self.jobs[int(match[1])])}
        if match := re.fullmatch(r'/check-runs/(\d+)/annotations', path):
            return page(self.annotations.get(int(match[1]), []))
        if path == f"/rulesets/{self.policy['portable_review_tag_ruleset']}":
            return dict(id=self.policy['portable_review_tag_ruleset'], target='tag', enforcement='active',
                        updated_at=self.policy['portable_review_tag_ruleset_revision'],
                        conditions={'ref_name': {'include': ['refs/tags/dev-review/*/*'], 'exclude': []}},
                        rules=[{'type': kind} for kind in ('creation', 'update', 'deletion')])
        if path.startswith('/git/matching-refs/tags/'):
            prefix = 'refs/tags/' + path.removeprefix('/git/matching-refs/tags/')
            return [dict(ref=ref, object=dict(type='tag', sha=sha))
                    for ref, sha in self.refs.items() if ref.startswith(prefix)]
        if match := re.fullmatch(r'/git/tags/([0-9a-f]{40})', path):
            return self.tags[match[1]]
        return self.ci(path)

    def post(self, path, payload):
        if path == PREFIX + '/git/tags':
            sha = contract.digest(contract.canonical(payload))[:40]
            self.tags[sha] = dict(sha=sha, tag=payload['tag'], message=payload['message'],
                                  object=dict(type='commit', sha=payload['object']), tagger=dict(date=stamp()))
            return dict(sha=sha, tag=payload['tag'])
        assert path == PREFIX + '/git/refs' and payload['ref'] not in self.refs, path
        self.refs[payload['ref']] = payload['sha']
        return dict(ref=payload['ref'], object=dict(type='tag', sha=payload['sha']))

    # The protected native workflow.

    def read(self, path):
        return json.loads(json.dumps(self.route(path)))

    def notices(self, check, output):
        for title, message in re.findall(r'^::notice title=([^:]+)::(.*)$', output, re.MULTILINE):
            self.annotations.setdefault(check, []).append(dict(title=title, message=message))

    def request_review(self, run):
        command = run + 1
        self.commands[command] = dict(user=OWNER, body=gate.COMMAND, created_at=stamp(-9), updated_at=stamp(-9),
                                      issue_url=f'https://api.github.com{PREFIX}/issues/{NUMBER}')
        self.runs[run] = dict(id=run, workflow_id=7, path=gate.WORKFLOW, event='issue_comment', run_attempt=1,
                              head_sha=self.main, actor=OWNER, triggering_actor=OWNER, created_at=stamp(-8),
                              display_title=f'Native observation PR {NUMBER} comment {command}',
                              status='in_progress', conclusion=None)
        event = self.scratch / f'event-{run}.json'
        event.write_text(json.dumps(dict(issue={'number': NUMBER}, comment={'id': command})))
        env = dict(GITHUB_EVENT_NAME='issue_comment', GITHUB_RUN_ATTEMPT='1', GITHUB_REPOSITORY=gate.REPOSITORY,
                   GITHUB_EVENT_PATH=str(event), GITHUB_RUN_ID=str(run), GITHUB_WORKFLOW_SHA=self.main)
        job = lambda number, name: dict(
            id=run * 10 + number, run_id=run, name=name, conclusion=None, steps=[],
            check_run_url=f'https://api.github.com{PREFIX}/check-runs/{run * 10 + number}')
        self.jobs[run] = [job(1, gate.GUARD_JOB), job(2, gate.STOCK_JOB)]
        output = io.StringIO()
        try:
            with redirect_stdout(output):
                gate.guard(env, self.read, lambda head, base: (base, contract.digest(head.encode())))
        except Exception:
            self.jobs[run][0]['conclusion'] = 'failure'
            self.jobs[run][1]['conclusion'] = 'skipped'
            self.runs[run].update(status='completed', conclusion='failure')
            raise
        self.jobs[run][0]['conclusion'] = 'success'
        self.notices(run * 10 + 1, output.getvalue())

    def publish(self, run, rows=(), bodies=(), verdict=gate.CLEAN, *visible, skip=()):
        """What the stock action leaves behind: two result files and its GitHub publication."""
        head = self.head
        self.jobs[run][1]['steps'] = [dict(name=gate.PUBLISH_STEP, status='completed', conclusion='success',
                                           started_at=stamp(-7), completed_at=stamp(-5))]
        results = self.scratch / str(run) / 'canary-stock-results'
        results.mkdir(parents=True)
        meta = dict(repo=gate.REPOSITORY, prNumber=NUMBER, headSha=head, baseRef='main')
        files = {'review_candidates.json': dict(version=1, meta=dict(meta, generatedAt=stamp(-6)), comments=[]),
                 'review_validated.json': dict(version=1, meta=dict(meta, validatedAt=stamp(-6)), results=[],
                                               reviewSummary={'filesSkipped': []})}
        for name, value in files.items():
            if name not in skip:
                (results / name).write_text(json.dumps(value))
        visible = visible or (f'No issues found in `{head[:7]}`.',)
        body = summary(head, run, list(rows), verdict, *visible)
        if self.comments:
            self.comments[0].update(body=body, updated_at=stamp(-5))
        else:
            self.comments.append(dict(id=900, user=BOT, body=body, created_at=stamp(-5), updated_at=stamp(-5)))
        for inline_id, inline_body in bodies:
            self.reviews.append(dict(id=inline_id + 100, user=BOT, commit_id=head, state='COMMENTED',
                                     body='Droid found 1 issue', submitted_at=stamp(-5)))
            self.inline.append(dict(id=inline_id, user=BOT, original_commit_id=head, path='timer.py',
                                    original_line=2, side='RIGHT', body=inline_body,
                                    pull_request_review_id=inline_id + 100, created_at=stamp(-5)))

    def blocked(self, run):
        row, body = finding(self.head)
        self.publish(run, [row], [(901, body)], '### 🟡 Changes recommended', '**1 open finding** · `P1: 1`')

    def resolved(self, run):
        row, _ = finding(BLOCKED)
        row['state'] = row['finding']['state'] = 'resolved'
        self.publish(run, [row])

    def capture(self, run):
        env = dict(GITHUB_RUN_ATTEMPT='1', GITHUB_RUN_ID=str(run), RUNNER_TEMP=str(self.scratch / str(run)))
        output = io.StringIO()
        try:
            with redirect_stdout(output):
                gate.capture(env, self.read, native_stock_results.observe, sleep=lambda _: None)
        except Exception:
            self.jobs[run][1].update(conclusion='failure', completed_at=stamp(-4))
            self.runs[run].update(status='completed', conclusion='failure')
            raise
        self.jobs[run][1].update(conclusion='success', completed_at=stamp(-4))
        self.runs[run].update(status='completed', conclusion='success')
        self.notices(run * 10 + 2, output.getvalue())

    def round(self, run, publish):
        self.request_review(run)
        publish(run)
        self.capture(run)

    # The signer host and the reviewer App.

    def sign(self):
        """Run the host command through its real GitHub clients, with the network replaced."""
        world = self

        class Opener:
            def open(self, request, timeout):
                assert request.get_header('Authorization') is None
                world.anonymous += 1
                return io.BytesIO(json.dumps(world.route(request.full_url.split(PREFIX, 1)[1])).encode())

        args = SimpleNamespace(app_id=self.policy['portable_review_tag_writer'], installation_id=1,
                               app_key=self.scratch / 'unused')
        with patch('urllib.request.build_opener', return_value=Opener()), \
                patch.object(reviewer_app, 'git_tuple',
                             lambda head, base, token: (base, contract.digest(head.encode()))):
            read, writer, git_tuple, publish_signed = gate.signer_clients(args)
            writer.installation_token = lambda: 'installation-token'
            writer.request = lambda method, path, token, payload=None: (
                self.post(path, payload) if method == 'POST' else self.read(path.removeprefix(PREFIX)))
            return gate.sign(NUMBER, read=read, writer=writer, git_tuple=git_tuple, signer=self.signer,
                             publish_signed=publish_signed)

    def ci(self, path):
        run = dict(id=10, run_attempt=1, status='completed', conclusion='success', event='pull_request',
                   head_sha=self.head, repository={'id': gate.REPOSITORY_ID},
                   head_repository={'id': gate.REPOSITORY_ID}, check_suite_id=50,
                   pull_requests=[dict(number=NUMBER, head={'sha': self.head}, base={'sha': self.main})])
        names = reviewer_app.CI_JOBS
        if path == '/actions/workflows/ci.yml':
            return dict(id=5, path='.github/workflows/ci.yml', state='active')
        if path == '/actions/workflows/5/runs':
            return {'workflow_runs': [run]}
        if path == '/actions/runs/10/attempts/1/jobs':
            return {'jobs': [dict(id=number, name=name, status='completed', conclusion='success', run_id=10,
                                  check_run_url=f'https://api.github.com{PREFIX}/check-runs/{number}')
                             for number, name in enumerate(names, 1)]}
        if match := re.fullmatch(r'/check-runs/(\d+)', path):
            return dict(name=names[int(match[1]) - 1], app={'id': 15368}, status='completed', conclusion='success',
                        head_sha=self.head, check_suite={'id': 50})
        if path == '':
            return dict(id=gate.REPOSITORY_ID, full_name=gate.REPOSITORY, default_branch='main', private=False)
        if path == '/rules/branches/main':
            return [dict(type='required_status_checks', ruleset_id=1, parameters=dict(
                        strict_required_status_checks_policy=True,
                        required_status_checks=[dict(context='ci-required', integration_id=15368)])),
                    dict(type='pull_request', ruleset_id=1, parameters=dict(
                        required_approving_review_count=1, dismiss_stale_reviews_on_push=True,
                        required_review_thread_resolution=True, allowed_merge_methods=['squash'])),
                    *(dict(type=kind, ruleset_id=1) for kind in
                      ('required_linear_history', 'deletion', 'non_fast_forward'))]
        if path == '/rulesets':
            return [{'id': 1}]
        if path == '/rulesets/1':
            return dict(id=1, enforcement='active')
        if path == f'/git/ref/pull/{NUMBER}/merge':
            return {'object': {'sha': MERGE}}
        if path == '/git/commits/' + MERGE:
            return {'parents': [{'sha': self.main}, {'sha': self.head}]}
        raise AssertionError('unexpected read ' + path)

    def admit(self):
        api = reviewer_app.API('fake')

        def request(path, method='GET', data=None):
            if path == '/graphql':
                return {'data': {'repository': dict(
                    databaseId=gate.REPOSITORY_ID, nameWithOwner=gate.REPOSITORY, squashMergeAllowed=True,
                    mergeCommitAllowed=False, rebaseMergeAllowed=False, autoMergeAllowed=True)}}
            assert method == 'GET' and path.startswith(PREFIX), path
            return self.read(path.removeprefix(PREFIX))

        def job_log(job):
            ref = f'refs/pull/{NUMBER}/merge'
            identity = dict(repository=gate.REPOSITORY, repository_id=str(gate.REPOSITORY_ID), event='pull_request',
                            revision=MERGE, workflow_sha=MERGE, run_id='10', run_attempt='1', ref=ref,
                            head_sha=self.head, base_sha=self.main, workflow='CI',
                            workflow_ref=f'{gate.REPOSITORY}/.github/workflows/ci.yml@{ref}')
            return 'CANARY_CI_AGGREGATE_V1 ' + json.dumps(
                dict(schema='canary-ci-aggregate/v1', identity=identity, result='success'))

        api.request, api.job_log = request, job_log
        self.draft = False
        with patch.object(reviewer_app, 'ROOT', self.scratch), \
                patch.object(reviewer_app, 'git_tuple',
                             lambda head, base, token: (base, contract.digest(head.encode()))):
            try:
                return reviewer_app.snapshot(api, NUMBER, self.policy, contract.digest(self.raw),
                                             datetime.now(timezone.utc))
            finally:
                self.draft = True

    def ordinary_review(self):
        """What the broker publishes for a normal signed review."""
        current = gate.review_tuple(self.pull(), self.main, self.raw,
                                    lambda head, base: (base, contract.digest(head.encode())))
        sequence = 1 + sum(ref.startswith(f'refs/tags/dev-review/{NUMBER}/') for ref in self.refs)
        record = dict(schema=contract.SCHEMA, id='f' * 32, tuple=current, route='codex', started_at=stamp(-3),
                      completed_at=stamp(-2), rubric_sha256=contract.digest(contract.RUBRIC.encode()),
                      capture_sha256='c' * 64, p3=[],
                      report=dict(coverage='complete', summary='No findings.', findings=[], resolutions=[]))
        envelope = contract.sign_record(record, *self.signer, sequence)
        tag = f'dev-review/{NUMBER}/{sequence}'
        created = self.post(PREFIX + '/git/tags', dict(
            tag=tag, message=contract.MARKER + contract.canonical(envelope).decode(), object=self.head))
        self.post(PREFIX + '/git/refs', dict(ref='refs/tags/' + tag, sha=created['sha']))


class NativeTrialRound(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix='native-gate-')
        self.addCleanup(scratch.cleanup)
        self.world = World(scratch.name)

    def signed_blocker(self):
        world = self.world
        world.round(100, world.blocked)
        result = world.sign()
        self.assertEqual((result['sequence'], result['verdict'], result['findings']), (1, 'fail', 1))
        return world

    def test_blocked_round_then_fixed_round_reaches_app_admission(self):
        world = self.signed_blocker()
        original = world.comments[0]['body']
        with self.assertRaisesRegex(ValueError, 'blockers|remain open'):
            world.admit()
        world.head = FIXED
        world.round(200, world.resolved)
        result = world.sign()
        self.assertEqual((result['sequence'], result['verdict'], result['findings'], result['resolved']),
                         (2, 'pass', 0, 1))
        self.assertNotEqual(world.comments[0]['body'], original)
        retained = json.loads(world.tags[world.refs[f'refs/tags/dev-review/{NUMBER}-publication/1']]['message'])
        self.assertEqual(retained['publication']['summary']['body'], original)
        self.assertEqual(contract.digest(contract.canonical(retained['publication'])),
                         retained['value']['publication_sha256'])
        admitted = world.admit()
        self.assertEqual((admitted['tuple']['head_sha'], admitted['receipt']['route']),
                         (FIXED, 'factory-native-protected'))
        self.assertLess(world.anonymous, 60, 'signer must fit the anonymous rate limit')

    def test_unfixed_timer_does_not_clear_the_blocker_even_if_factory_says_resolved(self):
        world = self.signed_blocker()
        world.head = FIXED
        world.timer[FIXED] = b'# The documented timeout is five seconds.\nlimit = 4\n'
        world.round(200, world.resolved)
        self.assertEqual(world.sign()['resolved'], 0)
        with self.assertRaisesRegex(ValueError, 'remain open'):
            world.admit()

    def test_persisting_finding_is_signed_as_still_blocked(self):
        world = self.signed_blocker()
        world.head = FIXED
        world.timer[FIXED] = world.timer[BLOCKED]
        row, _ = finding(BLOCKED)
        world.round(200, lambda run: world.publish(run, [row], (), '### 🟡 Changes recommended', 'Still open'))
        result = world.sign()
        self.assertEqual((result['verdict'], result['findings'], result['resolved']), ('fail', 1, 0))

    def test_finding_without_an_inline_comment_or_reason_still_blocks(self):
        world = self.world
        row, _ = finding(BLOCKED)
        row.pop('commentId')
        row.pop('thread')
        row['finding'].update(outside_diff=True, line=None, why='', verification='')
        world.round(100, lambda run: world.publish(run, [row], (), '### 🟡 Changes recommended', '**1 open finding**'))
        result = world.sign()
        self.assertEqual((result['verdict'], result['findings']), ('fail', 1))

    def test_dismissed_finding_does_not_clear_the_signed_blocker(self):
        world = self.signed_blocker()
        world.head = FIXED
        world.timer[FIXED] = world.timer[BLOCKED]
        row, _ = finding(BLOCKED)
        row['state'] = row['finding']['state'] = 'dismissed'
        world.round(200, lambda run: world.publish(run, [row]))
        self.assertEqual(world.sign()['resolved'], 0)
        with self.assertRaisesRegex(ValueError, 'remain open'):
            world.admit()

    def test_ordinary_signed_receipt_is_refused_for_the_trial_pr(self):
        self.world.ordinary_review()
        with self.assertRaisesRegex(ValueError, 'only Factory-native'):
            self.world.admit()

    def test_ordinary_receipt_after_a_native_blocker_is_refused(self):
        world = self.signed_blocker()
        world.head = FIXED
        world.ordinary_review()
        with self.assertRaisesRegex(ValueError, 'only Factory-native|remain open'):
            world.admit()
        with self.assertRaisesRegex(ValueError, 'only Factory-native'):
            world.request_review(200)

    def test_wrong_head_or_base_is_refused(self):
        world = self.world
        world.round(100, world.blocked)
        world.head = FIXED
        with self.assertRaisesRegex(ValueError, 'exactly one native review run'):
            world.sign()
        world.head, world.main = BLOCKED, '9' * 40
        with self.assertRaisesRegex(ValueError, 'not the first protected owner dispatch'):
            world.sign()
        self.assertEqual(world.refs, {})

    def test_admission_is_refused_after_the_head_or_base_moves(self):
        world = self.signed_blocker()
        world.head = FIXED
        world.round(200, world.resolved)
        world.sign()
        world.head = '3' * 40
        world.timer[world.head] = gate.TIMER['timer.py']
        with self.assertRaisesRegex(ValueError, 'review binding differs'):
            world.admit()
        world.head, world.main = FIXED, '9' * 40
        with self.assertRaisesRegex(ValueError, 'review binding differs'):
            world.admit()

    def test_rerun_attempt_is_refused(self):
        world = self.world
        world.round(100, world.blocked)
        world.runs[100]['run_attempt'] = 2
        with self.assertRaisesRegex(ValueError, 'first attempt'):
            world.sign()
        self.assertEqual(world.refs, {})

    def test_missing_review_pass_is_refused(self):
        world = self.world
        world.request_review(100)
        world.publish(100, skip=('review_validated.json',))
        with self.assertRaisesRegex(ValueError, 'stock result collection held'):
            world.capture(100)
        with self.assertRaisesRegex(ValueError, 'did not succeed'):
            world.sign()
        self.assertEqual(world.refs, {})

    def test_silent_publication_is_refused(self):
        world = self.world
        world.request_review(100)
        world.publish(100, (), (), gate.CLEAN, 'Nothing to report.')
        with self.assertRaisesRegex(ValueError, 'no explicit clean assessment'):
            world.capture(100)

    def test_contradictory_verdict_with_only_p3_is_refused(self):
        world = self.world
        world.request_review(100)
        row, body = finding(world.head, severity='P3')
        advisory = '### 🟡 Changes recommended'
        world.publish(100, [row], [(901, body)], advisory, '**1 open finding** · `P3: 1`')
        current = {'pr': NUMBER, 'head_sha': world.head, 'base_sha': BASE, 'merge_base_sha': BASE}
        published = gate.publication(world.read, current, 100, BOT['id'])
        original = published['summary']['body']
        for verdict in ('### 🔴 Blocking issues found', '### 🟢 Looks good to merge'):
            with self.subTest(verdict=verdict):
                published['summary']['body'] = original.replace(advisory, verdict)
                with self.assertRaisesRegex(ValueError, 'Factory verdict contradicts its findings'):
                    gate.parse_publication(published, current)

    def test_advisory_p3_passes_and_stays_in_the_receipt(self):
        world = self.world
        world.head = FIXED
        row, body = finding(world.head, severity='P3')
        world.round(100, lambda run: world.publish(run, [row], [(901, body)],
                                                     '### 🟡 Changes recommended', '**1 open finding** · `P3: 1`'))
        result = world.sign()
        self.assertEqual((result['verdict'], result['findings']), ('pass', 1))
        receipt = world.admit()['receipt']
        self.assertEqual([row['severity'] for row in receipt['report']['findings']], ['P3'])
        self.assertEqual([row['severity'] for row in receipt['p3']], ['P3'])

    def test_publication_changed_after_the_run_is_refused(self):
        world = self.world
        world.round(100, world.blocked)
        world.inline[0]['body'] = world.inline[0]['body'].replace('3 seconds', '4 seconds')
        with self.assertRaisesRegex(ValueError, 'changed since the run'):
            world.sign()

    def test_next_review_waits_for_the_signature_and_a_new_head(self):
        world = self.world
        world.round(100, world.blocked)
        world.head = FIXED
        with self.assertRaisesRegex(ValueError, 'sign the previous Factory review'):
            world.request_review(200)
        world.head = BLOCKED
        with self.assertRaisesRegex(ValueError, 'already had a review run'):
            world.request_review(300)
        world.sign()
        with self.assertRaisesRegex(ValueError, 'already has a signed review'):
            world.request_review(400)

    def test_retained_publication_must_match_its_signed_record(self):
        world = self.signed_blocker()
        world.head = FIXED
        world.round(200, world.resolved)
        world.sign()
        sha = world.refs[f'refs/tags/dev-review/{NUMBER}-publication/1']
        kept = json.loads(world.tags[sha]['message'])
        kept['publication']['summary']['body'] += ' '
        world.tags[sha]['message'] = json.dumps(kept)
        with self.assertRaisesRegex(ValueError, 'differs from its signed record'):
            world.admit()

    def test_installed_signer_must_match_protected_main(self):
        world = self.world
        world.round(100, world.blocked)
        contents = world.contents
        world.contents = lambda path, ref: (contents('README.md', ref) if path == 'scripts/native_gate.py'
                                            else contents(path, ref))
        with self.assertRaisesRegex(ValueError, 'differs from protected main'):
            world.sign()


if __name__ == '__main__':
    unittest.main()

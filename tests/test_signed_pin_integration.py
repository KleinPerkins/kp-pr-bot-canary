#!/usr/bin/env python3
"""Offline signed-pin integration: real capture path -> App's exact signed verifier.

Drives the actual record-producing path (``review_runner.capture``) with disposable
synthetic SSH keys and an emulated GitHub read/write surface, then feeds the published
protected-tag records to the App's exact signed verifier (the pinned
``contract.admit_signed_review`` loaded by ``scripts/reviewer_app.py``). Falsifies
wrong-rubric, unsigned, and stale admissions and exercises P3 compatibility explicitly.

No network, broker, host, GitHub, or signing authority is touched; every key, commit,
and published record is a throwaway fixture inside a temporary directory.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load('review_runner', 'scripts/review_runner.py')
contract = runner.contract
gate = load('reviewer_app', 'scripts/reviewer_app.py')

REPO = 'KleinPerkins/kp-pr-bot-canary'
REPO_ID = 1297059298
OWNER_ID = 49759187
PR = 2
PR_NODE = 'PR_2'
IDENTITY = 'canary-test'
RULESET_ID = 28823862
WRITER = 6075049
RULESET_REV = '2026-12-05T09:23:48.478-08:00'
# A rubric binding that does not match the pinned RUBRIC; stands in for the historical
# pre-alignment canary rubric, which differed in both text and digest.
WRONG_RUBRIC = contract.digest(b'pre-alignment canary rubric binding')


def clean_report():
    return {'coverage': 'complete', 'summary': 'Inspected the patch',
            'findings': [], 'resolutions': []}


def p3_report():
    finding = {'id': 'empty-input', 'path': 'calc.py', 'line': 2, 'severity': 'P3',
               'title': 'Handle empty input', 'trigger': 'Call calc with an empty list',
               'observed': 'The example prints an unexpected hint',
               'expected': 'The example prints the documented message',
               'consequence': 'The example is confusing', 'acceptance': 'Run the empty-input test'}
    return {'coverage': 'complete', 'summary': 'Inspected the patch',
            'findings': [finding], 'resolutions': []}


class FakeAPI:
    """Emulated GitHub REST surface for the capture and admission paths."""

    def __init__(self, base, head):
        self.base = base
        self.head = head
        self.tags = {}
        self.refs = []

    def call(self, method, path, payload=None):
        prefix = '/repos/' + REPO
        if not path.startswith(prefix):
            raise AssertionError('unexpected path: ' + path)
        rel = path[len(prefix):]
        if method == 'GET':
            if rel == '':
                return {'full_name': REPO, 'id': REPO_ID, 'private': False,
                        'default_branch': 'main'}
            if rel == f'/pulls/{PR}':
                return {'state': 'open', 'merged': False, 'number': PR, 'node_id': PR_NODE,
                        'base': {'ref': 'main', 'sha': self.base, 'repo': {'id': REPO_ID}},
                        'head': {'sha': self.head, 'repo': {'id': REPO_ID}},
                        'user': {'id': OWNER_ID, 'type': 'User'}}
            if rel == '/git/ref/heads/main':
                return {'object': {'sha': self.base}}
            if rel == f'/rulesets/{RULESET_ID}':
                return {'id': RULESET_ID, 'target': 'tag', 'enforcement': 'active',
                        'updated_at': RULESET_REV,
                        'conditions': {'ref_name': {'include': ['refs/tags/dev-review/*/*'],
                                                            'exclude': []}},
                        'bypass_actors': [{'actor_id': WRITER, 'actor_type': 'Integration',
                                           'bypass_mode': 'always'}],
                        'rules': [{'type': name} for name in ('creation', 'update', 'deletion')]}
            if rel.startswith('/git/matching-refs/tags/'):
                tag_prefix = rel[len('/git/matching-refs/tags/'):]
                return [row for row in self.refs
                        if row['ref'].startswith('refs/tags/' + tag_prefix)]
            if rel.startswith('/git/tags/'):
                return self.tags[rel[len('/git/tags/'):]]
        elif method == 'POST':
            if rel == '/git/tags':
                body = payload['message']
                sha = contract.digest(body.encode())[:40]
                annotation = {'sha': sha, 'tag': payload['tag'], 'message': body,
                              'object': {'type': payload['type'], 'sha': payload['object']},
                              'tagger': {'date': contract.utc()}}
                self.tags[sha] = annotation
                return annotation
            if rel == '/git/refs':
                ref = {'ref': payload['ref'], 'object': {'type': 'tag', 'sha': payload['sha']}}
                self.refs.append(ref)
                return ref
        raise AssertionError('unmocked ' + method + ' ' + path)

    def read(self, path):
        return self.call('GET', '/repos/' + REPO + path)


class SignedPinIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='signed-pin-integration-')
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        # Disposable synthetic signing key (private, owner-only).
        self.key = root / 'runner'
        subprocess.run([contract.SSH_KEYGEN, '-q', '-t', 'ed25519', '-N', '', '-f', str(self.key)],
                       check=True, timeout=15)
        os.chmod(str(self.key), 0o600)
        public = ' '.join(self.key.with_suffix('.pub').read_text().split()[:2])
        # Signed-v2 policy carrying the disposable signer.
        self.policy = {'repository_id': REPO_ID, 'repository_names': [REPO],
                       'portable_review': 'v2',
                       'portable_review_signers': {IDENTITY: public},
                       'portable_review_tag_writer': WRITER,
                       'portable_review_tag_ruleset': RULESET_ID,
                       'portable_review_tag_ruleset_revision': RULESET_REV}
        self.policy_bytes = contract.canonical(self.policy)
        # Temporary git repository: the base commit carries the policy, the head a change.
        self.repo = root / 'repo'
        self.repo.mkdir()
        self._git('init', '-q', '--template=')
        self._git('remote', 'add', 'origin', 'https://github.com/' + REPO + '.git')
        (self.repo / '.github').mkdir()
        (self.repo / '.github' / 'review-enrollments.json').write_bytes(self.policy_bytes)
        (self.repo / 'AGENTS.md').write_text('Review the synthetic fixture.\n')
        (self.repo / 'fixture.txt').write_text('before\n')
        self._git('add', '-A')
        self._git('commit', '-qm', 'Base')
        self.base = self._git('rev-parse', 'HEAD').decode().strip()
        (self.repo / 'fixture.txt').write_text('after\n')
        self._git('commit', '-qam', 'Candidate')
        self.head = self._git('rev-parse', 'HEAD').decode().strip()
        self.api = FakeAPI(self.base, self.head)
        self.current = self._compute_current()

    def _git(self, *args):
        return subprocess.check_output(['/usr/bin/git', '-C', str(self.repo),
                                        '-c', 'core.hooksPath=/dev/null',
                                        '-c', 'user.name=Fixture',
                                        '-c', 'user.email=fixture@example.invalid', *args])

    def _compute_current(self):
        merge_base = runner.legacy.git(self.repo, 'merge-base', self.base, self.head).decode().strip()
        diff = runner.legacy.git(self.repo, 'diff', '--no-ext-diff', '--no-textconv',
                                 '--no-color', '--binary', self.base + '...' + self.head, '--')
        return {'repository': REPO, 'repository_id': REPO_ID, 'head_sha': self.head,
                'base_sha': self.base, 'merge_base_sha': merge_base,
                'diff_sha256': contract.digest(diff),
                'policy_sha256': contract.digest(self.policy_bytes),
                'pr': PR, 'pr_node_id': PR_NODE}

    def _record(self, *, current=None, report=None, rubric=None, started=None,
                completed=None, p3_actions=None, route='test-route'):
        current = self.current if current is None else current
        report = clean_report() if report is None else report
        started = contract.utc() if started is None else started
        completed = contract.utc() if completed is None else completed
        record = {'schema': contract.SCHEMA, 'id': uuid.uuid4().hex, 'tuple': current,
                  'route': route, 'started_at': started, 'completed_at': completed,
                  'report': report, 'p3': contract.pending_p3([], report),
                  'rubric_sha256': contract.digest(contract.RUBRIC.encode()) if rubric is None else rubric,
                  'capture_sha256': 'b' * 64}
        if p3_actions is not None:
            record['p3_actions'] = p3_actions
        return record

    def _publish(self, record, *, sequence=1, signed=True):
        if signed:
            envelope = contract.sign_record(record, IDENTITY, self.key, sequence)
            body = contract.MARKER + contract.canonical(envelope).decode()
        else:
            body = contract.MARKER + contract.canonical(record).decode()
        tag = contract.tag_prefix(PR) + str(sequence)
        annotation = self.api.call('POST', '/repos/' + REPO + '/git/tags',
                                   {'tag': tag, 'message': body,
                                    'object': record['tuple']['head_sha'], 'type': 'commit'})
        self.api.call('POST', '/repos/' + REPO + '/git/refs',
                      {'ref': 'refs/tags/' + tag, 'sha': annotation['sha']})
        return body

    def _capture(self, report):
        route = {'name': 'test-route', 'kind': 'agent', 'repository_id': REPO_ID, 'timeout': 30,
                 'argv': [sys.executable, '-c',
                          'import json,sys; assert "packet" in json.load(sys.stdin); print('
                          + repr(json.dumps(report)) + ')']}
        state = Path(self._tmp.name) / 'state'
        state.mkdir()
        return runner.capture(self.api, state, self.repo, REPO, PR, [route], [],
                              signing=(IDENTITY, self.key), expected=(self.base, self.head))

    def _admit(self, policy=None):
        return gate.contract.admit_signed_review(self.api.read, self.policy if policy is None else policy,
                                                 self.current, datetime.now(timezone.utc))

    def test_app_verifier_is_the_pinned_module(self):
        # The App loads the pinned signed runtime, not the historical canary contract.
        self.assertTrue(hasattr(gate.contract, 'admit_signed_review'))
        self.assertTrue(hasattr(gate.contract, 'validate_p3_actions'))
        self.assertEqual(gate.contract.RUBRIC, contract.RUBRIC)
        self.assertEqual(gate.contract.digest(gate.contract.RUBRIC.encode()),
                         contract.digest(contract.RUBRIC.encode()))

    def test_real_capture_is_admitted_by_app_signed_verifier(self):
        self.assertEqual(self._capture(clean_report()), 'pass')
        accepted = self._admit()
        self.assertEqual(accepted['tuple'], self.current)
        self.assertEqual(accepted['rubric_sha256'], contract.digest(contract.RUBRIC.encode()))
        self.assertEqual(accepted['report'], clean_report())
        self.assertEqual(accepted['p3'], [])

    def test_wrong_rubric_record_is_rejected(self):
        # A record bound to a non-matching rubric is refused even with a valid signature.
        self.assertNotEqual(WRONG_RUBRIC, contract.digest(contract.RUBRIC.encode()))
        self._publish(self._record(rubric=WRONG_RUBRIC), sequence=1)
        with self.assertRaisesRegex(gate.contract.Invalid, 'review binding differs'):
            self._admit()

    def test_unsigned_record_is_rejected(self):
        self._publish(self._record(), sequence=1, signed=False)
        with self.assertRaisesRegex(gate.contract.Invalid, 'review has no runner signature'):
            self._admit()

    def test_unsigned_policy_is_rejected(self):
        self._publish(self._record(), sequence=1)
        policy = dict(self.policy)
        del policy['portable_review_signers']
        with self.assertRaisesRegex(gate.contract.Invalid, 'signed review is not active'):
            self._admit(policy)

    def test_stale_tuple_is_rejected(self):
        # A record bound to an older head is refused once the PR head has moved.
        self._publish(self._record(current=dict(self.current, head_sha='f' * 40)), sequence=1)
        with self.assertRaisesRegex(gate.contract.Invalid, 'review binding differs'):
            self._admit()

    def test_stale_attempt_is_rejected(self):
        # A review older than the 24-hour admission window is expired.
        old = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        self._publish(self._record(started=old, completed=old), sequence=1)
        with self.assertRaisesRegex(gate.contract.Invalid, 'review expired or future-dated'):
            self._admit()

    def test_p3_capture_record_is_admitted(self):
        self.assertEqual(self._capture(p3_report()), 'pass')
        accepted = self._admit()
        self.assertEqual(accepted['report'], p3_report())
        self.assertEqual([row['id'] for row in accepted['p3']], ['empty-input'])

    def test_p3_actions_record_is_admitted(self):
        # The newer broker P3 assessment format is accepted by the aligned verifier.
        self._publish(self._record(report=p3_report(), p3_actions=[
            {'id': 'empty-input', 'title': 'Handle empty input',
             'remaining_gap': 'The example prints an unexpected hint for empty input',
             'proposed_change': 'Print the documented message for empty input',
             'acceptance': 'Run the empty-input test'}]), sequence=1)
        accepted = self._admit()
        self.assertEqual(accepted['p3_actions'][0]['id'], 'empty-input')

    def test_invalid_p3_actions_are_rejected(self):
        self._publish(self._record(report=p3_report(), p3_actions=[
            {'id': 'unknown-id', 'title': 'Handle empty input', 'remaining_gap': 'gap',
             'proposed_change': 'change', 'acceptance': 'acceptance'}]), sequence=1)
        with self.assertRaises(gate.contract.Invalid):
            self._admit()


if __name__ == '__main__':
    unittest.main()

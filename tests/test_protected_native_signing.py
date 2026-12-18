"""Offline boundary tests. The envelope verifier is a test double, not SSH."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import protected_native_signing as bridge
import review_contract as contract
sys.path.pop()

NOW = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
REPO = 'KleinPerkins/kp-pr-bot-canary'
TIME = lambda minutes: (NOW + timedelta(minutes=minutes)).isoformat()
POLICY = {'enabled': True, 'portable_review': 'v2', 'repository_id': 1297059298, 'repository_names': [REPO],
          'portable_review_signers': {'dummy-signer': 'ssh-ed25519 ' + 'A' * 68},
          'portable_review_tag_ruleset': 11, 'portable_review_tag_writer': 12,
          'portable_review_tag_ruleset_revision': TIME(-59)}


def finding(identity, severity):
    return {'id': identity, 'severity': severity, 'path': 'fixtures/status.txt', 'line': 1,
            'title': 'Retain the selected status', 'trigger': 'Read the benign fixture',
            'observed': 'Displays default', 'expected': 'Displays selected status',
            'consequence': 'Status is ambiguous', 'acceptance': 'Read the corrected text'}


def signature(payload):
    return 'TEST-NOT-SSH ' + contract.digest(payload)


class ProtectedNativeSigning(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(contract.subprocess, 'run', side_effect=self.verify_only)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.history = []
        self.sign_calls = []
        self.raw = contract.canonical(POLICY)
        self.guard = {'id': 11, 'target': 'tag', 'enforcement': 'active', 'updated_at': TIME(-59),
                      'conditions': {'ref_name': {'include': ['refs/tags/dev-review/*/*'], 'exclude': []}},
                      'rules': [{'type': k} for k in ('creation', 'update', 'deletion')],
                      'bypass_actors': [{'actor_id': 12, 'actor_type': 'Integration', 'bypass_mode': 'always'}]}
        self.select('a', 18)

    def select(self, head, run, findings=(), resolutions=()):
        self.current = {'repository': REPO, 'repository_id': POLICY['repository_id'], 'pr': 38,
                        'pr_node_id': 'TEST-PR', 'head_sha': head * 40, 'base_sha': 'b' * 40,
                        'merge_base_sha': 'c' * 40, 'diff_sha256': 'd' * 64,
                        'policy_sha256': contract.digest(self.raw)}
        self.assignment = {'tuple': self.current, 'assignment_id': head * 64, 'author_id': 1,
                           'head_repository_id': POLICY['repository_id'], 'head_ref': 'refs/heads/fixture',
                           'base_ref': 'refs/heads/main', 'scope_sha256': 'e' * 64, 'event': 'issue_comment',
                           'native_policy_sha256': 'f' * 64, 'rubric_sha256': bridge.RUBRIC_HASH,
                           'workflow_id': 13, 'workflow_ref': REPO + '/.github/workflows/example.yml@refs/heads/main',
                           'workflow_sha': 'b' * 40, 'command_id': run - 1, 'publisher_type': 'Bot',
                           'publisher_id': 8, 'reserved_at': TIME(-12), 'expires_at': TIME(20)}
        self.observed = deepcopy(self.assignment)
        self.publication = {'run_id': run, 'run_attempt': 1, 'job_id': 20, 'publication_id': 21,
                            'publication_sha256': '0' * 64, 'evidence_sha256': '1' * 64,
                            'started_at': TIME(-10), 'published_at': TIME(-4), 'completed_at': TIME(-3),
                            'explicit_clean': not any(row['severity'] != 'P3' for row in findings),
                            'report': {'coverage': 'complete', 'summary': 'Fixture readback',
                                       'findings': list(findings), 'resolutions': list(resolutions)}}

    def verify_only(self, args, **kwargs):
        if args[:3] != ['/usr/bin/ssh-keygen', '-Y', 'verify']:
            raise AssertionError('unexpected subprocess request')
        expected = signature(kwargs['input'])
        return SimpleNamespace(returncode=int(Path(args[-1]).read_text(encoding='ascii') != expected))

    def read(self, path):
        if path == '/rulesets/11':
            return deepcopy(self.guard)
        if path == '/git/matching-refs/tags/dev-review/38/':
            return [{'ref': 'refs/tags/' + tag['tag'], 'object': {'type': 'tag', 'sha': tag['sha']}}
                    for tag in self.history]
        for annotation in self.history:
            if path == '/git/tags/' + annotation['sha']:
                return deepcopy(annotation)
        raise AssertionError('unexpected read')

    def readback(self, current, prefix):
        self.assertEqual(current, self.current)
        self.assertRegex(prefix, r'^[0-9a-f]{64}$')
        return self.assignment, self.observed, self.publication

    def sign(self, record, seq):
        key = 'dummy-signer'
        self.sign_calls.append(seq)
        return {'record': record, 'sequence': seq, 'key_id': key,
                'signature': signature(contract.envelope_payload(record, key, seq))}

    def publish(self, sequence, head, body):
        self.assertEqual(sequence, len(self.history) + 1)
        self.assertEqual(head, self.current['head_sha'])
        self.history.append({'sha': f'{sequence:040x}', 'tag': f'dev-review/38/{sequence}',
                             'object': {'type': 'commit', 'sha': head}, 'message': body,
                             'tagger': {'date': TIME(0)}})

    def append(self, *, readback=None, sign=None, publish=None, clock=lambda: NOW):
        return bridge.append(self.current, self.raw, self.read, readback or self.readback, sign or self.sign,
                             publish or self.publish, clock=clock)

    def app(self, receipt, clock=lambda: NOW):
        return bridge.require_current_app_receipt(self.current, self.raw, receipt, self.read,
                                                  self.readback, clock=clock)

    def test_exact_envelope_and_current_app_readback(self):
        record = self.append()
        self.assertEqual(set(record), {'schema', 'id', 'tuple', 'route', 'started_at', 'completed_at',
                                       'report', 'p3', 'rubric_sha256', 'capture_sha256'})
        self.assertEqual(record['route'], bridge.ROUTE)
        self.assertEqual(self.sign_calls, [1])
        self.assertEqual(self.app(record), record['capture_sha256'])
        self.publication['publication_sha256'] = '2' * 64
        with self.assertRaises(contract.Invalid):
            self.app(record)

    def test_block_remediation_explicit_clean_and_p3_dedup(self):
        p3 = finding('fixture-copy', 'P3')
        self.select('a', 18, (finding('fixture-label', 'P2'), p3))
        blocked = self.append()
        with self.assertRaises(contract.Invalid):
            self.app(blocked)
        self.select('3', 19, (p3,))
        clean_but_unresolved = self.append()
        with self.assertRaisesRegex(contract.Invalid, 'earlier blocking'):
            self.app(clean_but_unresolved)
        self.select('4', 20, (p3,), ({'id': 'fixture-label', 'evidence': 'New text checked at exact head.'},))
        clean = self.append()
        self.assertEqual(self.app(clean), clean['capture_sha256'])
        self.assertEqual(len(self.history), 3)
        self.assertEqual(clean['p3'], [p3])

    def test_assignment_observations_must_agree(self):
        for path, bad in [('author_id', 2), ('scope_sha256', '6' * 64), ('head_ref', 'refs/heads/other'),
                          ('native_policy_sha256', '5' * 64), ('workflow_id', 20), ('command_id', 44),
                          ('publisher_id', 9), ('publisher_type', 'User'), ('assignment_id', '8' * 64),
                          ('head_repository_id', 117), ('event', 'pull_request')]:
            with self.subTest(path=path):
                self.select('a', 18)
                self.observed[path] = bad
                with self.assertRaises(contract.Invalid):
                    self.append()
        for path, bad in [('pr', 40), ('repository', 'Example/Other'), ('repository_id', 8),
                          ('head_sha', '7' * 40), ('base_sha', '8' * 40), ('merge_base_sha', '9' * 40),
                          ('policy_sha256', '7' * 64), ('diff_sha256', '8' * 64), ('pr_node_id', 'other')]:
            with self.subTest(path=path):
                self.select('a', 18)
                self.observed['tuple'][path] = bad
                with self.assertRaises(contract.Invalid):
                    self.append()
        self.assertEqual(self.sign_calls, [])

    def test_missing_retry_stale_conflicting_and_incomplete_hold(self):
        for path, bad in [('run_attempt', 2), ('job_id', True), ('publication_id', 0),
                          ('publication_sha256', ''), ('evidence_sha256', 'comment only'),
                          ('published_at', TIME(-25)), ('completed_at', TIME(3)), ('explicit_clean', False)]:
            with self.subTest(path=path):
                self.select('a', 18)
                self.publication[path] = bad
                with self.assertRaises(contract.Invalid):
                    self.append()
        self.select('a', 18)
        self.publication['report']['coverage'] = 'incomplete'
        with self.assertRaises(contract.Invalid):
            self.append()
        self.publication['report']['coverage'] = 'complete'
        with self.assertRaises(contract.Invalid):
            self.append(readback=lambda *_: None)
        with self.assertRaises(contract.Invalid):
            self.append(clock=lambda: NOW + timedelta(minutes=21))
        self.assertEqual(self.sign_calls, [])

    def test_unknown_resolution_has_no_authority(self):
        self.publication['report']['resolutions'] = [{'id': 'stranger', 'evidence': 'Forged resolution.'}]
        with self.assertRaisesRegex(contract.Invalid, 'no protected ancestor'):
            self.append()
        self.assertEqual(self.history, [])

    def test_replays_rerolls_history_and_guard_drift_stop(self):
        self.append()
        self.select('a', 19)
        with self.assertRaisesRegex(contract.Invalid, 'replay or same-head'):
            self.append()
        self.select('3', 18)
        with self.assertRaisesRegex(contract.Invalid, 'replay or same-head'):
            self.append()
        self.select('3', 20)
        self.guard['bypass_actors'][0]['actor_id'] = 15
        with self.assertRaisesRegex(contract.Invalid, 'different writer'):
            self.append()
        self.guard['bypass_actors'][0]['actor_id'] = 12
        self.history[0]['tag'] = 'dev-review/38/2'
        with self.assertRaisesRegex(contract.Invalid, 'missing entries'):
            self.append()
        self.assertEqual(self.sign_calls, [1])

    def test_binding_consistency_fails_before_sign_or_publish(self):
        calls = 0

        def changed(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.publication['run_id'] += 1
            return self.readback(*args)

        with self.assertRaisesRegex(contract.Invalid, 'before signing'):
            self.append(readback=changed)
        self.assertEqual(self.sign_calls, [])

        def change_on_sign(record, seq):
            self.publication['publication_sha256'] = '2' * 64
            return self.sign(record, seq)

        with self.assertRaisesRegex(contract.Invalid, 'before publication'):
            self.append(sign=change_on_sign)
        self.assertEqual(self.history, [])

    def test_wrong_record_or_incomplete_write_not_an_app_receipt(self):
        def wrong_signer(record, seq):
            record['report']['summary'] = 'Other bytes'
            return self.sign(record, seq)

        with self.assertRaisesRegex(contract.Invalid, 'exact enrolled signed record'):
            self.append(sign=wrong_signer)
        with self.assertRaisesRegex(contract.Invalid, 'signed native review absent'):
            self.append(publish=lambda *_: None)
        self.assertEqual(self.history, [])

    def test_new_attempt_or_freshness_loss_after_app_read_stops_squash_recheck(self):
        record = self.append()
        self.assertEqual(self.app(record), record['capture_sha256'])
        with self.assertRaises(contract.Invalid):
            self.app(record, clock=lambda: NOW + timedelta(minutes=21))
        self.publication['run_attempt'] = 2
        with self.assertRaises(contract.Invalid):
            self.app(record)
        self.assertEqual(self.sign_calls, [1])

    def test_history_change_during_readback_does_not_qualify(self):
        self.append()
        self.select('3', 19)

        def changed_history(*args):
            self.history[0]['tagger']['date'] = TIME(-1)
            return self.readback(*args)

        with self.assertRaisesRegex(contract.Invalid, 'history changed during readback'):
            self.append(readback=changed_history)
        self.assertEqual(self.sign_calls, [1])

    def test_incumbent_pass_is_not_a_native_pilot_pass(self):
        record = {'schema': contract.SCHEMA, 'tuple': self.current, 'route': 'incumbent-fixture',
                  'id': 'e' * 32, 'started_at': TIME(-10), 'completed_at': TIME(-2),
                  'rubric_sha256': bridge.RUBRIC_HASH, 'capture_sha256': 'f' * 64, 'p3': [],
                  'report': self.publication['report']}
        body = contract.MARKER + contract.canonical(self.sign(record, 1)).decode()
        self.publish(1, self.current['head_sha'], body)
        current, _ = contract.choose_record(contract.signed_records(self.read, 38), self.current,
                                            NOW, None, keys=contract.review_keys(POLICY))
        self.assertEqual(current, record)
        with self.assertRaisesRegex(contract.Invalid, 'not incumbent admission'):
            self.app(current)
        with self.assertRaisesRegex(contract.Invalid, 'replay or same-head'):
            self.append()
        self.assertEqual(self.sign_calls, [1])


if __name__ == '__main__':
    unittest.main()

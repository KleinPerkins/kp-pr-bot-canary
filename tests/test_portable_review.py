import json
import subprocess
import os
import socket
import socketserver
import stat
import subprocess
import os
import socket
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import review_runner as runner
import review_broker as broker
import review_followups as followups

contract = runner.contract


def target():
    return {'repository': 'KleinPerkins/kp-pr-bot-canary', 'repository_id': 1297059298, 'pr': 2, 'pr_node_id': 'PR_2',
            'head_sha': 'a' * 40, 'base_sha': 'b' * 40, 'merge_base_sha': 'c' * 40,
            'diff_sha256': 'd' * 64, 'policy_sha256': 'e' * 64}


def finding(severity):
    return {'id': 'empty-input', 'path': 'calc.py', 'line': 2, 'severity': severity,
            'title': 'Handle empty input', 'trigger': 'Call calc with an empty list',
            'observed': 'The example prints an unexpected hint',
            'expected': 'The example prints the documented message',
            'consequence': 'The example is confusing', 'acceptance': 'Run the empty-input test'}


def report(severity=None, coverage='complete', resolutions=None):
    return {'coverage': coverage, 'summary': 'Inspected the patch',
            'findings': [finding(severity)] if severity else [], 'resolutions': resolutions or []}


def record(value, current=None):
    return {'schema': contract.SCHEMA, 'id': '1' * 32, 'tuple': current or target(), 'route': 'test',
            'started_at': contract.utc(), 'completed_at': contract.utc(), 'capture_sha256': 'b' * 64,
            'rubric_sha256': contract.digest(contract.RUBRIC.encode()), 'report': value,
            'p3': contract.pending_p3([], value)}


def comment(value, identity):
    stamp = contract.utc()
    return {'id': identity, 'created_at': stamp, 'updated_at': stamp,
            'user': {'id': runner.creation.OWNER_ID, 'type': 'User'},
            'body': contract.MARKER + contract.canonical(value).decode()}


class ReviewContractTests(unittest.TestCase):
    def test_only_signed_review_enters_protected_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / 'runner'
            subprocess.run([contract.SSH_KEYGEN, '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
            keys = contract.review_keys({'portable_review_signers': {
                'canary': ' '.join(key.with_suffix('.pub').read_text().split()[:2])}})
            current = target()
            review = record(report('P3'), current)
            signed = contract.sign_record(review, 'canary', key, 1)
            verified = comment(signed, 1)
            now = datetime.now(timezone.utc)
            result, _ = contract.choose_record([verified], current, now, runner.creation.OWNER_ID, keys=keys)
            self.assertEqual(result, review)
            for invalid in (comment(review, 1), comment(signed, 2),
                            comment(dict(signed, record=dict(review, route='other')), 1)):
                with self.assertRaises(contract.Invalid):
                    contract.choose_record([invalid], current, now, runner.creation.OWNER_ID, keys=keys)
            with self.assertRaises(contract.Invalid):
                contract.choose_record([verified], dict(current, head_sha='f' * 40), now,
                                       runner.creation.OWNER_ID, keys=keys)

    def test_signed_history_uses_only_protected_refs(self):
        api = Mock()
        policy = {'portable_review_signers': {'canary': 'ssh-ed25519 ' + 'A' * 68},
                  'portable_review_tag_writer': 23, 'portable_review_tag_ruleset': 24,
                  'portable_review_tag_ruleset_revision': '2026-12-05T08:00:00Z'}
        rules = {'id': 24, 'target': 'tag', 'enforcement': 'active', 'updated_at': '2026-12-05T08:00:00Z',
                 'conditions': {'ref_name': {'include': ['refs/tags/dev-review/*/*'], 'exclude': []}},
                 'bypass_actors': [{'actor_id': 23, 'actor_type': 'Integration', 'bypass_mode': 'always'}],
                 'rules': [{'type': name} for name in ('creation', 'update', 'deletion')]}
        api.call.side_effect = [rules, []]
        self.assertEqual(runner.review_records(api, '/repos/KleinPerkins/kp-pr-bot-canary', 2, policy), [])
        self.assertEqual([args.args[1] for args in api.call.call_args_list],
                         ['/repos/KleinPerkins/kp-pr-bot-canary/rulesets/24',
                          '/repos/KleinPerkins/kp-pr-bot-canary/git/matching-refs/tags/dev-review/2/'])
        redacted = {key: value for key, value in rules.items() if key != 'bypass_actors'}
        api.call.side_effect = [redacted, []]
        self.assertEqual(runner.review_records(api, '/repos/KleinPerkins/kp-pr-bot-canary', 2, policy), [])
        policy['portable_review_tag_ruleset_revision'] = '2026-12-05T09:23:48.478-08:00'
        api.call.side_effect = [dict(redacted, updated_at='2026-12-05T17:23:48.478Z'), []]
        self.assertEqual(runner.review_records(api, '/repos/KleinPerkins/kp-pr-bot-canary', 2, policy), [])
        for changed in (dict(rules, bypass_actors=[], updated_at='2026-12-05T17:23:48.478Z'),
                        dict(redacted, updated_at='2026-12-05T17:23:48.479Z')):
            api.call.side_effect = [changed]
            with self.assertRaisesRegex(contract.Invalid, 'protections'):
                runner.review_records(api, '/repos/KleinPerkins/kp-pr-bot-canary', 2, policy)

    def test_broker_rejects_caller_selected_review_bytes(self):
        client, server = socket.socketpair()
        with tempfile.TemporaryDirectory() as tmp, client, server:
            client.sendall(b'{"pr":2,"routes":[],"report":{"coverage":"complete"}}\n')
            service = Mock(author_uid=os.getuid(), state=Path(tmp), routes=[])
            with patch.object(broker, 'review') as invoke:
                broker.Request(server, None, service)
            self.assertEqual(client.recv(128), b'"unavailable"\n')
            invoke.assert_not_called()

    def test_broker_installation_writes_are_limited_to_review_refs(self):
        installation = broker.Installation('KleinPerkins/kp-pr-bot-canary', 42, 73, None)
        with patch.object(installation, 'installation_token') as token:
            for verb, path in (('POST', '/repos/KleinPerkins/kp-pr-bot-canary/pulls'),
                               ('PATCH', '/repos/KleinPerkins/kp-pr-bot-canary/git/refs/tags/dev-review/2/1'),
                               ('GET', '/repos/KleinPerkins/other')):
                with self.assertRaises(ValueError):
                    installation.call(verb, path)
        token.assert_not_called()

    def test_signed_broker_requires_distinct_local_model_peer(self):
        for route in ({'kind': 'local'}, {'kind': 'local-socket', 'service_uid': 502}):
            with self.assertRaises(ValueError):
                broker.protected_route(route, author_uid=502)
        route = {'kind': 'local-socket', 'service_uid': 503}
        self.assertEqual(broker.protected_route(route, author_uid=502), route)

    def test_local_model_peer_checked_before_request_bytes(self):
        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)
        with patch.object(runner.socket, 'socket', return_value=connection), \
             patch.object(runner, 'peer_uid', return_value=502), \
             patch.object(runner.http.client, 'HTTPConnection') as http:
            with self.assertRaisesRegex(contract.Invalid, 'identity differs'):
                runner.local_socket_response({'socket': '/tmp/reviewer.sock', 'service_uid': 503,
                                              'timeout': 5}, b'review packet', Mock())
        http.assert_not_called()

    def test_shared_calibration(self):
        for scenario, data, expected in [
            ('clean', report(), 'pass'), ('style only', report(), 'pass'),
            ('minor', report('P3'), 'pass'), ('material', report('P2'), 'fail'),
            ('critical', report('P0'), 'fail'), ('high', report('P1'), 'fail'),
            ('missing context', report(coverage='incomplete'), 'incomplete')]:
            with self.subTest(scenario=scenario):
                self.assertEqual(contract.verdict(contract.validate_report(data)), expected)

    def test_p3_queue_survives_and_can_be_resolved_without_blocking(self):
        first = record(report('P3'))
        second = record(report(), dict(target(), head_sha='9' * 40))
        second['p3'] = first['p3']
        now = datetime.now(timezone.utc)
        chosen, _ = contract.choose_record([comment(first, 1), comment(second, 2)],
                                           second['tuple'], now, runner.creation.OWNER_ID)
        self.assertEqual(chosen['p3'], first['p3'])
        second['report']['resolutions'] = [{'id': 'empty-input', 'evidence': 'The example now matches the guide.'}]
        second['p3'] = []
        chosen, _ = contract.choose_record([comment(first, 1), comment(second, 2)],
                                           second['tuple'], now, runner.creation.OWNER_ID)
        self.assertEqual(chosen['p3'], [])

    def test_finding_must_stand_alone(self):
        data = report('P3')
        data['findings'][0]['acceptance'] = ''
        with self.assertRaises(contract.Invalid):
            contract.validate_report(data)

    def test_blockers_survive_switching_reviewers_and_revisions(self):
        first = record(report('P2'))
        current = dict(target(), head_sha='f' * 40)
        clear = record(report(), current)
        now = datetime.now(timezone.utc)
        with self.assertRaisesRegex(contract.Invalid, 'earlier blocking'):
            contract.choose_record([comment(first, 1), comment(clear, 2)], current, now,
                                   runner.creation.OWNER_ID)
        clear['report']['resolutions'] = [{'id': 'empty-input', 'evidence': 'The new branch handles empty input.'}]
        chosen, blockers = contract.choose_record([comment(first, 1), comment(clear, 2)], current,
                                                   datetime.now(timezone.utc), runner.creation.OWNER_ID)
        self.assertEqual(chosen, clear)
        self.assertEqual(blockers, [])

    def test_rejects_stale_and_untrusted_records(self):
        entry = comment(record(report('P3')), 5)
        with self.assertRaises(contract.Invalid):
            contract.choose_record([entry], dict(target(), base_sha='9' * 40),
                                   datetime.now(timezone.utc), runner.creation.OWNER_ID)
        entry['user']['id'] = 0
        with self.assertRaises(contract.Invalid):
            contract.choose_record([entry], target(), datetime.now(timezone.utc), runner.creation.OWNER_ID)


class BrokerStaleSocketTests(unittest.TestCase):
    """The broker unlinks only a verified stale socket before binding (TASK-7)."""

    def test_stale_socket_without_listener_is_unlinked_and_bind_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'broker.sock'
            # A prior run left a socket file behind with no listener (post-reboot stale socket).
            stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stale.bind(str(path))
            stale.close()
            self.assertTrue(path.exists())
            self.assertTrue(stat.S_ISSOCK(path.lstat().st_mode))
            broker._remove_stale_socket(path)
            self.assertFalse(path.exists())
            # The bind now succeeds where it previously failed with EADDRINUSE.
            server = socketserver.UnixStreamServer(str(path), broker.Request)
            try:
                self.assertTrue(path.exists())
            finally:
                server.server_close()
                path.unlink(missing_ok=True)

    def test_live_socket_with_listener_is_not_unlinked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'broker.sock'
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(1)
            try:
                broker._remove_stale_socket(path)
                # A live listener owns the socket; it must survive untouched.
                self.assertTrue(path.exists())
                self.assertTrue(stat.S_ISSOCK(path.lstat().st_mode))
            finally:
                listener.close()
                path.unlink(missing_ok=True)

    def test_non_socket_file_is_left_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'not-a-socket'
            path.write_text('inert fixture\n')
            broker._remove_stale_socket(path)
            # Only sockets are ever unlinked; a regular file is left for the bind to fail closed.
            self.assertTrue(path.exists())

    def test_missing_socket_path_is_a_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'absent.sock'
            broker._remove_stale_socket(path)
            self.assertFalse(path.exists())


class ReviewRunnerTests(unittest.TestCase):
    def test_freeze_reads_the_released_canary_policy_from_base(self):
        policy = (SCRIPTS.parent / '.github' / 'review-enrollments.json').read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()

            def git(*args):
                return subprocess.check_output(
                    ['/usr/bin/git', '-C', str(root), '-c', 'core.hooksPath=/dev/null',
                     '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', *args]
                ).decode().strip()

            git('init', '-q', '--template=')
            git('remote', 'add', 'origin', 'https://github.com/' + runner.creation.REPOSITORY + '.git')
            (root / '.github').mkdir()
            (root / '.github' / 'review-enrollments.json').write_bytes(policy)
            (root / 'AGENTS.md').write_text('Review the synthetic fixture.\n')
            (root / 'fixture.txt').write_text('before\n')
            git('add', '-A')
            git('commit', '-qm', 'Base')
            base = git('rev-parse', 'HEAD')
            (root / 'fixture.txt').write_text('after\n')
            git('commit', '-qam', 'Candidate')
            head = git('rev-parse', 'HEAD')

            packet = runner.freeze(root, runner.creation.REPOSITORY,
                                   {'head': {'sha': head}, 'number': 2, 'node_id': 'PR_2'}, base, [])
            self.assertEqual(packet['tuple']['policy_sha256'], contract.digest(policy))
            self.assertEqual(packet['tuple']['head_sha'], head)
            self.assertEqual(packet['tuple']['base_sha'], base)
            self.assertIn('+after', packet['untrusted_candidate_diff'])

    def test_command_dispatch_observes_process_and_returns_direct_report(self):
        route = {'kind': 'agent', 'argv': [sys.executable, '-c',
                 'import json,sys; assert "packet" in json.load(sys.stdin); print('
                 + repr(json.dumps(report('P3'))) + ')'], 'timeout': 5}
        stages = []
        result, _ = runner.invoke(route, {}, contract.RUBRIC, stages.append)
        self.assertEqual(result, report('P3'))
        self.assertEqual(stages, ['process_started', 'report_returned'])

    def test_local_adapter_uses_loopback_and_requires_completed_output(self):
        route = {'kind': 'local', 'port': 5123, 'model': 'fixture', 'timeout': 5}
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = contract.canonical({'choices': [
            {'finish_reason': 'stop', 'message': {'content': json.dumps(report())}}]})
        opener = Mock()
        opener.open.return_value = response
        stages = []
        with patch.object(runner.urllib.request, 'build_opener', return_value=opener):
            self.assertEqual(runner.invoke(route, {}, contract.RUBRIC, stages.append)[0], report())
        self.assertEqual(opener.open.call_args.args[0].full_url, 'http://127.0.0.1:5123/v1/chat/completions')
        self.assertEqual(stages, ['local_request_started', 'service_acknowledged', 'report_returned'])
        sent = json.loads(opener.open.call_args.args[0].data)
        self.assertEqual(sent['response_format']['json_schema']['schema'], contract.REPORT_SCHEMA)

    def test_fallback_runs_on_transport_failure_only(self):
        current = target()
        owner = {'id': runner.creation.OWNER_ID, 'type': 'User'}
        api = Mock()
        api.call.side_effect = lambda method, path, payload=None: (
            {'body': payload['body'], 'user': owner} if method == 'POST' else owner)
        routes = [{'name': 'first', 'repository_id': current['repository_id']},
                  {'name': 'second', 'repository_id': current['repository_id']}]
        for attempts, expected, count in [
            ([OSError(), (report('P3'), b'fixture')], 'pass', 2),
            ([(report('P2'), b'fixture')], 'fail', 1),
            ([OSError(), OSError()], 'unavailable', 2)]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp,                     patch.object(runner, 'target', return_value=({'user': owner}, current['base_sha'])),                     patch.object(runner, 'freeze', return_value={'tuple': current}.copy()) as freeze,                     patch.object(runner, 'base_review_policy', return_value={}), patch.object(runner, 'page_comments', return_value=[]),                     patch.object(runner, 'invoke', side_effect=attempts) as invoke:
                freeze.side_effect = lambda *args: {'tuple': current}
                self.assertEqual(runner.capture(api, Path(tmp), None, current['repository'], 2, routes, []),
                                 expected)
                self.assertEqual(invoke.call_count, count)


class P3IssuesTests(unittest.TestCase):
    def test_main_push_selects_a_squashed_pr_even_when_it_is_not_the_tip(self):
        before, merged, revision = 'c' * 40, 'd' * 40, 'e' * 40
        event = {'ref': 'refs/heads/main', 'deleted': False, 'before': before, 'after': revision}
        matching = {'number': 2, 'merged_at': 'now', 'merge_commit_sha': merged,
                    'base': {'ref': 'main'}}
        api = Mock()
        api.pages.side_effect = [
            [{'sha': merged}, {'sha': revision}],
            [matching, matching, dict(matching, number=3, merged_at=None),
             dict(matching, number=4, base={'ref': 'other'})],
            [dict(matching, number=5)],
        ]
        self.assertEqual(followups.pushed_merge_numbers(api, event, revision), [2])
        prefix = '/repos/' + followups.app.REPOSITORY
        self.assertEqual(api.pages.call_args_list[0].args, (prefix + f'/compare/{before}...{revision}',))
        self.assertEqual(api.pages.call_args_list[0].kwargs, {'key': 'commits'})
        self.assertEqual([call.args[0] for call in api.pages.call_args_list[1:]],
                         [prefix + f'/commits/{merged}/pulls', prefix + f'/commits/{revision}/pulls'])

    def test_push_rejects_unbound_refs_and_revisions(self):
        revision = 'e' * 40
        event = {'ref': 'refs/heads/main', 'deleted': False, 'before': 'd' * 40, 'after': revision}
        api = Mock()
        for invalid in (dict(event, ref='refs/heads/other'), dict(event, deleted=True),
                        dict(event, after='f' * 40), dict(event, before='0' * 40)):
            with self.subTest(event=invalid), self.assertRaises(followups.contract.Invalid):
                followups.pushed_merge_numbers(api, invalid, revision)
        api.pages.assert_not_called()

    def test_issue_is_actionable_and_retries_deduplicate_closed_issues(self):
        api = Mock()
        api.request.side_effect = [{'number': 2}, {'number': 42}, {'number': 2}]
        approved = record(report('P3'))
        with patch.object(followups, 'approved_record', return_value=approved),                 patch.object(followups, 'permalink', return_value='https://example.invalid/blob/a/calc.py#L2'):
            api.pages.return_value = []
            self.assertEqual(followups.file_issues(api, 2), 1)
            body = api.request.call_args.args[2]['body']
            self.assertIn('Run the empty-input test', body)
            self.assertIn('When it happens', body)
            self.assertIn('calc.py#L2', body)
            api.pages.return_value = [{'body': body, 'state': 'closed'}]
            self.assertEqual(followups.file_issues(api, 2), 0)


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Capture and sign reviews under a Unix identity separate from the PR author."""
import argparse
import base64
import importlib.util
import os
import socket
import socketserver
import stat
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('review_runner', ROOT / 'review_runner.py')
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)
contract = runner.contract
require = contract.require

GIT_ENV = {
    'PATH': '/usr/bin:/bin',
    'HOME': '/nonexistent',
    'LANG': 'C',
    'GIT_CONFIG_NOSYSTEM': '1',
    'GIT_CONFIG_GLOBAL': os.devnull,
    'GIT_TERMINAL_PROMPT': '0',
}
TRUSTED_SOURCES = ('review_broker.py', 'review_contract.py', 'review_runner.py',
                   'create_review_pr.py', 'local_review.py')


def controlled_path(path):
    resolved = path.resolve(strict=True)
    for entry in (resolved, *resolved.parents):
        info = entry.stat()
        sticky = stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        require(info.st_uid in (0, os.getuid()) and (not info.st_mode & 0o022 or sticky),
                'broker path is writable by another identity')
    return resolved


def git(repo, *args):
    return subprocess.check_output(
        ['/usr/bin/git', '-C', str(repo), '-c', 'core.hooksPath=' + os.devnull,
         '-c', 'protocol.file.allow=never', '-c', 'submodule.recurse=false', *args],
        env=GIT_ENV, stderr=subprocess.DEVNULL, timeout=90,
    )


def base64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=')


class Installation:
    """Use the broker App installation, with no access to the author's credentials."""

    def __init__(self, repository, app_id, installation_id, key):
        self.prefix = '/repos/' + repository
        self.app_id, self.installation_id, self.key = app_id, installation_id, key
        self.token, self.refresh_at = None, 0

    @staticmethod
    def request(method, path, token, payload=None):
        headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                   'X-GitHub-Api-Version': '2022-11-28'}
        data = None if payload is None else contract.canonical(payload)
        if data is not None:
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request('https://api.github.com' + path, method=method,
                                         headers=headers, data=data)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), runner.NoRedirect())
        with opener.open(request, timeout=30) as response:
            raw = response.read(2_000_001)
        require(len(raw) <= 2_000_000, 'GitHub response exceeds the broker limit')
        return contract.parse(raw) if raw else None

    def installation_token(self):
        if self.token is None or time.monotonic() >= self.refresh_at:
            now = int(time.time())
            claims = contract.canonical({'iat': now - 60, 'exp': now + 300, 'iss': self.app_id})
            payload = base64url(b'{"alg":"RS256","typ":"JWT"}') + b'.' + base64url(claims)
            signature = subprocess.check_output(['/usr/bin/openssl', 'dgst', '-sha256',
                                                  '-sign', str(self.key)], input=payload,
                                                 stderr=subprocess.DEVNULL, timeout=15)
            jwt = (payload + b'.' + base64url(signature)).decode('ascii')
            token = self.request('POST', f'/app/installations/{self.installation_id}/access_tokens', jwt,
                                 {'repository_ids': [runner.creation.REPOSITORY_ID],
                                  'permissions': {'contents': 'write', 'pull_requests': 'read'}})
            require(isinstance(token.get('token'), str), 'broker installation did not issue a token')
            self.token, self.refresh_at = token['token'], time.monotonic() + 45 * 60
        return self.token

    def call(self, method, path, payload=None):
        require(path == self.prefix or path.startswith(self.prefix + '/'),
                'broker GitHub request escaped its repository')
        if method != 'GET':
            require(method == 'POST' and isinstance(payload, dict)
                    and path in (self.prefix + '/git/refs', self.prefix + '/git/tags'),
                    'broker GitHub write is outside review publication')
            if path.endswith('/git/refs'):
                name = payload.get('ref', '').removeprefix('refs/tags/')
            else:
                name = payload.get('tag')
            require(contract.matching(name, r'dev-review/[1-9][0-9]{0,8}/[1-9][0-9]?'),
                    'broker cannot write outside the protected review namespace')
        return self.request(method, path, self.installation_token(), payload)


def protected_route(route, author_uid):
    route = route.copy()
    kind = route['kind']
    if kind == 'codex':
        route['cli'] = str(controlled_path(Path(route['cli'])))
        profile = controlled_path(Path(route['profile']))
        require(profile.is_dir() and profile.stat().st_uid == os.getuid()
                and profile.stat().st_mode & 0o077 == 0, 'broker reviewer profile must be private')
        route['profile'] = str(profile)
    elif kind == 'agent':
        route['argv'] = [str(controlled_path(Path(route['argv'][0]))), *route['argv'][1:]]
    else:
        require(kind == 'local-socket' and route['service_uid'] != author_uid,
                'broker requires a local model peer outside the author identity')
    return route


def select_routes(routes, names):
    known = {route['name']: route for route in routes}
    require(isinstance(names, list) and len(names) <= len(routes)
            and all(isinstance(name, str) and name in known for name in names),
            'unknown protected reviewer route')
    require(len(set(names)) == len(names), 'duplicate reviewer route')
    selected = [known[name] for name in names] if names else routes
    require(sum(route['timeout'] for route in selected) <= 3300, 'broker review deadline exceeds client window')
    return selected


def review(api, state, repository, number, routes, signing, author_uid):
    pr, base = runner.target(api, repository, number)
    runner.creation.owner(pr['user'])
    head = pr['head']['sha']
    require(all(contract.matching(value, r'[0-9a-f]{40}') for value in (head, base)),
            'invalid Git revisions')
    # Clone from the fixed public GitHub repository, never from an author path or URL.
    with tempfile.TemporaryDirectory(prefix='candidate-', dir=state) as scratch:
        repo = Path(scratch)
        git(repo, 'init', '-q', '--template=')
        git(repo, 'remote', 'add', 'origin', 'https://github.com/' + repository + '.git')
        git(repo, 'fetch', '--no-tags', 'origin', 'refs/heads/main', f'refs/pull/{number}/head')
        git(repo, 'cat-file', '-e', base + '^{commit}')
        git(repo, 'cat-file', '-e', head + '^{commit}')
        for file in TRUSTED_SOURCES:
            require(git(repo, 'show', base + ':scripts/' + file) == (ROOT / file).read_bytes(),
                    'installed broker source differs from protected main')
        policy = runner.base_review_policy(repo, base)
        require(policy.get('portable_review_tag_writer') == api.app_id,
                'broker App differs from protected review tag writer')
        # A fresh repository has no checkout hooks, credential helpers, or filters.
        git(repo, 'checkout', '--detach', '-q', head)
        return runner.capture(api, state, repo, repository, number, routes, [], signing=signing, expected=(base, head),
                              validate_route=lambda route: protected_route(route, author_uid))


class Request(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        result = 'unavailable'
        try:
            require(runner.peer_uid(self.request) == self.server.author_uid, 'broker peer is not authorized')
            payload = contract.parse(self.rfile.readline(1024))
            require(isinstance(payload, dict) and set(payload) == {'pr', 'routes'}
                    and type(payload['pr']) is int and 0 < payload['pr'] < 10**9,
                    'broker accepts only a pull request number and enrolled route names')
            routes = select_routes(self.server.routes, payload['routes'])
            result = review(self.server.api, self.server.state, self.server.repository,
                            payload['pr'], routes, self.server.signing, self.server.author_uid)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
                runner.legacy.CaptureError):
            runner.status_log(self.server.state, stage='broker_rejected')
        try:
            self.wfile.write(contract.canonical(result) + b'\n')
        except OSError:
            pass


def _remove_stale_socket(path):
    """Unlink a verified stale broker socket so a fresh bind can succeed.

    A prior run that exited without cleanup can leave a socket file behind; a
    reboot makes this recur because the bind then fails before the server's own
    cleanup ever runs. Only the expected socket path is considered, and only when
    it is a socket with no live listener. A live listener, a non-socket file, or
    any other condition is left untouched so the bind fails closed.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(info.st_mode):
        return
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        if probe.connect_ex(str(path)) != 0:
            path.unlink()
    finally:
        probe.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True, choices=(runner.creation.REPOSITORY,))
    parser.add_argument('--author-uid', type=int, required=True)
    parser.add_argument('--socket-gid', type=int, required=True)
    parser.add_argument('--socket', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--key-id', required=True)
    parser.add_argument('--key', type=Path, required=True)
    parser.add_argument('--app-id', type=int, required=True)
    parser.add_argument('--installation-id', type=int, required=True)
    parser.add_argument('--app-key', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0 and args.author_uid > 0 and args.author_uid != os.getuid(),
            'broker must run as a separate non-root identity')
    require(contract.matching(args.key_id, r'[A-Za-z0-9_.-]{1,64}'), 'invalid signing identity')
    for file in TRUSTED_SOURCES:
        controlled_path(ROOT / file)
    state = controlled_path(runner.private_state(args.state))
    key = controlled_path(args.key)
    app_key = controlled_path(args.app_key)
    require(app_key.is_file() and app_key.stat().st_uid == os.getuid()
            and app_key.stat().st_mode & 0o077 == 0
            and args.app_id > 0 and args.installation_id > 0, 'invalid broker App identity')
    routes = runner.config(controlled_path(args.config))
    require(args.socket_gid > 0 and args.socket_gid in {os.getgid(), *os.getgroups()},
            'broker must belong to the enrolled socket group')
    socket_path = controlled_path(args.socket.parent) / args.socket.name
    require(socket_path.parent.stat().st_uid == os.getuid(), 'broker must own the socket directory')
    _remove_stale_socket(socket_path)
    with socketserver.UnixStreamServer(str(socket_path), Request) as server:
        try:
            # File permissions reject other users before they enter the request queue.
            os.chown(socket_path, -1, args.socket_gid)
            socket_path.chmod(0o660)
            server.author_uid = args.author_uid
            server.repository = args.repository
            server.state = state
            server.api = Installation(args.repository, args.app_id, args.installation_id, app_key)
            server.routes = routes
            server.signing = (args.key_id, key)
            server.serve_forever()
        finally:
            socket_path.unlink(missing_ok=True)


if __name__ == '__main__':
    main()

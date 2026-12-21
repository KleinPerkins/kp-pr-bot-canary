"""Prepare immutable review input from objects, never from a candidate checkout."""
from hashlib import sha1, sha256
from pathlib import PurePosixPath
import re

INSTRUCTIONS = '.github/native-review.md'
OID = re.compile(r'[0-9a-f]{40}\Z')
RAW_OID = re.compile(rb'[0-9a-f]{40}\Z')
RAW_ENTRY = re.compile(
    rb':([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([ADTUXB]|M\d{0,3}|[CR]\d{1,3})\Z')
REGULAR = {b'100644', b'100755'}
GIT_KINDS = {b'040000': b'tree', b'100644': b'blob', b'100755': b'blob',
             b'120000': b'blob', b'160000': b'commit'}
ZERO = b'0' * 40
MAX_FILES = 300
MAX_TREE_ENTRIES = 20000
MAX_BLOB = 1 << 20
DIFF_OPTIONS = ('--no-ext-diff', '--no-textconv', '--no-color', '--ignore-submodules=none')


class ScopeError(ValueError):
    pass


class UnsupportedScope(ScopeError):
    """Authentic Git data outside the review's supported scope."""


def need(condition, reason):
    if not condition:
        raise ScopeError(reason)


def support(condition, reason):
    if not condition:
        raise UnsupportedScope(reason)


def text(raw, reason):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise UnsupportedScope(reason) from error


def git_path(raw):
    value = text(raw, 'non-UTF8 Git path')
    support(len(value) <= 400 and '\\' not in value and all(32 <= ord(ch) and ord(ch) != 127 for ch in value),
            'unsupported Git path')
    return path(value)


def path(value):
    need(type(value) is str and 0 < len(value) <= 400 and '\\' not in value
         and all(32 <= ord(ch) and ord(ch) != 127 for ch in value), 'invalid repository path')
    logical = PurePosixPath(value)
    need(not logical.is_absolute() and logical.parts and '..' not in logical.parts
         and logical.as_posix() == value, 'invalid repository path')
    return value


def blob(git, oid):
    need(type(oid) is str and OID.fullmatch(oid), 'invalid blob identity')
    size = git('--no-replace-objects', 'cat-file', '-s', oid).strip()
    need(size.isdigit() and size == (size.lstrip(b'0') or b'0'), 'invalid Git object size')
    support(len(size) <= 7 and int(size) <= MAX_BLOB, 'oversized source blob')
    raw = git('--no-replace-objects', 'cat-file', 'blob', oid)
    header = f'blob {len(raw)}\0'.encode()
    need(len(raw) == int(size) and sha1(header + raw, usedforsecurity=False).hexdigest() == oid,
         'source does not match Git blob')
    support(b'\0' not in raw, 'nontext source')
    return text(raw, 'non-UTF8 source')


def tree_entry(row):
    meta, separator, name = row.partition(b'\t')
    parts = meta.split(b' ')
    need(separator and len(parts) == 3, 'invalid source tree record')
    mode, kind, oid = parts
    need(GIT_KINDS.get(mode) == kind and RAW_OID.fullmatch(oid), 'invalid source tree record')
    return mode, oid.decode(), name


def context(git, revision, filename):
    need(type(revision) is str and OID.fullmatch(revision), 'invalid context revision')
    path(filename)
    row = git('--no-replace-objects', '--literal-pathspecs', 'ls-tree', '-z', revision, '--', filename)
    support(row, 'trusted Git context is absent')
    mode, oid, name = tree_entry(row)
    need(name == filename.encode() + b'\0', 'context must be exactly one Git entry')
    support(mode in REGULAR, 'context must be a regular Git blob')
    return blob(git, oid)


def catalog(git, revision):
    """Discover all immutable text-candidate paths, including unchanged context."""
    need(type(revision) is str and OID.fullmatch(revision), 'invalid catalog revision')
    raw = git('--no-replace-objects', 'ls-tree', '-r', '-z', revision)
    rows = raw.split(b'\0')
    need(rows.pop() == b'', 'truncated source tree')
    support(len(rows) <= MAX_TREE_ENTRIES, 'oversized source tree')
    entries = {}
    for row in rows:
        mode, oid, name = tree_entry(row)
        name = git_path(name)
        need(name not in entries, 'duplicate source tree record')
        entries[name] = oid if mode in REGULAR else None
    return entries



def discover(git, base, head):
    """Accept an object-only Git reader in the trusted repository."""
    need(all(type(oid) is str and OID.fullmatch(oid) for oid in (base, head)) and base != head,
         'exact distinct base and head commits required')
    bases = git('--no-replace-objects', 'merge-base', '--all', base, head).strip().split(b'\n')
    need(all(RAW_OID.fullmatch(row) for row in bases) and len(set(bases)) == len(bases), 'invalid merge-base output')
    support(len(bases) == 1, 'cannot identify one merge base')
    common = bases[0].decode()
    data = git('--no-replace-objects', 'diff', *DIFF_OPTIONS, '--raw', '-z', '--no-abbrev',
               '--binary', '--find-renames', common, head, '--')
    support(data, 'empty review inventory')
    raw, boundary, diff = data.partition(b'\0\0')
    fields = raw.split(b'\0')
    need(boundary and raw, 'invalid review inventory boundary')
    support(len(fields) <= 3 * MAX_FILES, 'oversized review inventory')
    entries, seen = [], set()
    fields = iter(fields)
    for record in fields:
        match = RAW_ENTRY.fullmatch(record)
        need(match, 'invalid raw change')
        old_mode, new_mode, old_oid, new_oid, code = match.groups()
        need(all(mode in GIT_KINDS or mode == b'000000' for mode in (old_mode, new_mode))
             and ((old_mode == b'000000') == (old_oid == ZERO))
             and ((new_mode == b'000000') == (new_oid == ZERO)), 'invalid raw Git modes or objects')
        need(len(code) == 1 or int(code[1:]) <= 100, 'invalid raw change score')
        support(code in (b'A', b'D', b'M') or code.startswith(b'R'),
                'unsupported raw change')
        need((old_oid == ZERO) == (code == b'A') and (new_oid == ZERO) == (code == b'D'),
             'invalid object for raw change status')
        support(old_mode in REGULAR | {b'000000'} and new_mode in REGULAR | {b'000000'},
                'change is not between regular Git blobs')
        first = next(fields, None)
        second = next(fields, None) if code.startswith(b'R') else first
        need(first is not None and second is not None, 'truncated review inventory')
        before, after = git_path(first), git_path(second)
        need(after not in seen, 'duplicate changed path inventory')
        support(len(entries) < MAX_FILES, 'oversized changed path inventory')
        seen.add(after)
        entries.append({'path': after, 'previous_path': before if code.startswith(b'R') else None,
                        'old_blob': None if old_oid == ZERO else old_oid.decode(),
                        'new_blob': None if new_oid == ZERO else new_oid.decode(),
                        'old_mode': old_mode.decode(), 'new_mode': new_mode.decode(),
                        'change': chr(code[0])})
    need(diff, 'missing patch for nonempty review inventory')
    support(len(diff) <= MAX_BLOB and not re.search(
        rb'^(?:GIT binary patch|Binary files .+ differ)$', diff, re.MULTILINE),
        'binary or oversized review diff')
    # Git emits raw records and patch sections in the order of the same diff queue.
    headers, *sections = re.split(rb'^diff --git ', diff, flags=re.MULTILINE)
    need(not headers and len(sections) == len(entries), 'patch sections differ from Git inventory')
    patches = {}
    for item, section in zip(entries, sections):
        _, marker, patch = section.partition(b'\n@@ ')
        patches[item['path']] = text((marker[1:] + patch).removesuffix(b'\n'), 'non-UTF8 review patch')
    instructions = context(git, base, INSTRUCTIONS)
    support(instructions.strip(), 'trusted review instructions are empty')
    return {
        'base_sha': base, 'head_sha': head, 'merge_base_sha': common,
        'diff_sha256': sha256(diff).hexdigest(), 'paths': sorted(entries, key=lambda row: row['path']),
        'source_catalog': {'base': catalog(git, common), 'head': catalog(git, head)},
        'trusted_instructions': instructions, 'untrusted_diff': text(diff, 'non-UTF8 review diff'), 'patches': patches,
    }

"""Bounded observation of stock Factory result files, not the action's review inputs."""
import os
import re
import stat
from contextlib import contextmanager

from native_exact import need
from review_evidence import MAX_REPORT_ROWS, _time, parse_json

MAX_RESULT = 262_144
ACTION_SHA = '035954f0d86a72304d87a75a8625aa34699e1274'
FILES = ('review_candidates.json', 'review_validated.json')
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', re.ASCII)


@contextmanager
def result_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def load(directory, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), 'rb') as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= MAX_RESULT,
             'stock result is not a bounded regular file')
        raw = stream.read(MAX_RESULT + 1)
        final = os.fstat(stream.fileno())
        need(len(raw) == info.st_size == final.st_size
             and (info.st_mtime_ns, info.st_ctime_ns) == (final.st_mtime_ns, final.st_ctime_ns),
             'stock result changed during collection')
    value = parse_json(raw, max_bytes=MAX_RESULT)
    need(type(value) is dict and type(value.get('version')) is int and value['version'] == 1,
         'unsupported stock result version')
    return value


def locator(row, head):
    path, line, start, side = (row[key] for key in ('path', 'line', 'startLine', 'side'))
    need(type(path) is str and 0 < len(path.encode()) <= 512 and '\\' not in path
         and all(ord(c) >= 32 and ord(c) != 127 for c in path)
         and all(part not in ('', '.', '..') for part in path.split('/'))
         and type(line) is int and 0 < line < 2**31
         and (start is None or type(start) is int and 0 < start <= line)
         and side in ('LEFT', 'RIGHT') and row['commit_id'] == head,
         'unqualified stock result locator')
    return path, line, start, side


def identifier(row):
    value = row.get('id')
    need(type(value) is str and IDENTIFIER.fullmatch(value) is not None,
         'missing or invalid stock result ID')
    return value


def finding(row):
    need(all(type(row.get(key)) is str and row[key].strip() for key in ('title', 'body', 'category'))
         and row.get('severity') in ('P0', 'P1', 'P2') and type(row.get('security')) is bool,
         'malformed stock finding')


def meta(result, target, timestamp, count):
    source = result['meta']
    need(type(source) is dict and type(source.get('prNumber')) is int
         and (source.get('repo'), source['prNumber'], source.get('headSha'), source.get('baseRef'))
         == (target['repository'], target['pr'], target['head_sha'], 'main'),
         'stock result belongs to another revision')
    return dict(version=result['version'], repository=source['repo'], pr=source['prNumber'],
                head_sha=source['headSha'], base_ref=source['baseRef'], at=source[timestamp], count=count)


def observe(path, target, started, closed):
    """Read originals from a directory created empty in the designated stock job."""
    try:
        with result_directory(path) as directory:
            candidate, validator = (load(directory, name) for name in FILES)
        rows, decisions = candidate['comments'], validator['results']
        need(type(rows) is list and type(decisions) is list
             and len(rows) == len(decisions) <= MAX_REPORT_ROWS, 'incomplete stock result coverage')
        summary = validator['reviewSummary']
        need(type(summary) is dict and type(summary.get('filesSkipped')) is list
             and not summary['filesSkipped'], 'stock validator omitted or skipped files')
        head = target['head_sha']
        for row in rows:
            finding(row)
        ids = [identifier(row) for row in rows]
        loci = [locator(row, head) for row in rows]
        need(len(set(ids)) == len(ids), 'ambiguous stock candidate IDs')
        for decision, expected_id, expected_locus in zip(decisions, ids, loci, strict=True):
            status = decision['status']
            need(status in ('approved', 'rejected'), 'unsupported stock validator disposition')
            key = 'comment' if status == 'approved' else 'candidate'
            other = 'candidate' if status == 'approved' else 'comment'
            need(other not in decision, 'ambiguous stock validator disposition')
            row = decision[key]
            need(locator(row, head) == expected_locus, 'stock validator disposition changed candidate locus')
            if status == 'rejected' and 'id' not in row:
                need(loci.count(expected_locus) == 1, 'ambiguous stock rejection without ID')
            else:
                need(identifier(row) == expected_id, 'stock validator disposition changed candidate ID')
            if status == 'approved':
                finding(row)
                need(row.get('outside_diff') is False
                     and all(type(row.get(key)) is str and row[key].strip() for key in ('why', 'verification')),
                     'stock approval is missing its review evidence')
            else:
                need(type(decision.get('reason')) is str and decision['reason'].strip(),
                     'missing stock rejection reason')
        candidates = meta(candidate, target, 'generatedAt', len(rows))
        completed = meta(validator, target, 'validatedAt', len(decisions))
        result = dict(candidates=candidates, validator=dict(completed, skipped=len(summary['filesSkipped'])))
        validate_projection(result,target,started,closed)
        return result
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        raise ValueError('stock result collection held') from None


def validate_projection(value, target, started, closed):
    need(type(value) is dict and value.keys() == {'candidates','validator'},'missing stock phase pair')
    sources = ('version','repository','pr','head_sha','base_ref','at','count')
    candidate,validator = value['candidates'],value['validator']
    for row, fields in ((candidate,set(sources)),(validator,set(sources)|{'skipped'})):
        need(type(row) is dict and row.keys() == fields and type(row['version']) is int
             and type(row['pr']) is int and type(row['count']) is int and 0 <= row['count'] <= MAX_REPORT_ROWS
             and (row['version'],row['repository'],row['pr'],row['head_sha'],row['base_ref'])
             == (1,target['repository'],target['pr'],target['head_sha'],'main'),'foreign stock phase metadata')
    need(type(validator['skipped']) is int and validator['skipped'] == 0
         and candidate['count'] == validator['count']
         and _time(started) <= _time(candidate['at']) <= _time(validator['at']) <= _time(closed),
         'stock results are incomplete or outside the designated step')

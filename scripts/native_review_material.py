"""Corroborate typed review coverage against independently selected source."""
import re

from native_review_diff import git_lines
from native_review_scope import need as require, path as canonical_path
import review_evidence as evidence


STRIP_ESCAPE = re.compile(r'\\([\\`*_[\]{}()|#!>~])')
CITATION = {'criterion', 'kind', 'at', 'path', 'line', 'source_line'}
CLEAN_VERDICT = '### 🟢 Looks good to merge'
TYPED = 'Factory evidence v1: '
LIMITS = {'source-unavailable', 'context-not-inspected', 'test-not-inspected', 'behavior-unverified'}


def bounded_text(value, limit):
    return type(value) is str and 0 < len(value) <= limit and value.strip() == value and value.isprintable()


def material_request(rows):
    require(type(rows) is list and 2 <= len(rows) <= 32, 'explicit bounded context and test material required')
    for row in rows:
        require(type(row) is dict and row.keys() == CITATION and row['kind'] in ('context', 'test')
                and row['at'] in ('base', 'head') and type(row['line']) is int and 0 < row['line'] <= 200000,
                'invalid checked material')
        canonical_path(row['path'])
        require(all(bounded_text(row[key], 400) for key in ('criterion', 'source_line')),
                'invalid checked material text')
    keys = {evidence.canonical(row) for row in rows}
    require(len(keys) == len(rows), 'selected material must be unique')
    return {evidence.canonical(row): row['criterion'] for row in rows}


def covers_changes(rows, manifest, patches):
    context = {(row['at'], row['path'], row['line']) for row in rows if row['kind'] == 'context'}
    for changed in manifest:
        if changed['change'] in ('M', 'R') and changed['old_mode'] != changed['new_mode']:
            return False
        name = changed['path']
        loci = patches.get(name)
        if loci and any(('base' if side == 'LEFT' else 'head', path, line) in context
                        for (side, line), path in loci.items()):
            continue
        if (loci == {} and changed['change'] == 'R' and changed['old_blob'] == changed['new_blob']
                and any(at == 'head' and path == name for at, path, _ in context)):
            continue
        return False
    return True


def encode_assessment(record):
    # Stock Markdown collapses runs of spaces before escaping; compact JSON has
    # no runs outside string values, so escape the runs before rendering.
    wire = re.sub(r' {2,}', lambda match: r'\u0020' * len(match[0]), evidence.canonical(record).decode())
    return TYPED + wire


def brief(text, rows):
    require(type(text) is str and 0 < len(text.encode()) <= 32_768, 'bounded frozen PR brief required')
    sections = {}
    for line in text.splitlines():
        if line.startswith('## '):
            header = line[3:].strip().casefold()
            require(header not in sections, 'ambiguous PR brief section')
            sections[header] = []
        elif sections and line.strip():
            sections[header].append(line.strip())
    required = ('goal and intent', 'linked specification / design decisions', 'acceptance criteria',
                'review context', 'validation performed')
    require(all(sections.get(key) for key in required), 'explicit PR brief sections required for assessment')
    selected = sections['acceptance criteria']
    require(all(line.startswith('- ') for line in selected), 'acceptance criteria must be explicit list items')
    criteria = {line[2:] for line in selected}
    require(len(criteria) == len(selected) and criteria == {row['criterion'] for row in rows}
            and all({row['kind'] for row in rows if row['criterion'] == criterion} == {'context', 'test'}
                    for criterion in criteria), 'each brief criterion needs explicit source and test material')


def assess(accepted_citations, visible, source, *, clean_lead=None):
    """Bind typed inspection and limitations with no free-form coverage claims."""
    lines = [line for line in visible.splitlines() if line != CLEAN_VERDICT]
    if clean_lead and lines and (lines[0] == clean_lead or lines[0].startswith(clean_lead + ' ')):
        lines[0] = lines[0][len(clean_lead):].lstrip()
    lines = [line for line in lines if line]
    try:
        require(len(lines) == 1 and lines[0].startswith(TYPED), 'missing explicit typed source assessment')
        decoded = STRIP_ESCAPE.sub(r'\1', lines[0][len(TYPED):])
        record = evidence.parse_json(decoded.encode())
        require(type(record) is dict and set(record) == {'checks', 'limitations'}
                and type(record['checks']) is list and len(record['checks']) <= len(accepted_citations)
                and type(record['limitations']) is list and len(record['limitations']) <= 32,
                'wrong typed coverage shape')
        criteria = set(accepted_citations.values())
        limits = set()
        for row in record['limitations']:
            require(type(row) is dict and set(row) == {'criterion', 'reason'}
                    and type(row['criterion']) is str and row['criterion'] in criteria
                    and type(row['reason']) is str and row['reason'] in LIMITS, 'unknown typed limitation')
            limits.add((row['criterion'], row['reason']))
        require(len(limits) == len(record['limitations']), 'repeated typed limitation')
        found = set()
        for row in record['checks']:
            require(type(row) is dict and row.keys() == CITATION | {'status'},
                    'unknown evidence field')
            key = evidence.canonical({field: row[field] for field in CITATION})
            require(key in accepted_citations and key not in found, 'foreign or repeated source citation')
            content = git_lines(source(row['at'], row['path']))
            require(row['line'] <= len(content) and content[row['line']-1].strip() == row['source_line'],
                    'typed citation differs from exact source')
            test = row['kind'] == 'test'
            require(row['status'] == ('inspected-not-run' if test else 'inspected'),
                    'unsupported inspection claim')
            found.add(key)
        gaps = []
        if limits:
            gaps.append('Published review declared a material limitation.')
        if found != set(accepted_citations):
            gaps.append('A selected criterion lacks an exact source or test citation.')
        return gaps, record['checks']
    except (ValueError, UnicodeError, KeyError):
        return ['Published coverage lacks the exact typed context and inspected test evidence.'], []

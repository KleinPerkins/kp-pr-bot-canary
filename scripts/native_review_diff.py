"""Verify a REST inline locus derives from a complete current textual PR diff."""
import re

from native_review_scope import need as require, path


HUNK = re.compile(r'@@ -(\d{1,8})(?:,(\d{1,8}))? \+(\d{1,8})(?:,(\d{1,8}))? @@(?: .*)?\Z')


def git_lines(text):
    # Git coordinates count LF only; CR and Unicode separators are source bytes.
    lines = text.split('\n')
    return lines[:-1] if lines[-1] == '' else lines


def loci(row, source, git_patch):
    name, status = path(row['filename']), row.get('status')
    old = path(row['previous_filename']) if status == 'renamed' else name
    patch = row.get('patch', '')
    require(status in ('added', 'removed', 'modified', 'renamed') and type(patch) is str and len(patch) <= 65536
            and (status == 'renamed') == ('previous_filename' in row), 'unsupported changed-file diff')
    expected = [row.get(k) for k in ('deletions', 'additions', 'changes')]
    require(all(type(n) is int and 0 <= n <= 65536 for n in expected)
            and expected[2] == sum(expected[:2]), 'invalid changed-file totals')
    old_text = '' if status == 'added' else source('base', old)
    new_text = '' if status == 'removed' else source('head', name)
    require(bool(patch) or (status == 'renamed' and old_text == new_text), 'textual diff is missing')
    provider = changed(patch, old_text, new_text)
    canonical = provider if patch == git_patch else changed(git_patch, old_text, new_text)
    require(provider == canonical, 'publication loci differ from the independent Git diff')
    require(expected[:2] == [sum(side == tag for side, _ in canonical) for tag in ('LEFT', 'RIGHT')],
            'publication totals differ from the independent Git diff')
    return {locus: old if locus[0] == 'LEFT' else name for locus in canonical}


def changed(patch, old_text, new_text):
    old_lines, new_lines = git_lines(old_text), git_lines(new_text)
    seen, position, remaining = set(), [1, 1], [0, 0]
    marker_allowed = False
    had_eof_marker = False
    for line in patch.split('\n') if patch else ():
        match = HUNK.fullmatch(line)
        if match:
            require(remaining == [0, 0], 'truncated diff hunk')
            starts = [int(match[1]), int(match[3])]
            remaining = [int(match[2] or '1'), int(match[4] or '1')]
            starts = [start if count else start+1 for start, count in zip(starts, remaining)]
            require(any(remaining) and all(new >= end and (not count or new > 0)
                                           for new, end, count in zip(starts, position, remaining)),
                    'invalid diff hunk range')
            require(old_lines[position[0]-1:starts[0]-1] == new_lines[position[1]-1:starts[1]-1],
                    'diff omits source changes before a hunk')
            position = starts
            marker_allowed = False
            continue
        if line == r'\ No newline at end of file' and marker_allowed:
            marker_allowed = False
            had_eof_marker = True
            continue
        require(line[:1] in ('+', '-', ' '), 'malformed diff hunk')
        for i, side, selected, prefix in ((0, 'LEFT', old_lines, '-'), (1, 'RIGHT', new_lines, '+')):
            if line[0] in (' ', prefix):
                n = position[i]
                require(remaining[i] > 0 and 0 < n <= len(selected) and selected[n-1] == line[1:],
                        'diff line differs from exact source')
                if line[0] == prefix:
                    seen.add((side, n))
                position[i] += 1
                remaining[i] -= 1
        marker_allowed = True
    require(remaining == [0, 0], 'incomplete diff')
    require(old_lines[position[0]-1:] == new_lines[position[1]-1:], 'diff omits source changes after the final hunk')
    require(had_eof_marker or not (old_text and new_text and old_text.endswith('\n') != new_text.endswith('\n')),
            'diff omits an end-of-file newline change')
    return seen

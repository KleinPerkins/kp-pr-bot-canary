"""Detached canary snapshot child. The protected reader and assignment are not enrolled."""
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone

REPO = 'KleinPerkins/kp-pr-bot-canary'
RID = 1297059298
API = 'https://api.github.com/repos/'+REPO
MAX = 38_000
PROFILE = 'canary-public-timer/v1'
OUTPUT = 'canary-provisional-observation/v1'
BEFORE_WORKFLOW = '.github/workflows/native-observer.yml'
AFTER_WORKFLOW = '.github/workflows/native-review.yml'
NOTICE = 'canary-first-observation/v1'


def need(condition):
    if not condition:
        raise ValueError('typed observation held')


def canonical(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def hash256(data):
    return hashlib.sha256(data).hexdigest()


def strict(data):
    def pairs(items):
        obj = dict(items)
        need(len(obj) == len(items))
        return obj
    return json.loads(data,object_pairs_hook=pairs)


def shape(value, fields):
    need(type(value) is dict and set(value) == set(fields.split()))


def oid(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{40}',value) is not None


def num(value):
    return type(value) is int and 1 <= value < 10**12


def utc(value):
    need(type(value) is str and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',value,re.ASCII) is not None)
    return datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def read_bytes(row, path, pin, pattern):
    need(row['path'] == path and row['type'] == 'file' and row['encoding'] == 'base64' and row['sha'] == pin
         and type(row['size']) is int and type(row['content']) is str and len(row['content']) <= 200)
    data = base64.b64decode(row['content'],validate=True)
    need(len(data) == row['size'] and base64.b64encode(data).decode() == row['content']
         and hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest() == pin)
    match = re.fullmatch(pattern,data)
    need(match is not None)
    return int(match[1])


TITLE = 'Reconcile the declared timeout with its assertion'
DETAIL = 'A timer uses a changed default.'
WHY = 'The existing expectation may no longer hold.'
VERIFY = 'Verify the timeout contract with the timer test.'
TIMER = b'# The documented timeout is five seconds.\nlimit = '
WEB = 'https://github.com/'+REPO


def publication(pr, head, base, run, observed, expected, summary_id, inline_id=None):
    """Reconstruct the one retained public timer profile, never serialize input prose."""
    state = dict(head=head,base=base,reviewed=[head],findings=[])
    material = [dict(kind=kind,at='head',path=path,line=line,source_line=source,
                     criterion='Review the timeout',status=status)
                for kind,path,line,source,status in (
                    ('context','timer.py',2,f'limit = {observed}','inspected'),
                    ('test','test_timer.py',1,f'assert configured_limit() == {expected}','inspected-not-run'))]
    typed = 'Factory evidence v1: '+canonical(dict(checks=material,limitations=[])).decode()
    evidence = re.sub(r'([\\`*_\[\]{}()|#!>~])',r'\\\1',typed)
    root = f'{WEB}/pull/{pr}'
    result, inline = 'clean',None
    rows = ['### 🟢 Looks good to merge',f'No issues found in `{head[:7]}`. '+evidence]
    if observed != expected:
        need(num(inline_id))
        url = f'{root}#discussion_r{inline_id}'
        finding = dict(id='timeout',title=TITLE,severity='P1',body=DETAIL,why=WHY,verification=VERIFY,
                       category='correctness',state='open',path='timer.py',line=2,side='RIGHT',startLine=None,
                       also_at=[],outside_diff=False,threadUrl=url,threadId=inline_id)
        state['findings'] = [dict(id='timeout',sev='P1',finding=finding,state='open',thread=inline_id,
                                  commentId=inline_id,url=url)]
        rows = ['### 🟡 Changes recommended',evidence,'**1 open finding** · `P1: 1`',f'- [{TITLE}]({url})']
        marker = canonical(dict(id='timeout',title=TITLE,sev='P1',cat='correctness',head=head)).decode()
        inline = (f'`P1` **{TITLE}**\n\n{DETAIL}\n\n<!-- droid-finding:v1 {marker} -->\n'
                  '<!-- factory-pr-inline-comment: run-type=droid-review -->')
        result = 'blocked'
    body = '\n'.join(['<!-- droid-review-summary:v1 -->',
                      f'<!-- droid-review-state:v1 {canonical(state).decode()} -->',*rows,
                      f'<!-- droid-review-completed:v1 head={head} run={run} attempt=1 -->'])
    return body,result,inline,f'{root}#issuecomment-{summary_id}'


def collect(req, read, profile_pin):
    """Read only fixed suffixes. The supervisor must independently authenticate profile and snapshots."""
    shape(req,'phase profile observer lineage')
    p,o,phase,lineage = req['profile'],req['observer'],req['phase'],req['lineage']
    need(phase in ('before','after') and hash256(canonical(p)) == profile_pin)
    shape(p,'schema repository repository_id pr node base head actor publisher base_timer_sha timer_sha test_sha prior workflow')
    need(p['schema'] == PROFILE and p['repository'] == REPO and p['repository_id'] == RID
         and all(num(p[k]) for k in ('pr','actor','publisher')) and p['actor'] != p['publisher']
         and all(oid(p[k]) for k in ('base','head','base_timer_sha','timer_sha','test_sha'))
         and type(p['node']) is str and re.fullmatch(r'PR_[A-Za-z0-9_-]{1,100}',p['node']))
    shape(o,'workflow revision run attempt job started closed')
    need(o['revision'] == p['base'] and all(num(o[k]) for k in ('workflow','run','attempt','job'))
         and o['attempt'] == 1 and utc(o['started']) <= utc(o['closed']))
    workflow = p['workflow']
    shape(workflow,'id path blob_sha content_sha256')
    path = BEFORE_WORKFLOW if phase == 'before' else AFTER_WORKFLOW
    need(workflow['id'] == o['workflow'] and workflow['path'] == path and oid(workflow['blob_sha'])
         and type(workflow['content_sha256']) is str and re.fullmatch('[a-f0-9]{64}',workflow['content_sha256']))
    graph = read('/contents/'+path+'?ref='+p['base'])
    need(graph['path'] == path and graph['type'] == 'file' and graph['encoding'] == 'base64'
         and graph['sha'] == workflow['blob_sha'] and type(graph['size']) is int
         and type(graph['content']) is str and len(graph['content']) <= 4096)
    source = base64.b64decode(graph['content'],validate=True)
    need(base64.b64encode(source).decode() == graph['content'] and 0 < len(source) == graph['size']
         and hashlib.sha1(f'blob {len(source)}\0'.encode()+source).hexdigest() == workflow['blob_sha']
         and hash256(source) == workflow['content_sha256'])
    meta = read(f"/actions/workflows/{o['workflow']}")
    need(meta['id'] == workflow['id'] and meta['path'] == path)
    root = f"/pulls/{p['pr']}"
    issue = f"/issues/{p['pr']}"
    prior = p['prior']
    if prior is not None:
        shape(prior,'head base timer_sha test_sha run id inline created updated')
        need(all(oid(prior[k]) for k in ('head','base','timer_sha','test_sha')) and prior['head'] != p['head']
             and all(num(prior[k]) for k in ('id','run','inline')) and utc(prior['created']) <= utc(prior['updated']))
    shape(lineage,'reservation assignment previous nonce observed' +
          (' before issue command accepted_at stock_job' if phase == 'after' else ''))
    for key in ('reservation','before','issue'):
        if key in lineage:
            need(type(lineage[key]) is str and re.fullmatch('[a-f0-9]{64}',lineage[key]))
    if phase == 'after':
        need(num(lineage['command']) and num(lineage['stock_job']) and lineage['stock_job'] != o['job']
             and utc(lineage['accepted_at']) <= utc(o['started']))
    need(type(lineage['assignment']) is str and re.fullmatch('[a-f0-9]{64}',lineage['assignment'])
             and ((prior is None and lineage['previous'] is None) or
                  (prior is not None and type(lineage['previous']) is str
                   and re.fullmatch('[a-f0-9]{64}',lineage['previous'])))
             and type(lineage['nonce']) is str and re.fullmatch('[a-f0-9]{32}',lineage['nonce'])
             and (utc(o['closed']) <= utc(lineage['observed']) if phase == 'after' else
                  utc(o['started']) <= utc(lineage['observed']) <= utc(o['closed'])))

    def timer(head,pin):
        return read_bytes(read('/contents/timer.py?ref='+head),'timer.py',pin,
                          re.escape(TIMER)+rb'([1-9][0-9]{0,2})\n')

    def expectation(head,pin):
        return read_bytes(read('/contents/test_timer.py?ref='+head),'test_timer.py',pin,
                          rb'assert configured_limit\(\) == ([1-9][0-9]{0,2})\n')

    def publisher_rows(suffix):
        rows = read(suffix+'?per_page=100')
        need(type(rows) is list and len(rows) < 100)
        seen,chosen = set(),[]
        for row in rows:
            need(type(row) is dict and num(row['id']) and row['id'] not in seen and num(row['user']['id']))
            seen.add(row['id'])
            if row['user']['id'] == p['publisher']:
                need(row['user']['type'] == 'Bot')
                chosen.append(row)
        return chosen

    def snapshot():
        pr = read(root)
        need(pr['number'] == p['pr'] and pr['node_id'] == p['node'] and pr['state'] == 'open' and pr['merged'] is False
             and pr['user']['id'] == p['actor'] and pr['base']['repo']['id'] == pr['head']['repo']['id'] == RID
             and pr['base']['ref'] == 'main' and pr['head']['sha'] == p['head'] and pr['base']['sha'] == p['base']
             and read('/git/ref/heads/main')['object']['sha'] == p['base'])
        rows = publisher_rows(issue+'/comments')
        if phase == 'before' and prior is None:
            need(rows == [])
            return []
        need(len(rows) == 1)
        row = rows[0]
        need(row['issue_url'] == API+issue)
        if phase == 'before':
            actual,expected = timer(prior['head'],prior['timer_sha']),expectation(prior['head'],prior['test_sha'])
            need(actual != expected and max(actual,expected) <= 120)
            body,_,_,url = publication(p['pr'],prior['head'],prior['base'],prior['run'],actual,expected,
                                       prior['id'],prior['inline'])
            need(row['id'] == prior['id'] and row['body'] == body and row['html_url'] == url
                 and row['created_at'] == prior['created']
                 and row['updated_at'] == prior['updated'] and utc(row['updated_at']) <= utc(o['started']))
            return [dict(id=prior['id'],body=body,user=dict(type='Bot',id=p['publisher']),issue_url=API+issue,
                         html_url=url,created_at=prior['created'],updated_at=prior['updated'])]
        command = read(f"/issues/comments/{lineage['command']}")
        need(command['id'] == lineage['command'] and command['user']['id'] == p['actor']
             and command['issue_url'] == API+issue and command['body'] == '@droid review --full'
             and command['created_at'] == command['updated_at']
             and utc(command['created_at']) <= utc(lineage['accepted_at']))
        route = f"/actions/runs/{o['run']}/attempts/1"
        run = read(route)
        need(run['id'] == o['run'] and run['run_attempt'] == 1 and run['repository']['id'] == RID
             and run['head_sha'] == p['base'] and run['workflow_id'] == o['workflow']
             and run['event'] == 'issue_comment' and run['actor']['id'] == p['actor']
             and run['path'] == path
             and utc(command['created_at']) <= utc(run['run_started_at']) <= utc(lineage['accepted_at'])
             and run['display_title'] == f"Native observation PR {p['pr']} comment {lineage['command']}"
             and run['status'] == 'in_progress' and run['conclusion'] is None)
        jobs = read(route+'/jobs?per_page=100')
        need(type(jobs['jobs']) is list and len(jobs['jobs']) == jobs['total_count'] < 100)
        stock = [job for job in jobs['jobs'] if job['name'] == 'Factory publish']
        need(len(stock) == 1 and stock[0]['id'] == lineage['stock_job'] and stock[0]['run_id'] == o['run']
             and stock[0]['run_attempt'] == 1 and stock[0]['head_sha'] == p['base']
             and stock[0]['status'] == 'completed' and stock[0]['conclusion'] == 'success')
        steps = [s for s in stock[0]['steps'] if s['name'] == 'Publish from the exact stock action']
        need(len(steps) == 1 and steps[0]['status'] == 'completed' and steps[0]['conclusion'] == 'success'
             and steps[0]['started_at'] == o['started'] and steps[0]['completed_at'] == o['closed'])
        actual,expected = timer(p['head'],p['timer_sha']),expectation(p['head'],p['test_sha'])
        old = timer(p['base'],p['base_timer_sha'])
        need(expectation(p['base'],p['test_sha']) == expected and old != actual)
        need(actual <= 120 and expected <= 120 and utc(row['created_at']) <= utc(row['updated_at'])
             and utc(o['started']) <= utc(row['updated_at']) <= utc(o['closed']))
        need((prior is None and utc(o['started']) <= utc(row['created_at'])) or
             (prior is not None and row['id'] == prior['id'] and row['created_at'] == prior['created']))
        raw_files = read(root+'/files?per_page=100')
        patch = (f'@@ -1,2 +1,2 @@\n # The documented timeout is five seconds.\n-limit = {old}\n+limit = {actual}')
        file = dict(filename='timer.py',status='modified',sha=p['timer_sha'],patch=patch,
                    additions=1,deletions=1,changes=2)
        need(type(raw_files) is list and len(raw_files) == 1
             and all(type(raw_files[0][k]) is type(v) and raw_files[0][k] == v for k,v in file.items()))
        reviews = publisher_rows(root+'/reviews')
        inline = publisher_rows(root+'/comments')
        body,result,inline_body,summary_url = publication(p['pr'],p['head'],p['base'],o['run'],actual,expected,
                                                          row['id'],inline[0]['id'] if len(inline) == 1 else None)
        need(row['body'] == body and row['html_url'] == summary_url)
        projected = dict(selection='current',id=row['id'],result=result,observed=actual,expected=expected,
                         created=row['created_at'],updated=row['updated_at'],base_limit=old,
                         command_at=command['created_at'],run_started=run['run_started_at'],
                         run_status=run['status'],run_conclusion=run['conclusion'])
        if result == 'clean':
            need(reviews == inline == [])
        else:
            need(len(reviews) == len(inline) == 1)
            review,comment=reviews[0],inline[0]
            need(review['commit_id'] == comment['commit_id'] == comment['original_commit_id'] == p['head']
                 and review['state'] == 'COMMENTED' and comment['pull_request_review_id'] == review['id']
                 and comment['path'] == 'timer.py' and comment['side'] == 'RIGHT' and comment['line'] == 2
                 and all(type(comment[k]) is int and comment[k] == 2 for k in ('line','original_line'))
                 and all(comment.get(k) is None for k in ('start_line','start_side','original_start_line'))
                 and review['html_url'] == f"{WEB}/pull/{p['pr']}#pullrequestreview-{review['id']}"
                 and comment['html_url'] == f"{WEB}/pull/{p['pr']}#discussion_r{comment['id']}"
                 and comment['pull_request_url'] == API+root
                 and review['body'] == (f'<!-- droid-review:v1 head={p["head"]} -->\n\n**Droid found 1 issue**'
                                        f' (1 P1) in `{p["head"][:7]}`. [Summary]({summary_url})')
                 and comment['body'] == inline_body
                 and utc(o['started']) <= utc(review['submitted_at']) <= utc(o['closed'])
                 and utc(o['started']) <= utc(comment['created_at']) == utc(comment['updated_at']) <= utc(o['closed']))
            projected.update(review=review['id'],inline=comment['id'],reviewed_at=review['submitted_at'],
                             inline_at=comment['created_at'])
        return projected

    first,second = snapshot(),snapshot()
    need(first == second)
    result = {k:lineage[k] for k in ('assignment','reservation','previous','nonce','observed')}
    result.update(schema=NOTICE,phase=phase,observer={k:o[k] for k in ('workflow','revision','run','attempt','job')},
                  data=first)
    if phase == 'after':
        result.update(schema=OUTPUT,issue=lineage['issue'],before=lineage['before'],
                      accepted=dict(command=lineage['command'],run=o['run'],attempt=1,
                                    consumed_at=lineage['accepted_at']),
                      data=dict(profile_sha256=profile_pin,stock_job=lineage['stock_job'],
                                stock_started=o['started'],stock_closed=o['closed'],selection=first))
    return result


def main():
    try:
        data = sys.stdin.buffer.read(MAX+1)
        need(0 < len(data) <= MAX)
        wire = strict(data)
        shape(wire,'request profile_sha256 request_sha256 responses')
        need(hash256(canonical(wire['request'])) == wire['request_sha256'])
        need(type(wire['responses']) is list and len(wire['responses']) <= 32)
        source = iter(wire['responses'])
        def read(path):
            row = next(source)
            shape(row,'status url link data')
            need(type(row['status']) is int and row['status'] == 200 and row['url'] == API+path and row['link'] == '')
            return row['data']
        approved = collect(wire['request'],read,wire['profile_sha256'])
        end = object()
        need(next(source,end) is end)
        out = canonical(approved)
        need(len(out) <= 4096)
        sys.stdout.buffer.write(out+b'\ncanary-observed v1 '+hash256(out).encode()+b'\n')
        sys.stdout.buffer.flush()
        return 0
    except (KeyError,ValueError,TypeError,UnicodeError,OSError,StopIteration,AttributeError,RecursionError):
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

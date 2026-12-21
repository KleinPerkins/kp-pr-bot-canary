"""Inert provisional consume guard. This module supplies no launcher or transport."""
import re
from hashlib import sha256

REPO = 'KleinPerkins/kp-pr-bot-canary'
RID = 1297059298
API_ROOT = f'https://api.github.com/repos/{REPO}'


class Hold(ValueError):
    pass


def need(ok, error):
    if not ok:
        raise Hold(error)


def oid(value, size=40):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{%d}' % size, value) is not None


def digest(data):
    return sha256(data).hexdigest()


def workflow_source(workflow, revision, source):
    need(type(workflow) is dict and set(workflow) == {'repository','repository_id','id','path','content_sha256'}
         and workflow['repository'] == REPO and workflow['repository_id'] == RID
         and type(workflow['id']) is int and workflow['id'] > 0 and oid(revision)
         and isinstance(workflow['path'],str)
         and re.fullmatch(r'\.github/workflows/[A-Za-z0-9_-]+\.(?:yml|yaml)',workflow['path'])
         and oid(workflow['content_sha256'],64), 'invalid protected workflow commitment')
    content = source(revision,workflow['path'])
    need(type(content) is bytes and len(content) <= 30000 and digest(content) == workflow['content_sha256'],
         'protected workflow content differs at exact source revision')


def positive(value):
    return type(value) is int and 0 < value < 2**63


def assignment(c, schedule):
    return digest(c.canonical(schedule))


def provider_decision(c, read, source, schedule, issue, before_sha, *, run, command, now, provisional=False):
    need(issue['role'] == 'issue' and issue['schedule'] == assignment(c,schedule)
         and oid(before_sha,64) and issue['value']['pre_issue_receipt_sha256'] == before_sha
         and positive(run) and positive(command),'provider entry lacks committed original issuance')
    w,target = schedule['workflow'],schedule['target']
    meta = read(f"/actions/workflows/{w['id']}")
    current = read(f'/actions/runs/{run}/attempts/1')
    row = read(f'/issues/comments/{command}')
    t = c.timestamp
    workflow_source(w,target['base_sha'],source)
    need(meta['id'] == w['id'] and meta['path'] == w['path']
         and current['id'] == run and current['run_attempt'] == 1 and current['workflow_id'] == w['id']
         and current['event'] == 'issue_comment' and current['repository']['id'] == RID
         and current['head_sha'] == target['base_sha'] and current['path'] == w['path']
         and current['actor']['id'] == schedule['actor']
         and current['status'] == 'in_progress' and current['conclusion'] is None
         and current['display_title'] == f"Native observation PR {target['pr']} comment {command}"
         and row['id'] == command and row['user']['id'] == schedule['actor']
         and row['issue_url'] == f"{API_ROOT}/issues/{target['pr']}"
         and row['body'] == '@droid review --full' and row['created_at'] == row['updated_at']
         and t(issue['value']['issued_at']) <= t(row['created_at']) <= t(current['run_started_at'])
         <= now <= t(schedule['expiry']), 'unexpected protected command or run')
    stamp = now.isoformat()
    if provisional:
        # The retained child receipt contract accepts only whole-second UTC strings.
        need(stamp.endswith('+00:00') and now.microsecond == 0,'unsupported provisional consume clock')
        stamp = stamp.removesuffix('+00:00')+'Z'
    return dict(command=command,run=run,attempt=1,consumed_at=stamp)


def authorize_provider(c, read, source, schedule, issue, before_sha, *, run, command, now, current_schedule,
                       consume, provisional=False):
    """Consume must join the original confirmed holder dispatch before access."""
    decision = provider_decision(c,read,source,schedule,issue,before_sha,run=run,command=command,now=now,
                                 provisional=provisional)
    need(current_schedule() == schedule and consume(digest(c.canonical(issue)),decision) is True,
         'no authoritative original dispatch and first command consume')
    return decision

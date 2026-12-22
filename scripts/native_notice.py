"""Inert observer carrier. Read, start and command custody must be supplied by protected code."""
import base64
import binascii
import re
from dataclasses import dataclass

from native_exact import API_ROOT, RID, complete_page, digest, need, oid, verify_run, workflow_source

SCHEMA = 'canary-first-observation/v1'
PROVISIONAL = 'canary-provisional-observation/v1'
TITLE = 'Canary first observation v1'
PATH = 'scripts/native_notice.py'
PIECE = 2048
MAX_PIECES = 24
CHECKS_APP = 15368
JOBS = {'before': 'Canary pre-issue observer', 'after': 'Canary post-step observer'}
SUPERVISOR = {'before':'Canary pre-issue supervisor', 'after':'Canary post-step supervisor'}
BEFORE_PATH = '.github/workflows/native-observer.yml'
FRAME = re.compile(r'([1-9][0-9]?)/([1-9][0-9]?) ([a-f0-9]{64}) ([A-Za-z0-9_-]+={0,2})', re.ASCII)


def positive(value):
    return type(value) is int and 0 < value < 2**63


def assignment(c, schedule):
    return digest(c.canonical(schedule))


def original(c, payload, exit_code, stdout):
    expected = b'canary-observed v1 '+digest(c.canonical(payload)).encode()+b'\n'
    need(type(exit_code) is int and exit_code == 0 and type(stdout) is bytes and stdout == expected,
         'collector did not return its exact original successful receipt')
    return {'exit':exit_code, 'stdout_sha256':digest(stdout), 'payload':payload}


def stdout_receipt(c, payload):
    return b'canary-observed v1 '+digest(c.canonical(payload)).encode()+b'\n'


def validate_payload(c, phase, payload, schedule, public, *, provisional=False):
    fields = {'schema','phase','assignment','reservation','previous','observer','nonce','observed','data'}
    if phase == 'after':
        fields |= {'issue','before','accepted'}
    need(type(payload) is dict and set(payload) == fields and payload['phase'] == phase
         and (payload['schema'] == (PROVISIONAL if phase == 'after' and provisional else SCHEMA))
         and payload['assignment'] == assignment(c,schedule)
         and oid(payload['reservation'],64) and oid(payload['nonce'],32)
         and payload['previous'] == (schedule['prior']['terminal_sha256'] if schedule['prior'] else None),
         'observation does not belong to the exact assignment and phase')
    obs = payload['observer']
    need(type(obs) is dict and set(obs) == {'workflow','revision','run','attempt','job'}
         and oid(obs['revision']) and all(positive(obs[k]) for k in ('workflow','run','attempt','job'))
         and obs['attempt'] == 1, 'invalid protected observer identity')
    if phase == 'after':
        accepted = payload['accepted']
        need(oid(payload['issue'],64) and oid(payload['before'],64) and type(accepted) is dict
             and set(accepted) == {'command','run','attempt','consumed_at'}
             and all(positive(accepted[k]) for k in ('command','run','attempt'))
             and accepted['attempt'] == 1
             and (accepted['run'],accepted['attempt']) == (obs['run'],obs['attempt']),
             'invalid forward command and run binding')
        c.timestamp(accepted['consumed_at'])
        value = payload['data']
        if payload['schema'] == PROVISIONAL:
            validate_provisional(c,value,payload,obs)
        else:
            validate_settled(value)
    else:
        need(type(payload['data']) is list and len(payload['data']) <= 1
             and all(type(row) is dict for row in payload['data']),'before selection shape differs')
    need(c.timestamp(schedule['start']) <= c.timestamp(payload['observed']) <= c.timestamp(schedule['expiry'])
         and public(phase,schedule,payload['data']) is True, 'observation outside approved public profile')


def validate_provisional(c,value,payload,obs):
    need(type(value) is dict and set(value) == {'profile_sha256','stock_job','stock_started','stock_closed','selection'}
         and oid(value['profile_sha256'],64) and positive(value['stock_job']) and value['stock_job'] != obs['job'],
         'invalid provisional stock identity')
    row = value['selection']
    fields = {'selection','id','result','observed','expected','created','updated','base_limit',
              'command_at','run_started','run_status','run_conclusion','summary_sha256'}
    need(type(row) is dict and row.get('result') in ('blocked','clean'),'invalid provisional selection')
    if row['result'] == 'blocked':
        fields |= {'review','inline','reviewed_at','inline_at','review_sha256','inline_sha256'}
    need(set(row) == fields and row['selection'] == 'current'
         and row['run_status'] == 'in_progress' and row['run_conclusion'] is None
         and all(oid(row[k],64) for k in fields & {'summary_sha256','review_sha256','inline_sha256'})
         and all(positive(row[k]) for k in ('id','observed','expected','base_limit'))
         and all(row[k] <= 120 for k in ('observed','expected','base_limit'))
         and (row['observed'] != row['expected']) == (row['result'] == 'blocked'),
         'provisional selection must not contain finality or free text')
    t = c.timestamp
    need(t(row['command_at']) <= t(row['run_started']) <= t(payload['accepted']['consumed_at'])
         <= t(value['stock_started']) <= t(row['updated']) <= t(value['stock_closed']) <= t(payload['observed'])
         and t(row['created']) <= t(row['updated']),'provisional clocks differ')
    if row['result'] == 'blocked':
        need(all(positive(row[k]) for k in ('review','inline'))
             and all(t(value['stock_started']) <= t(row[k]) <= t(value['stock_closed'])
                     for k in ('reviewed_at','inline_at')),'provisional finding clocks differ')


def validate_settled(value):
    need(type(value) is dict and set(value) == {'capture','common'} and oid(value['common'],64)
         and type(value['capture']) is dict
         and set(value['capture']) == {'identity','inputs','prior_sticky','receipt','clocks'},
         'approved capture shape differs')
    evidence = value['capture']['inputs']
    need(type(evidence) is dict and set(evidence) == {'binding','producer','summary','reviews','inline','files'}
         and all(type(evidence[k]) is list and len(evidence[k]) < 100 for k in ('reviews','inline','files'))
         and all(type(row) is dict and row.get('side') in ('LEFT','RIGHT') for row in evidence['inline']),
         'approved publication shape or line side differs')


def notices(c, phase, payload, schedule, public, exit_code, stdout, *, provisional=False):
    validate_payload(c,phase,payload,schedule,public,provisional=provisional)
    data = c.canonical(original(c,payload,exit_code,stdout))
    encoded = base64.urlsafe_b64encode(data).decode('ascii')
    chunks = [encoded[i:i+PIECE] for i in range(0,len(encoded),PIECE)]
    need(0 < len(chunks) <= MAX_PIECES,'approved observation exceeds notice budget')
    seal = digest(data)
    return [f'::notice file={PATH},line=1,col=1,title={TITLE}::{i}/{len(chunks)} {seal} {chunk}'
            for i,chunk in enumerate(chunks,1)]


def collection_gate(c, read, source, schedule, candidate, issue, accepted):
    """Check the predecessor before invoking the independent capture/receipt wrapper."""
    ids = candidate['capture']['identity']
    command,_,step = verify_run(c,read,source,schedule,candidate,issue,collecting=True)
    t = c.timestamp
    need(type(accepted) is dict and {k:accepted[k] for k in ('command','run','attempt')} ==
         {k:ids[k] for k in ('command','run','attempt')}
         and t(command['created_at']) <= t(accepted['consumed_at']) <= t(step['started_at']),
         'no original pre-provider command consume')


def emit_before(c, schedule, reservation, collect_original, current, public):
    """Receive the exact payload, process status and stdout from the protected child boundary."""
    need(oid(reservation,64) and current() == schedule,'before observer assignment differs')
    payload,status,stdout = collect_original()
    need(payload['reservation'] == reservation and current() == schedule,'before observation drifted')
    return notices(c,'before',payload,schedule,public,status,stdout)


def emit_after(c, read, source, schedule, candidate, issue, accepted, collect_original, current, public):
    """No caller can emit a different packet from the one the protected gate checked."""
    need(current() == schedule,'post-step observer assignment differs')
    snapshot = c.canonical(candidate)
    collection_gate(c,read,source,schedule,c.parse(snapshot),issue,accepted)
    payload,status,stdout = collect_original()
    need(c.canonical(payload['data']) == snapshot and payload['accepted'] == accepted
         and payload['issue'] == digest(c.canonical(issue)) and payload['reservation'] == issue['previous']
         and payload['before'] == issue['value']['pre_issue_receipt_sha256']
         and current() == schedule,'post-step observation drifted')
    return notices(c,'after',payload,schedule,public,status,stdout)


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


@dataclass(frozen=True)
class Bindings:
    designated: object
    public: object
    accepted: object


def decode(c, rows, expected):
    need(type(rows) is list and 0 < len(rows) <= MAX_PIECES, 'annotations missing or outside bound')
    chunks = {}
    for row in rows:
        need(type(row) is dict and row.get('title') == TITLE and row.get('path') == PATH
             and row.get('annotation_level') == 'notice' and row.get('start_line') == row.get('end_line') == 1
             and row.get('start_column') == row.get('end_column') == 1
             and row.get('raw_details') in (None,'') and type(row.get('message')) is str
             and len(row['message']) <= PIECE+80, 'unexpected protected annotation')
        frame = FRAME.fullmatch(row['message'])
        need(frame is not None, 'malformed protected annotation')
        index,count = map(int,frame.group(1,2))
        seal,chunk = frame.group(3,4)
        need(count == len(rows) and 1 <= index <= count and index not in chunks and seal == expected
             and len(chunk) <= PIECE and (index == count or len(chunk) == PIECE),
             'incomplete, duplicate or uncommitted annotations')
        chunks[index] = chunk
    encoded = ''.join(chunks[i] for i in range(1,len(rows)+1))
    try:
        data = base64.b64decode(encoded,altchars=b'-_',validate=True)
    except (ValueError,binascii.Error):
        raise ValueError('invalid protected annotation encoding') from None
    need(base64.urlsafe_b64encode(data).decode() == encoded and digest(data) == expected,
         'protected annotation bytes differ')
    row = c.parse(data)
    need(type(row) is dict and set(row) == {'exit','stdout_sha256','payload'} and c.canonical(row) == data
         and row == original(c,row['payload'],row['exit'],stdout_receipt(c,row['payload'])),
         'invalid original collector receipt')
    return row['payload']


class Receipts:
    def __init__(self, contract, read, source, designated, public, accepted, now, *, receipt_source=None,
                 supervised=False, provisional=False, page=None):
        self.c,self.read,self.source = contract,read,source
        self.designated,self.public,self.accepted,self.now = designated,public,accepted,now
        self.receipt_source = receipt_source
        self.supervised = supervised
        self.provisional = provisional
        self.page = page

    def read_phase(self, schedule, phase, *, completed_by=None, with_carrier=False):
        need(not with_carrier or self.provisional and self.supervised and phase == 'after',
             'carrier completion is only available for the supervised provisional phase')
        pin = self.designated(schedule,phase)
        fields = {'workflow','observer'}
        fields |= {'carrier_job','child_sha256'} if self.supervised else {'original_sha256'}
        need(type(pin) is dict and set(pin) == fields, 'no independently designated observer lineage')
        if self.supervised:
            need(positive(pin['carrier_job']) and oid(pin['child_sha256'],64),
                 'invalid independently designated supervisor closure')
        else:
            need(oid(pin['original_sha256'],64), 'no independently designated original observer receipt')
        w,o = pin['workflow'],pin['observer']
        revision,run,attempt,job = (o[k] for k in ('revision','run','attempt','job'))
        need(revision == schedule['target']['base_sha'] and attempt == 1 and type(attempt) is int
             and positive(run) and positive(job) and o['workflow'] == w['id']
             and (w == schedule['workflow'] if phase == 'after' else w['path'] == BEFORE_PATH),
             'observer source or attempt differs')
        workflow_source(w,revision,self.source if self.receipt_source is None else
                        lambda rev,_:self.receipt_source(w,rev))
        meta = self.read(f"/actions/workflows/{w['id']}")
        need(meta['id'] == w['id'] and meta['path'] == w['path'], 'observer workflow identity differs')
        route = f'/actions/runs/{run}/attempts/{attempt}'
        summary = self.read(route)
        need(summary['id'] == run and summary['run_attempt'] == attempt and summary['workflow_id'] == w['id']
             and summary['head_sha'] == revision and summary['path'] == w['path']
             and summary['repository']['id'] == RID and summary['actor']['id'] == schedule['actor']
             and summary['event'] == ('workflow_dispatch' if phase == 'before' else 'issue_comment')
             and summary['status'] == 'completed' and summary['conclusion'] == 'success',
             'observer attempt is not the designated successful attempt')
        def read_page(suffix):
            return complete_page(self.c,self.page,suffix) if self.provisional else self.read(suffix)
        listing = read_page(route+'/jobs?per_page=100')
        rows = listing['jobs']
        need(type(rows) is list and type(listing['total_count']) is int and listing['total_count'] == len(rows) < 100
             and len({row['id'] for row in rows}) == len(rows), 'observer job inventory incomplete')
        def selected_job(name, identity, maximum, *, different=None):
            jobs = [row for row in rows if row['name'] == name]
            need(len(jobs) == 1,'ambiguous protected observer job')
            selected = jobs[0]
            url = selected['check_run_url']
            match = (re.fullmatch(re.escape(API_ROOT)+r'/check-runs/([1-9][0-9]{0,18})',url)
                     if type(url) is str else None)
            need(selected['id'] == identity and selected['run_id'] == run and selected['run_attempt'] == attempt
                 and selected['head_sha'] == revision and selected['status'] == 'completed'
                 and selected['conclusion'] == 'success' and match is not None,
                 'observer job or check endpoint differs')
            number = int(match.group(1))
            need(number != different,'carrier and supervisor share a check')
            check = self.read(f'/check-runs/{number}')
            need(check['id'] == number and check['app']['id'] == CHECKS_APP and check['name'] == selected['name']
                 and check['head_sha'] == revision and check['check_suite']['id'] == summary['check_suite_id']
                 and check['status'] == 'completed' and check['conclusion'] == 'success'
                 and type(check['output']['annotations_count']) is int
                 and 0 < check['output']['annotations_count'] <= maximum,
                 'observer check identity or completeness differs')
            notes = read_page(f'/check-runs/{number}/annotations?per_page=100')
            need(type(notes) is list and len(notes) == check['output']['annotations_count'],
                 'observer annotation inventory incomplete')
            return selected,number,notes

        supervisor_number = None
        if self.supervised:
            from native_supervisor import decode_supervisor, extension
            witness,supervisor_number,notes = selected_job(SUPERVISOR[phase],job,1)
            need(pin['carrier_job'] != job,'carrier and supervisor share a job')
            claim = decode_supervisor(self.c,notes)
            original_sha = claim.get('original_sha256')
            need(oid(original_sha,64),'supervisor did not authenticate the original receipt')
        else:
            original_sha = pin['original_sha256']
        carrier,_,notes = selected_job(JOBS[phase],pin['carrier_job'] if self.supervised else job,MAX_PIECES,
                                       different=supervisor_number)
        payload = decode(self.c,notes,original_sha)
        validate_payload(self.c,phase,payload,schedule,self.public,provisional=self.provisional)
        t = self.c.timestamp
        selected = witness if self.supervised else carrier
        if self.supervised:
            need(claim == extension(self.c,payload,0,stdout_receipt(self.c,payload),pin['child_sha256'])
                 and t(witness['completed_at']) <= t(carrier['started_at']) <= t(carrier['completed_at'])
                 <= (completed_by or self.now()),'original supervisor attestation or carrier order differs')
        need(payload['observer'] == o and t(summary['run_started_at']) <= t(selected['started_at'])
             <= t(payload['observed']) <= t(selected['completed_at']) <= (completed_by or self.now()),
             'observer source, assignment or job clock differs')
        if phase == 'after':
            stock = [j for j in rows if j['name'] == 'Factory publish']
            need(len(stock) == 1 and stock[0]['status'] == 'completed' and stock[0]['conclusion'] == 'success'
                 and t(stock[0]['completed_at']) <= t(selected['started_at']),
                 'observer is not downstream of successful publishing job')
        if with_carrier:
            return payload,original_sha,carrier['completed_at']
        return payload,original_sha

    def before(self, schedule, reservation, prior_selection, now):
        payload,seal = self.read_phase(schedule,'before',completed_by=now)
        need(payload['reservation'] == reservation and payload['data'] == prior_selection
             and self.c.timestamp(payload['observed']) <= now,
             'original before-selection does not precede issuance')
        return seal

    def __call__(self, schedule):
        payload,_ = self.read_phase(schedule,'after')
        need(payload['schema'] == SCHEMA,'provisional observation cannot act as terminal capture')
        return {'issue':payload['issue'],'value':payload['data']}

    def check_first(self, schedule, value, issue):
        c = self.c
        earlier,seal = self.read_phase(schedule,'before',completed_by=c.timestamp(issue['value']['issued_at']))
        post,_ = self.read_phase(schedule,'after')
        need(post['schema'] == SCHEMA,'provisional observation cannot act as terminal capture')
        t = c.timestamp
        need(issue['value']['pre_issue_receipt_sha256'] == seal == post['before']
             and earlier['reservation'] == post['reservation'] == issue['previous']
             and post['issue'] == digest(c.canonical(issue)) and post['data'] == value,
             'original phase receipts do not reproduce immutable issue')
        proof = value['capture']
        ids = proof['identity']
        accepted = self.accepted(schedule,post['issue'])
        need(accepted == post['accepted'] and accepted['command'] == ids['command']
             and accepted['run'] == ids['run'] and accepted['attempt'] == ids['attempt'],
             'accepted command/run is not the original protected consume')
        command,run,step = verify_run(c,self.read,self.source,schedule,value,issue)
        prior = proof['prior_sticky']
        need(t(earlier['observed']) <= t(issue['value']['issued_at']) <= t(command['created_at'])
             <= t(accepted['consumed_at']) <= t(step['started_at']) <= t(step['completed_at'])
             <= t(post['observed']) and post['observed'] == proof['clocks']['collected']
             and type(earlier['data']) is list
             and (len(earlier['data']) == 1 and digest(c.canonical(earlier['data'][0])) == prior['selection_sha256']
                  and earlier['observed'] == prior['read_at'] if prior else earlier['data'] == [])
             and run['id'] == post['observer']['run'],
             'original observation timing or sticky witness differs')

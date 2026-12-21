"""Protected Actions producer. It never signs records, dispatches or calls the provider."""
import argparse
import base64
import datetime as dt
import os
import re
import secrets
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

# Isolated mode omits the script directory. Only the checked-out sibling modules are used.
sys.path.insert(0,str(Path(__file__).resolve().parent))

import native_observer_child as child
import review_contract as contract
from native_actions import (AFTER_PATH, Read, Readback, attempt_jobs, context, encode, one_job)
from native_exact import REPO, RID, SCHEDULE_PATH, check_rules, complete_page, current_schedule, digest, need, oid
from native_notice import BEFORE_PATH, JOBS, SUPERVISOR, assignment, authorize_provider, original
from native_settlement import _protected_checkout
from native_supervisor import (TITLE, carrier_notices, decode_supervisor, supervise, supervisor_notice)

PROFILE = '.github/native-observer-profile.json'
OWNER = 49759187


def now():
    return dt.datetime.now(dt.timezone.utc)


def stamp(value):
    return value.replace(microsecond=0).isoformat().removesuffix('+00:00')+'Z'


class Producer:
    def __init__(self,env,read,clock=now):
        self.env,self.read,self.clock = env,read,clock
        self.trusted = env.get('GITHUB_WORKFLOW_SHA')
        self.root,self.git,checkout,_,self.blob = _protected_checkout(self.trusted)
        checkout()
        raw = self.blob('.github/review-enrollments.json')
        self.pin = digest(raw)
        self.policy = contract.parse(raw)
        row = self.policy.get('native_exact_assignment')
        need(self.policy.get('enabled') is True and self.policy.get('native_exact_notice_version') == 3
             and type(row) is dict and row.get('state') == 'assigned'
             and type(row.get('pr')) is int and 0 < row['pr'] < 10**9,'no positive protected producer assignment')
        from native_exact import load_schedule
        self.frozen = load_schedule(contract,self.policy,self.blob,row['pr'])
        profile = self.blob(PROFILE)
        self.profile = contract.parse(profile)
        need(contract.canonical(self.profile) == profile
             and digest(profile) == self.policy.get('native_exact_observer_sha256')
             and type(self.profile) is dict and set(self.profile) ==
                 {'before_workflow','base_timer_sha','timer_sha','test_sha','child_sha256'}
             and all(oid(self.profile[k]) for k in ('base_timer_sha','timer_sha','test_sha'))
             and oid(self.profile['child_sha256'],64)
             and self.profile['before_workflow']['path'] == BEFORE_PATH
             and self.frozen['workflow']['path'] == AFTER_PATH,'no pinned public producer profile')
        self.adapter = Readback(contract,read,self.policy,self.blob,clock)
        self.schedule = self.current()
        phase = 'before' if env.get('GITHUB_EVENT_NAME') == 'workflow_dispatch' else 'after'
        self.phase = phase
        self.workflow = self.profile['before_workflow'] if phase == 'before' else self.frozen['workflow']
        self.revision,self.run = context(env,self.workflow)
        from native_exact import workflow_source
        workflow_source(self.workflow,self.revision,self.adapter.source)
        self.summary,self.rows = attempt_jobs(contract,read,self.workflow,self.revision,self.run,OWNER,during=True)
        _,self.reserve,_ = self.adapter.roles.inspect(self.schedule,'reserve','0'*64)

    def current(self):
        from reviewer_app import git_tuple
        from native_exact import scope_evidence
        token = self.env.get('CI_READ_TOKEN','')
        need(bool(token),'no existing Actions read credential')
        def read(path):
            row = self.read(path)
            if path == f"/pulls/{self.frozen['pr']}":
                need(row.get('draft') is True,'native producer requires the exact open draft')
            return row
        def scope(head,base,paths,prior):
            def validate(git,merge):
                scope_evidence(git,merge,head,paths,prior)
                return merge,digest(git('-c','color.ui=false','diff','--no-ext-diff','--no-textconv',
                                        '--binary',base+'...'+head,'--'))
            return git_tuple(head,base,token,inspect=validate)
        current = current_schedule(contract,read,scope,self.frozen,self.trusted,self.pin,OWNER,ready=False)
        need(digest(self.blob('.github/review-enrollments.json')) == self.pin
             and self.blob(SCHEDULE_PATH) == contract.canonical(self.frozen),'protected producer inputs drifted')
        check_rules(contract,self.read,self.policy,current)
        need(not contract.signed_records(self.read,self.frozen['pr']),'native assignment has ordinary signed history')
        return current

    def command(self):
        name = self.env.get('GITHUB_EVENT_PATH')
        need(bool(name),'no protected Actions event payload')
        with Path(name).open('rb') as file:
            data = file.read(131073)
        need(0 < len(data) <= 131072,'invalid protected Actions event size')
        obj = contract.parse(data)
        issue,comment = obj['issue'],obj['comment']
        need(obj['action'] == 'created' and obj['repository']['id'] == RID and
             obj['sender']['id'] == OWNER and issue['number'] == self.frozen['pr']
             and type(issue.get('pull_request')) is dict and type(comment['id']) is int
             and comment['id'] > 0 and comment['body'] == '@droid review --full',
             'Actions event is not the exact owner command')
        return comment['id']

    def custody(self):
        need(self.phase == 'after','no command on before attempt')
        issue,bound = self.adapter.lineage(self.schedule)
        before,first = self.adapter.receipts().read_phase(self.schedule,'before',
                               completed_by=contract.timestamp(issue['value']['issued_at']))
        need(before['reservation'] == self.reserve and first == issue['value']['pre_issue_receipt_sha256'],
             'original before receipt differs from issued commitment')
        accepted = bound['accepted']
        command = self.command()
        need(accepted['run'] == self.run and accepted['attempt'] == 1 and accepted['command'] == command,
             'signed consume is not for this Actions command and run')
        return issue,accepted,before

    def guard(self):
        need(self.policy.get('native_exact_stock_attestation') == 'canary-stock-inputs/v1',
             'no protected stock pass-input attestation binding')
        issue,accepted,_ = self.custody()
        consumed_at = contract.timestamp(accepted['consumed_at'])
        checked = self.clock()
        need(consumed_at <= checked <= contract.timestamp(self.schedule['expiry']),
             'signed consume is not in the current protected window')
        # The isolated holder owns the original acknowledgement and consume. Recheck, never recreate it.
        decision = authorize_provider(contract,self.read,self.adapter.source,self.schedule,issue,
                     issue['value']['pre_issue_receipt_sha256'],run=self.run,command=self.command(),
                     now=consumed_at,current_schedule=self.current,provisional=True,
                     consume=lambda issue_sha,proposal:
                         proposal == accepted == self.adapter.accepted(self.schedule,issue_sha))
        need(decision == accepted,'protected consume drifted')

    def child_read(self,path):
        m = re.fullmatch(r'/contents/(timer\.py|test_timer\.py|\.github/workflows/native-(?:observer|review)\.yml)\?ref=([a-f0-9]{40})',path)
        if m:
            exact = self.schedule['target']
            prior = self.schedule['prior']
            revisions = {exact['base_sha'],exact['head_sha']}
            if prior is not None:
                revisions.add(prior['schedule']['target']['head_sha'])
            need(m[2] in revisions,'typed child requested unrelated revision')
            return self.read.content(m[1],m[2])
        rows = self.read(path)
        target = self.schedule['target']
        if path in tuple(f"/pulls/{target['pr']}/{kind}?per_page=100" for kind in ('reviews','comments')):
            need(type(rows) is list and len(rows) < 100,'incomplete review history')
            return [row for row in rows if row.get('commit_id') == target['head_sha']]
        return rows

    def request(self):
        role = one_job(self.rows,SUPERVISOR[self.phase],('in_progress',None))
        target = self.schedule['target']
        observed = stamp(self.clock())
        graph = self.child_read('/contents/'+self.workflow['path']+'?ref='+self.trusted)
        profile = dict(schema=child.PROFILE,repository=REPO,repository_id=RID,pr=target['pr'],node=target['pr_node_id'],
                       base=target['base_sha'],head=target['head_sha'],actor=OWNER,publisher=self.schedule['publisher'],
                       **{k:self.profile[k] for k in ('timer_sha','test_sha','base_timer_sha')},
                       workflow=dict(id=self.workflow['id'],path=self.workflow['path'],blob_sha=graph['sha'],
                                     content_sha256=self.workflow['content_sha256']),prior=None)
        prior = self.schedule['prior']
        if prior is not None:
            old = prior['schedule']
            old_after,_ = self.adapter.receipts().read_phase(old,'after')
            row = old_after['data']['selection']
            need(row['result'] == 'blocked','predecessor is not a blocker publication')
            head = old['target']['head_sha']
            profile['prior'] = dict(head=head,base=old['target']['base_sha'],run=old_after['observer']['run'],
                                    timer_sha=self.child_read('/contents/timer.py?ref='+head)['sha'],
                                    test_sha=self.child_read('/contents/test_timer.py?ref='+head)['sha'],
                                    **{k:row[k] for k in ('id','inline','created','updated')})
        lineage = dict(reservation=self.reserve,assignment=assignment(contract,self.schedule),
                       previous=prior['terminal_sha256'] if prior else None,
                       nonce=secrets.token_hex(16),observed=observed)
        if self.phase == 'after':
            issue,accepted,_ = self.custody()
            stock = one_job(self.rows,'Factory publish')
            steps = [s for s in stock['steps'] if s['name'] == 'Publish from the exact stock action']
            need(len(steps) == 1 and (steps[0]['status'],steps[0]['conclusion']) == ('completed','success'),
                 'stock action did not finish successfully')
            started,closed = steps[0]['started_at'],steps[0]['completed_at']
            lineage.update(before=issue['value']['pre_issue_receipt_sha256'],
                           issue=digest(contract.canonical(issue)),command=accepted['command'],
                           accepted_at=accepted['consumed_at'],stock_job=stock['id'])
        else:
            started,closed = role['started_at'],observed
        return dict(phase=self.phase,profile=profile,lineage=lineage,
                    observer=dict(workflow=self.workflow['id'],revision=self.revision,run=self.run,
                                  attempt=1,job=role['id'],started=started,closed=closed))

    def collect(self):
        req = self.request()
        replies = []
        def read(path):
            row = self.child_read(path)
            replies.append(dict(status=200,url=child.API+path,link='',data=row))
            return row
        profile_sha = digest(contract.canonical(req['profile']))
        selected = child.collect(req,read,profile_sha)
        wire = dict(request=req,profile_sha256=profile_sha,
                    request_sha256=digest(contract.canonical(req)),responses=replies)
        with TemporaryDirectory(prefix='canary-observation-') as scratch:
            (payload,status,line),claim = supervise(contract,self.phase,self.schedule,wire,interpreter=sys.executable,
                read_source=self.adapter.source,child_pin=self.profile['child_sha256'],
                public=self.adapter.public,scratch=scratch,provisional=True)
        need(payload == selected and self.current() == self.schedule,'child readback or assignment drifted')
        print(supervisor_notice(contract,claim))
        return original(contract,payload,status,line)

    def carrier(self,wire):
        payload = contract.parse(wire)['payload']
        job = one_job(self.rows,SUPERVISOR[self.phase])
        match = re.fullmatch(re.escape(child.API)+r'/check-runs/([1-9][0-9]{0,18})',job['check_run_url'])
        need(match is not None,'unexpected supervisor endpoint')
        path = '/check-runs/'+match[1]
        check = self.read(path)
        need(check['id'] == int(match[1]) and check['name'] == SUPERVISOR[self.phase]
             and check['head_sha'] == self.revision and check['check_suite']['id'] == self.summary['check_suite_id']
             and check['app']['id'] == 15368 and check['output']['annotations_count'] == 1
             and (check['status'],check['conclusion']) == ('completed','success'),'unqualified supervisor check')
        notes = complete_page(contract,self.read.page,path+'/annotations?per_page=100')
        issue = self.custody()[0] if self.phase == 'after' else None
        observer = dict(workflow=self.workflow['id'],revision=self.revision,run=self.run,attempt=1,job=job['id'])
        need(payload['observer'] == observer,'carrier output is not from this run')
        return carrier_notices(contract,self.phase,self.schedule,wire,observer=observer,
                   child_pin=self.profile['child_sha256'],reservation=self.reserve,
                   read_supervisor=lambda *_:decode_supervisor(contract,notes),authenticate_consume=self.adapter.accepted,
                   issue=issue,current=self.current,public=self.adapter.public,provisional=True)


    def retain(self,wire):
        """Keep only the frozen brief/scope and exact public publication, not stock logs or prompts."""
        need(self.policy.get('native_exact_stock_attestation') == 'canary-stock-inputs/v1',
             'no protected stock pass-input attestation binding')
        from native_review_publication import ACTION_SHA, PASSES, review_input_digest
        from native_review_scope import discover
        from reviewer_app import API, git_tuple
        need(self.phase == 'after','only the original after run retains public inputs')
        # Reauthenticate the original supervisor message before using the child projection.
        self.carrier(wire)
        after = contract.parse(wire)['payload']
        issue,accepted,before = self.custody()
        carrier = one_job(self.rows,JOBS['after'])
        stock = one_job(self.rows,'Factory publish')
        need(after['data']['stock_job'] == stock['id']
             and contract.timestamp(carrier['completed_at']) <= self.clock(),
             'retention is not downstream of the exact stock and carrier jobs')
        # The protected stock integration must report actual consumed pass input digests.
        # A digest reconstructed from the intended inputs is not that observation.
        marker = 'CANARY_STOCK_INPUTS_V1 '
        log = API(self.env['CI_READ_TOKEN']).job_log(stock['id'])
        witnesses = []
        for line in log.splitlines():
            cleaned = re.sub(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ','',line)
            if cleaned.startswith(marker):
                witnesses.append(contract.parse(cleaned[len(marker):].encode()))
        need(len(witnesses) == 1,'no unique original stock pass-input witness')
        original_inputs = witnesses[0]
        keys = ('brief_text','material','requested')
        need(type(original_inputs) is dict and set(original_inputs) ==
             {'binding','pass_input_sha256','action_sha',*keys}
             and original_inputs['action_sha'] == ACTION_SHA
             and digest(contract.canonical([original_inputs[k] for k in keys])) == self.schedule['scope'],
             'original stock witness is outside the approved public scope')
        binding = original_inputs['binding']
        target = self.schedule['target']
        from review_evidence import _binding
        _binding(binding)
        need(all(binding[k] == target[k] for k in ('repository','repository_id','pr','pr_node_id','head_sha','base_sha'))
             and binding['workflow_sha'] == self.trusted and binding['run_id'] == self.run
             and binding['run_attempt'] == 1 and binding['provider'] == 'factory'
             and binding['workflow_ref'] == self.env['GITHUB_WORKFLOW_REF'],'stock witness identity differs')
        plan = git_tuple(target['head_sha'],target['base_sha'],self.env['CI_READ_TOKEN'],
                         inspect=lambda git,_:discover(git,target['base_sha'],target['head_sha']))
        input_sha = review_input_digest(binding,plan,original_inputs['brief_text'],original_inputs['material'])
        need(original_inputs['pass_input_sha256'] == dict.fromkeys(PASSES,input_sha),
             'stock pass input does not match exact approved Git scope')
        number,actor = target['pr'],self.schedule['publisher']
        row = after['data']['selection']
        def public(route,names,wanted):
            raw = self.child_read(route+'?per_page=100')
            need(type(raw) is list and len(raw) < 100,'incomplete original public publication')
            selected = [r for r in raw if r['user']['id'] == actor]
            need([r['id'] for r in selected] == wanted,'original public selection changed')
            return [{k:({'id':actor,'type':r[k]['type']} if k == 'user' else r[k]) for k in names} for r in selected]
        root = f'/pulls/{number}'
        summary, = public(f'/issues/{number}/comments',
                       ('id','body','user','issue_url','html_url','created_at','updated_at'),[row['id']])
        blocked = row['result'] == 'blocked'
        reviews = public(root+'/reviews',('id','body','user','commit_id','state','submitted_at','html_url'),
                         [row['review']] if blocked else [])
        inline = public(root+'/comments',('id','body','user','commit_id','original_commit_id','path','side','line',
                                          'original_line','pull_request_review_id','pull_request_url','html_url',
                                          'created_at','updated_at'),[row['inline']] if blocked else [])
        body,_,inline_body,url = child.publication(number,target['head_sha'],target['base_sha'],self.run,
                                                    row['observed'],row['expected'],row['id'],row.get('inline'))
        need((summary['body'],summary['html_url'],summary['created_at'],summary['updated_at']) ==
             (body,url,row['created'],row['updated']),'original sticky changed before retention')
        if blocked:
            review,comment = reviews[0],inline[0]
            review_body = (f'<!-- droid-review:v1 head={target["head_sha"]} -->\n\n'
                           f'**Droid found 1 issue** (1 P1) in `{target["head_sha"][:7]}`. [Summary]({url})')
            need(review['body'] == review_body and comment['body'] == inline_body,
                 'original review or inline body changed before retention')
        api_files = self.read(root+'/files?per_page=100')
        need(type(api_files) is list and len(api_files) == 1 and api_files[0]['filename'] == 'timer.py',
             'retention is restricted to the public timer profile')
        files = [{k:api_files[0][k] for k in ('filename','status','sha','patch','additions','deletions','changes')}]
        need(files[0]['sha'] == self.profile['timer_sha']
             and files[0]['patch'] == ('@@ -1,2 +1,2 @@\n # The documented timeout is five seconds.\n'
                                      f'-limit = {row["base_limit"]}\n+limit = {row["observed"]}'),
             'retained public patch differs')
        producer = dict(action_sha=ACTION_SHA,binding=binding,publisher_id=actor,
                        diff_sha256=target['diff_sha256'],merge_base_sha=target['merge_base_sha'],
                        started_at=after['data']['stock_started'],completed_at=after['data']['stock_closed'],
                        pass_input_sha256=original_inputs['pass_input_sha256'],
                        terminal=dict(binding=binding,completed_at=after['data']['stock_closed'],
                                      status='in_progress',conclusion=None),
                        threads=dict(binding=binding,reviews=[r['id'] for r in reviews],
                                     inline=[r['id'] for r in inline],prior=[]))
        if before['data']:
            producer['sticky_update'] = dict(binding=binding,observed_before=before['observed'],
                                              previous=before['data'],current=[summary])
        inputs = dict(binding=binding,producer=producer,summary=summary,reviews=reviews,inline=inline,files=files,
                      **{k:original_inputs[k] for k in keys})
        need(self.adapter.complete_current_view(target,inputs,actor) ==
             {k:inputs[k] for k in ('summary','reviews','inline','files')}
             and self.current() == self.schedule,'public view or assignment moved before retention')
        return encode(contract,dict(assignment=assignment(contract,self.schedule),original=digest(contract.canonical(after)),
                                    before=digest(contract.canonical(before)),inputs=inputs))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode',choices=('guard','collect','carrier','retain'))
    args = parser.parse_args()
    need(bool(os.environ.get('CI_READ_TOKEN')),'no Actions read token')
    producer = Producer(os.environ,Read(contract,os.environ['CI_READ_TOKEN']))
    if args.mode == 'guard':
        producer.guard()
    elif args.mode == 'collect':
        wire = base64.urlsafe_b64encode(contract.canonical(producer.collect())).decode('ascii')
        with Path(os.environ['GITHUB_OUTPUT']).open('a') as output:
            output.write('wire='+wire+'\n')
    else:
        text = os.environ.get('OBSERVER_WIRE','')
        need(0 < len(text) <= 52_000,'missing or oversized original supervisor output')
        wire = base64.b64decode(text,altchars=b'-_',validate=True)
        notices = producer.carrier(wire) if args.mode == 'carrier' else producer.retain(wire)
        for notice in notices:
            print(notice)


if __name__ == '__main__':
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError, AttributeError):
        print('Protected canary producer held.',file=sys.stderr)
        raise SystemExit(1)

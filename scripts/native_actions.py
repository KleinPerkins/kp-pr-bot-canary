"""Read-only adapters for one protected canary assignment and its exact attempts."""
import base64
import re
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from native_exact import (API_ROOT, REPO, RID, Exact, complete_page, digest, need, oid,
                          project_row, workflow_source)
from native_notice import BEFORE_PATH, CHECKS_APP, FRAME, JOBS, PATH, PIECE, SUPERVISOR, Receipts, assignment
from native_stock_results import ACTION_SHA, validate_projection

AFTER_PATH = '.github/workflows/native-review.yml'
CHILD = 'scripts/native_observer_child.py'
INSTRUCTIONS = '.github/native-review.md'
GUIDELINES = '.factory/skills/review-guidelines/SKILL.md'
RETAIN = 'Canary retained public inputs'
TITLE = 'Canary public inputs v1'
STOCK = 'Factory publish'
PUBLISH = 'Publish from the exact stock action'
PHASES = 'Observe stock pass results'
PHASE_TITLE = 'Canary stock pass results v1'
PUBLICATION = ('summary', 'reviews', 'inline', 'files')
INPUTS = {'binding','producer','brief_text','material','requested',*PUBLICATION}
N = r'[1-9][0-9]{0,18}'
ROUTE = re.compile(
    rf'(?:|/git/ref/heads/main|/rulesets/{N}|/git/tags/[a-f0-9]{{40}}'
    rf'|/git/ref/tags/dev-review/native-{N}/[a-f0-9]{{64}}-(?:reserve|issue|attempt|terminal)'
    rf'|/git/matching-refs/tags/dev-review/{N}/'
    rf'|/pulls/{N}(?:/(?:reviews|comments|files)\?per_page=100)?'
    rf'|/issues/{N}/comments\?per_page=100|/issues/comments/{N}'
    rf'|/contents/(?:timer\.py|test_timer\.py|\.github/workflows/native-(?:observer|review)\.yml)\?ref=[a-f0-9]{{40}}'
    rf'|/actions/(?:workflows/{N}|runs/{N}/attempts/1(?:/jobs\?per_page=100)?)'
    rf'|/check-runs/{N}(?:/annotations\?per_page=100)?)', re.ASCII)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


class Read:
    """Use the existing Actions read token, or fixed anonymous public reads for the holder."""
    def __init__(self, c, token=None):
        self.c = c
        self.token = token
        self.open = build_opener(ProxyHandler({}), NoRedirect()).open

    def page(self, suffix, *, absent_role=False):
        need(type(suffix) is str and ROUTE.fullmatch(suffix) is not None,'outside exact native read routes')
        url = API_ROOT + suffix
        headers = {'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}
        if self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        try:
            with self.open(Request(url,headers=headers),timeout=12) as response:
                raw = response.read(131073)
                need(response.status == 200 and response.geturl() == url and 0 < len(raw) <= 131072,
                     'unexpected exact native read response')
                links = response.headers.get_all('Link',[])
                need(not links,'unexpected continuation in bounded native read')
        except HTTPError as error:
            if absent_role and error.code == 404 and error.geturl() == url:
                return None,None
            raise ValueError('exact native read unavailable') from error
        except URLError as error:
            raise ValueError('exact native read unavailable') from error
        return self.c.parse(raw),None

    def __call__(self, suffix):
        return self.page(suffix)[0]

    def holder_read(self,suffix):
        role = re.fullmatch(rf'/git/ref/tags/dev-review/native-{N}/[a-f0-9]{{64}}-(?:reserve|issue|attempt|terminal)',
                            suffix)
        return self.page(suffix,absent_role=role is not None)[0]

    def content(self,path,revision):
        value = self('/contents/'+path+'?ref='+revision)
        need(type(value) is dict and value.get('path') == path and value.get('type') == 'file',
             'public source response differs from requested path')
        return {k:value[k] for k in ('path','type','encoding','sha','size','content')}


def positive(value):
    return type(value) is int and 0 < value < 2**63


def context(env, workflow):
    """Take identity from protected Actions, never PR dispatch inputs."""
    path = workflow['path']
    revision = env.get('GITHUB_WORKFLOW_SHA')
    need(path in (BEFORE_PATH,AFTER_PATH) and env.get('GITHUB_REPOSITORY') == REPO
         and env.get('GITHUB_REPOSITORY_ID') == str(RID) and env.get('GITHUB_REF') == 'refs/heads/main'
         and env.get('GITHUB_SHA') == revision and oid(revision)
         and env.get('GITHUB_WORKFLOW_REF') == f'{REPO}/{path}@refs/heads/main'
         and env.get('GITHUB_RUN_ATTEMPT') == '1'
         and env.get('GITHUB_EVENT_NAME') == ('workflow_dispatch' if path == BEFORE_PATH else 'issue_comment')
         and re.fullmatch(N,env.get('GITHUB_RUN_ID','')) is not None,
         'not the protected first Actions attempt')
    return revision,int(env['GITHUB_RUN_ID'])


def attempt_jobs(c, read, workflow, revision, run, actor, *, during=False):
    need(positive(run) and positive(actor),'invalid exact run identity')
    meta = read(f"/actions/workflows/{workflow['id']}")
    path = workflow['path']
    route = f'/actions/runs/{run}/attempts/1'
    value = read(route)
    need(path in (BEFORE_PATH,AFTER_PATH) and meta['id'] == workflow['id'] and meta['path'] == path
         and value['id'] == run and value['run_attempt'] == 1
         and value['repository']['id'] == RID and value['actor']['id'] == actor
         and value['workflow_id'] == workflow['id'] and value['path'] == path
         and value['head_sha'] == revision and positive(value['check_suite_id'])
         and value['event'] == ('workflow_dispatch' if path == BEFORE_PATH else 'issue_comment')
         and (value['status'],value['conclusion']) == (('in_progress',None) if during else ('completed','success')),
         'exact Actions attempt is not eligible')
    listing = complete_page(c,read.page,route+'/jobs?per_page=100')
    rows = listing['jobs']
    need(type(rows) is list and type(listing['total_count']) is int and 0 < len(rows) < 100
         and listing['total_count'] == len(rows) == len({row['id'] for row in rows})
         and all(positive(row['id']) and row['run_id'] == run and row['run_attempt'] == 1
                 and row['head_sha'] == revision for row in rows),'incomplete exact attempt jobs')
    return value,rows


def one_job(rows, name, status=('completed','success')):
    chosen = [row for row in rows if row['name'] == name]
    need(len(chosen) == 1 and (chosen[0]['status'],chosen[0]['conclusion']) == status,
         'missing or ambiguous exact Actions role')
    return chosen[0]


def job_notes(c, read, job, run, name):
    url = job['check_run_url']
    match = re.fullmatch(re.escape(API_ROOT)+rf'/check-runs/({N})',url)
    need(match is not None,'unexpected retained check route')
    path = '/check-runs/'+match[1]
    row = read(path)
    count = row['output']['annotations_count']
    need(str(row['id']) == match[1] and row['name'] == name and row['app']['id'] == CHECKS_APP
         and row['head_sha'] == run['head_sha'] and row['check_suite']['id'] == run['check_suite_id']
         and (row['status'],row['conclusion']) == ('completed','success')
         and type(count) is int and 0 < count <= 24,'retained publication check identity differs')
    notes = complete_page(c,read.page,path+'/annotations?per_page=100')
    need(type(notes) is list and len(notes) == count,'incomplete retained publication annotations')
    return notes


def retained_notes(c, read, job, run):
    return job_notes(c,read,job,run,RETAIN)


def stock_step(job, name, outcome=('completed','success')):
    rows = [row for row in job['steps'] if row['name'] == name]
    need(len(rows) == 1 and (rows[0]['status'],rows[0]['conclusion']) == outcome,
         'missing exact stock workflow step')
    return rows[0]


def stock_notes(c, read, job, run, schedule, binding, *, publication_at=None):
    publish,observe = (stock_step(job,n) for n in (PUBLISH,PHASES))
    t = c.timestamp
    need(t(job['started_at']) <= t(publish['started_at']) <= t(publish['completed_at'])
         <= t(observe['started_at']) <= t(observe['completed_at']) <= t(job['completed_at']),
         'stock workflow step chronology differs')
    rows = [r for r in job_notes(c,read,job,run,STOCK) if r['title'] == PHASE_TITLE]
    need(len(rows) == 1,'no unique original stock result projection')
    value = decode(c,rows,title=PHASE_TITLE)
    identity = dict(assignment=assignment(c,schedule),run=run['id'],attempt=1,
                    revision=run['head_sha'],job=job['id'],action=ACTION_SHA)
    need(type(value) is dict and value.keys() == {'identity','passes'} and value['identity'] == identity,
         'stock result projection belongs to another assignment or attempt')
    validate_projection(value['passes'],schedule['target'],publish['started_at'],
                        publication_at if publication_at is not None else publish['completed_at'])
    return dict(value['passes'],binding=binding,action_sha=ACTION_SHA,job_id=job['id'])


def encode(c, value, *, title=TITLE):
    wire = c.canonical(value)
    data = base64.urlsafe_b64encode(wire).decode('ascii')
    parts = [data[i:i+PIECE] for i in range(0,len(data),PIECE)]
    need(0 < len(parts) <= 24,'retained publication exceeds annotation bound')
    seal = digest(wire)
    return [f'::notice file={PATH},line=1,col=1,title={title}::{i}/{len(parts)} {seal} {s}'
            for i,s in enumerate(parts,1)]


def decode(c, notes, *, title=TITLE):
    parts, seals = {}, set()
    for row in notes:
        need(row['title'] == title and row['path'] == PATH and row['annotation_level'] == 'notice'
             and all(row[k] == 1 for k in ('start_line','end_line','start_column','end_column'))
             and row.get('raw_details') in ('',None), 'unexpected retained publication annotation')
        message = row['message']
        frame = FRAME.fullmatch(message) if type(message) is str and len(message) <= PIECE+80 else None
        need(frame is not None,'invalid public annotation frame')
        index,count = int(frame[1]),int(frame[2])
        need(count == len(notes) and 1 <= index <= count and index not in parts
             and len(frame[4]) <= PIECE and (index == count or len(frame[4]) == PIECE),
             'retained annotation sequence differs')
        parts[index] = frame[4]
        seals.add(frame[3])
    data = ''.join(parts[i] for i in range(1,len(notes)+1))
    raw = base64.b64decode(data,altchars=b'-_',validate=True)
    value = c.parse(raw)
    need(seals == {digest(raw)} and base64.urlsafe_b64encode(raw).decode() == data
         and c.canonical(value) == raw,'retained publication seal differs')
    return value


class Readback:
    def __init__(self,c,read,policy,read_blob,now):
        self.c,self.read,self.read_blob,self.now = c,read,read_blob,now
        self.roles = Exact(c,read,policy,None,now,None,None)

    def lineage(self,schedule):
        _,reserved,_ = self.roles.inspect(schedule,'reserve','0'*64)
        issue,issued,_ = self.roles.inspect(schedule,'issue',reserved)
        bound,_ = self.roles.bound_attempt(schedule,issue,issued)
        return issue,bound['value']

    def accepted(self,schedule,issue_hash):
        issue,bound = self.lineage(schedule)
        need(issue_hash == digest(self.c.canonical(issue)) == bound['issue'],
             'signed attempt does not bind the original issue')
        return bound['accepted']

    def source(self,revision,path):
        return self.read_blob(path,revision,materialized=False)

    def _jobs_designation(self,schedule,phase,workflow,run):
        revision = schedule['target']['base_sha']
        workflow_source(workflow,revision,self.source)
        _,rows = attempt_jobs(self.c,self.read,workflow,revision,run,schedule['actor'])
        observer,carrier = one_job(rows,SUPERVISOR[phase]),one_job(rows,JOBS[phase])
        need(observer['id'] != carrier['id'],'observer roles share a job')
        return dict(workflow=workflow,observer=dict(workflow=workflow['id'],revision=revision,run=run,
                    attempt=1,job=observer['id']),carrier_job=carrier['id'],
                    child_sha256=digest(self.source(revision,CHILD)))

    def _before(self,schedule,pin):
        need(type(pin) is dict and set(pin) == {'workflow','run'} and positive(pin['run']),
             'no designation for the original before attempt')
        need(pin['workflow']['path'] == BEFORE_PATH,'wrong before workflow')
        return self._jobs_designation(schedule,'before',pin['workflow'],pin['run'])

    def before_receipts(self,schedule,pin):
        # Issuance is the only phase where the original designation cannot yet come from a signed issue.
        def designate(s,phase):
            need(s == schedule and phase == 'before','holder may only read the designated before attempt')
            return self._before(s,pin)
        return Receipts(self.c,self.read,self.source,designate,self.public,self.accepted,self.now,
                        supervised=True,provisional=True,page=self.read.page)

    def designated(self,schedule,phase):
        issue,bound = self.lineage(schedule)
        if phase == 'before':
            return self._before(schedule,issue['value'].get('before_attempt'))
        workflow = schedule['workflow']
        need(phase == 'after' and workflow['path'] == AFTER_PATH
             and bound['accepted']['attempt'] == 1,'wrong after workflow')
        return self._jobs_designation(schedule,phase,workflow,bound['accepted']['run'])

    def public(self,phase,schedule,value):
        if phase == 'after':
            return type(value) is dict
        return value == [] if schedule['prior'] is None else (
            type(value) is list and len(value) == 1 and
            set(value[0]) == {'id','body','user','issue_url','html_url','created_at','updated_at'} and
            value[0]['user'] == {'id':schedule['publisher'],'type':'Bot'})

    def receipts(self):
        return Receipts(self.c,self.read,self.source,self.designated,self.public,self.accepted,self.now,
                        supervised=True,provisional=True,page=self.read.page)

    def reconstruct(self,schedule,after,before):
        w,obs = schedule['workflow'],after['observer']
        run,rows = attempt_jobs(self.c,self.read,w,obs['revision'],obs['run'],schedule['actor'])
        retain,carrier = one_job(rows,RETAIN),one_job(rows,JOBS['after'])
        t = self.c.timestamp
        need(t(after['observed']) <= t(carrier['completed_at']) <= t(retain['started_at'])
             <= t(retain['completed_at']),'retained inputs are outside the original attempt')
        obj = decode(self.c,retained_notes(self.c,self.read,retain,run))
        need(type(obj) is dict and set(obj) == {'assignment','original','before','inputs'}
             and obj['assignment'] == assignment(self.c,schedule)
             and obj['original'] == digest(self.c.canonical(after))
             and obj['before'] == digest(self.c.canonical(before)),'retained public input binding differs')
        inputs = obj['inputs']
        need(type(inputs) is dict and set(inputs) == INPUTS
             and digest(self.c.canonical([inputs[k] for k in ('brief_text','material','requested')])) == schedule['scope'],
             'retained public input scope differs')
        self.check_retained(schedule,after,inputs,run,rows)
        return inputs

    def check_retained(self,schedule,after,inputs,run,rows):
        stock = one_job(rows,STOCK)
        step = stock_step(stock,PUBLISH)
        selected = after['data']['selection']
        producer = inputs['producer']
        bound = inputs['binding']
        instructions = self.source(run['head_sha'],INSTRUCTIONS)
        need(self.source(run['head_sha'],GUIDELINES) == instructions
             and bound['instructions_sha256'] == digest(instructions),'retained stock guideline source differs')
        summary = inputs['summary']
        expected = [(summary,'summary_sha256')]
        if selected['result'] == 'blocked':
            review, = inputs['reviews']
            inline, = inputs['inline']
            need((review['id'],review['submitted_at'],inline['id'],inline['created_at'],inline['updated_at']) ==
                 (selected['review'],selected['reviewed_at'],selected['inline'],selected['inline_at'],selected['inline_at']),
                 'retained review or inline identity differs')
            expected += [(review,'review_sha256'),(inline,'inline_sha256')]
        else:
            need(inputs['reviews'] == inputs['inline'] == [],'retained clean selection contains finding rows')
        need((summary['id'],summary['created_at'],summary['updated_at']) ==
             (selected['id'],selected['created'],selected['updated'])
             and all(digest(row['body'].encode()) == selected[key] for row,key in expected)
             and (producer['started_at'],producer['completed_at']) == (step['started_at'],step['completed_at'])
             == (after['data']['stock_started'],after['data']['stock_closed'])
             and producer['configured_scope_sha256'] == schedule['scope']
             and producer['binding'] == bound and producer['stock_job_id'] == after['data']['stock_job'] == stock['id']
             and all(bound[key] == schedule['target'][key]
                     for key in ('repository','repository_id','pr','pr_node_id','head_sha','base_sha'))
             and bound['workflow_sha'] == run['head_sha'] and bound['run_id'] == run['id'] and bound['run_attempt'] == 1
             and bound['workflow_ref'] == f'{REPO}/{AFTER_PATH}@refs/heads/main' and bound['provider'] == 'factory'
             and producer['pass_completion'] == stock_notes(self.c,self.read,stock,run,schedule,bound,
                                                            publication_at=summary['updated_at']),
             'retained input differs from the original stock phase or public snapshot')

    def complete_current_view(self,target,inputs,publisher):
        number = target['pr']
        need(type(number) is int and 0 < number < 10**9,'invalid public view PR')
        def rows(path,*,current=False):
            value = complete_page(self.c,self.read.page,path+'?per_page=100')
            need(type(value) is list and len(value) < 100
                 and all(type(row) is dict and positive(row['id']) for row in value)
                 and len({row['id'] for row in value}) == len(value),'incomplete public view')
            return [row for row in value if row['user']['id'] == publisher
                    and (not current or row.get('commit_id') == target['head_sha'])]
        root = f'/pulls/{number}'
        summary = rows(f'/issues/{number}/comments')
        need(len(summary) == 1,'publisher sticky is missing or ambiguous')
        def project(raw,expected):
            need(len(raw) == len(expected),'public view inventory differs')
            by_id = {r['id']:r for r in raw}
            return [project_row(by_id[row['id']],row) for row in expected]
        files = complete_page(self.c,self.read.page,root+'/files?per_page=100')
        need(type(files) is list and len(files) == len(inputs['files']) <= 8,'public file inventory differs')
        return dict(summary=project_row(summary[0],inputs['summary']),
                    reviews=project(rows(root+'/reviews',current=True),inputs['reviews']),
                    inline=project(rows(root+'/comments',current=True),inputs['inline']),
                    files=[project_row(row,expected) for row,expected in zip(files,inputs['files'],strict=True)])

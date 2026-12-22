"""Exact positive transition records; no credentials, broker, or provider entry point."""
import base64
import binascii
import re
from hashlib import sha1, sha256
from urllib.parse import parse_qsl, urlsplit

SCHEMA = 'dev-native-exact/v1'
APPROVAL = 'G1 native exact review: '
REPO = 'KleinPerkins/kp-pr-bot-canary'
RID = 1297059298
WRITER = 6075049
# Keep the predecessor roles' record sequence numbers stable.
ROLES = ('reserve', 'issue', 'terminal', 'attempt')
API_ROOT = f'https://api.github.com/repos/{REPO}'
SCHEDULE_PATH = '.github/native-exact-schedule.json'
RULE_CONFIG = ('id','source','source_type','name','target','enforcement','conditions','rules')


class Hold(ValueError):
    pass


def need(ok, error):
    if not ok:
        raise Hold(error)


def oid(value, size=40):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{%d}' % size, value) is not None


def digest(data):
    return sha256(data).hexdigest()


def project_row(row, expected):
    need(type(row) is dict and type(expected) is dict, 'public row has unexpected shape')
    return {key:(project_row(row[key],val) if type(val) is dict else row[key])
            for key,val in expected.items()}


def complete_page(contract,reader,path):
    need(callable(reader),'no qualified bounded page reader')
    response = reader(path)
    need(type(response) is tuple and len(response) == 2 and response[1] is None,
         'pagination continuation or incomplete bounded response')
    body = response[0]
    need(len(contract.canonical(body)) <= 131072,'bounded page exceeds byte limit')
    return body


def producer_comments(contract, read_page, pr, publisher, expected):
    need(callable(read_page) and type(pr) is int and 0 < pr < 10**9
         and type(publisher) is int and publisher > 0 and type(expected) is list and len(expected) <= 1,
         'no qualified bounded producer comment reader')
    root = f'/issues/{pr}/comments'
    seen, picked = set(), []
    last = None
    promised = False
    for page in range(1,5):
        rows,link = read_page(root+f'?per_page=100&page={page}')
        need(type(rows) is list and len(rows) <= 100 and type(link) is str and len(link) <= 2048,
             'comment page size or pagination metadata differs')
        relations = {}
        for item in link.split(',') if link else ():
            part = re.fullmatch(r'\s*<([^>]+)>;\s*rel="(next|prev|first|last)"\s*',item,re.ASCII)
            need(part is not None and part[2] not in relations,'unqualified comment pagination')
            url = urlsplit(part[1])
            query = parse_qsl(url.query,strict_parsing=True)
            params = dict(query)
            need(url.scheme == 'https' and url.netloc == 'api.github.com' and not url.fragment
                 and url.path == urlsplit(API_ROOT+root).path and len(query) == 2
                 and set(params) == {'per_page','page'} and params['per_page'] == '100'
                 and re.fullmatch('[1-9][0-9]{0,8}',params['page']),
                 'comment pagination escaped exact PR')
            relations[part[2]] = int(params['page'])
        need(('first' not in relations or relations['first'] == 1)
             and ('prev' not in relations or page > 1 and relations['prev'] == page-1),
             'comment pagination first or previous relation differs')
        if 'last' in relations:
            stated = relations['last']
            need(page <= stated <= 4 and (last is None or stated == last),
                 'comment pagination final page differs')
            last = stated
        next_page = relations.get('next')
        need(not promised or rows, 'an advertised comment page is empty')
        if last is not None:
            need(page <= last and (next_page is not None) == (page < last),
                 'comment pagination next and final page disagree')
        if next_page is not None:
            need(next_page == page+1 and next_page <= 4 and len(rows) == 100,
                 'comment pagination skips a page or claims a short intermediate page')
        promised = next_page is not None
        for row in rows:
            need(type(row) is dict and type(row.get('id')) is int and row['id'] > 0 and row['id'] not in seen
                 and type(row.get('user')) is dict and type(row['user'].get('id')) is int and row['user']['id'] > 0,
                 'comment identity absent or duplicated')
            seen.add(row['id'])
            if row['user']['id'] == publisher:
                need(row['user'].get('type') == 'Bot', 'producer comment actor type differs')
                picked.append(row)
        # Without a terminal declaration, a full page needs one more bounded GET.
        if next_page is None and (last == page or len(rows) < 100):
            break
    else:
        raise Hold('comment pagination bound exhausted')
    need(len(picked) == len(expected), 'complete producer inventory differs')
    projected = [project_row(row,wanted) for row,wanted in zip(picked,expected)]
    need(contract.canonical(projected) == contract.canonical(expected),'exact producer selection differs')
    return projected


def object_sha(row, kind, expected=None):
    need(type(row) is dict and row.get('type') == kind and oid(row.get('sha'))
         and (expected is None or row['sha'] == expected), 'Git Data object identity differs')
    return row['sha']


class CreateResponse:
    """Consume the original POST response from the existing holder's no-redirect transport."""
    def __init__(self, contract, open_response, number, *, attempt=False):
        need(type(number) is int and 0 < number < 10**9, 'no exact native publisher assignment')
        self.c, self.open_response, self.number = contract, open_response, number
        self.roles = 'reserve|issue|terminal|attempt' if attempt else 'reserve|issue|terminal'

    def __call__(self, path, payload):
        need(path in ('/git/refs','/git/tags'), 'outside native create-only transport')
        name = payload.get('tag') if path == '/git/tags' else payload.get('ref','').removeprefix('refs/tags/')
        need(isinstance(name,str) and
             re.fullmatch(rf'dev-review/native-{self.number}/[a-f0-9]{{64}}-({self.roles})',name),
             'outside native exact role namespace')
        if path == '/git/tags':
            need(set(payload) == {'tag','message','object','type'} and payload['type'] == 'commit'
                 and oid(payload['object']) and isinstance(payload['message'],str)
                 and len(payload['message'].encode()) <= self.c.MAX_RECORD, 'malformed native annotation create')
        else:
            need(set(payload) == {'ref','sha'} and payload['ref'] == 'refs/tags/'+name
                 and oid(payload['sha']), 'malformed native exact ref create')
        with self.open_response(path,payload) as response:
            status = response.status
            need(type(status) is int and status == 201 and response.geturl() == API_ROOT+path,
                 'original native create response is unconfirmed')
            data = response.read(2_000_001)
            need(len(data) <= 2_000_000, 'native create response exceeds bound')
            body = self.c.parse(data)
            need(type(body) is dict, 'native create response has no object')
        return status,body


def rule_revision(contract, value):
    need(type(value) is str and re.fullmatch(
        r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])',
        value), 'missing or malformed live ruleset revision')
    return contract.timestamp(value)


def owner_rule_proof(contract, rule, number):
    """Project the full configuration from the authenticated owner's current rule GET."""
    fields = (*RULE_CONFIG,'updated_at','bypass_actors')
    update = {'type':'update','parameters':{'update_allows_fetch_and_merge':False}}
    need(type(rule) is dict and all(k in rule for k in fields)
         and type(rule['id']) is int and 0 < rule['id'] < 10**19 and rule['id'] != 28823862
         and type(number) is int and 0 < number < 10**9
         and rule['source'] == REPO and rule['source_type'] == 'Repository'
         and type(rule['name']) is str and 0 < len(rule['name']) <= 255 and rule['name'].strip()
         and rule['target'] == 'tag' and rule['enforcement'] == 'active'
         and rule['conditions'] == {'ref_name':{'include':[f'refs/tags/dev-review/native-{number}/*'],'exclude':[]}}
         and rule['bypass_actors'] == []
         and type(rule['rules']) is list and len(rule['rules']) == 2
         and {'type':'deletion'} in rule['rules']
         and ({'type':'update'} in rule['rules'] or
              contract.canonical(update)
              in [contract.canonical(row) for row in rule['rules']]),
         'no exact owner-verified active native ruleset with explicit zero bypass')
    rule_revision(contract,rule['updated_at'])
    return {key:rule[key] for key in fields}


def verify_owner_rule(contract, proof, number):
    need(owner_rule_proof(contract,proof,number) == proof,'unexpected protected native rule proof fields')


def ref(target, role):
    need(role in ROLES and target['repository'] == REPO and target['repository_id'] == RID
         and type(target['pr']) is int and 0 < target['pr'] < 10**9 and oid(target['head_sha'])
         and isinstance(target['pr_node_id'], str) and re.fullmatch(r'PR_[\w-]{1,100}', target['pr_node_id'], re.ASCII),
         'unsupported exact native target')
    # Deliberately excludes base, policy and schedule revision. They cannot free a used head slot.
    head_slot = digest(f"{RID}/{target['pr_node_id']}/{target['head_sha']}".encode('ascii'))
    return f"dev-review/native-{target['pr']}/{head_slot}-{role}"


def check_rules(contract, read, policy, schedule):
    layer = schedule.get('rule')
    target = schedule['target']
    need(target['repository'] == REPO and type(target['repository_id']) is int and target['repository_id'] == RID,
         'native ruleset repository differs')
    verify_owner_rule(contract,layer,target['pr'])
    need(policy['portable_review_tag_ruleset'] == 28823862
         and policy['portable_review_tag_writer'] == WRITER
         and len(contract.review_keys(policy)) == 1, 'unqualified incumbent writer policy')
    contract.verify_review_ref_guard(read, policy)
    rule = read(f"/rulesets/{layer['id']}")
    # A redacted bypass list proves nothing. The protected owner read binds it to
    # the live revision; both readers must still observe the full public controls.
    need(type(rule) is dict and contract.canonical({k:rule.get(k) for k in RULE_CONFIG})
         == contract.canonical({k:layer[k] for k in RULE_CONFIG})
         and rule_revision(contract,rule.get('updated_at')) == rule_revision(contract,layer['updated_at'])
         and ('bypass_actors' not in rule or rule['bypass_actors'] == []),
         'live native ruleset differs from protected owner proof')


def load_schedule(contract, policy, read_blob, number):
    enrollment = policy.get('native_exact_assignment')
    need(type(enrollment) is dict and set(enrollment) == {'pr','repository_id','state','schedule_sha256'}
         and type(number) is int and 0 < number < 10**9 and type(enrollment['pr']) is int
         and type(enrollment['repository_id']) is int and enrollment['repository_id'] == RID and enrollment['pr'] == number
         and enrollment['state'] == 'assigned' and oid(enrollment['schedule_sha256'],64),
         'no qualified pinned native assignment')
    data = read_blob(SCHEDULE_PATH)
    need(type(data) is bytes and len(data) <= 30000 and digest(data) == enrollment['schedule_sha256'],
         'protected native schedule bytes do not match enrollment')
    schedule = contract.parse(data)
    need(type(schedule) is dict and contract.canonical(schedule) == data
         and type(schedule.get('pr')) is int and schedule['pr'] == number,
         'protected native schedule is not closed canonical assignment')
    verify_owner_rule(contract,schedule.get('rule'),number)
    return schedule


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


def git_oid(kind, content):
    return sha1(f'{kind} {len(content)}\0'.encode()+content).hexdigest()


def historical_workflow(read, revision, workflow):
    """Read one pinned historical workflow; commit/root binding comes from authenticated Git Data."""
    path = workflow['path']
    need(oid(revision) and re.fullmatch(r'\.github/workflows/[A-Za-z0-9_-]+\.(?:yml|yaml)',path)
         and workflow['repository'] == REPO and workflow['repository_id'] == RID
         and oid(workflow['content_sha256'],64), 'historical workflow is not explicitly pinned')
    repository = read('')
    need(repository['id'] == RID and repository['full_name'] == REPO,
         'historical repository identity differs')
    commit = read('/git/commits/'+revision)
    need(commit['sha'] == revision and oid(commit['tree']['sha']), 'historical commit identity differs')
    target = commit['tree']['sha']
    kinds = {'040000':'tree','100644':'blob','100755':'blob','120000':'blob','160000':'commit'}
    parts = path.split('/')
    for i, name in enumerate(parts):
        tree = read('/git/trees/'+target)
        rows = tree['tree']
        need(tree['sha'] == target and tree['truncated'] is False and type(rows) is list
             and 0 < len(rows) <= 256, 'historical tree is not complete and bounded')
        entries, encoded = {}, []
        for entry in rows:
            p, mode, kind, obj = (entry[k] for k in ('path','mode','type','sha'))
            need(isinstance(p,str) and re.fullmatch(r'[A-Za-z0-9_. -]{1,255}',p) and p not in ('.','..')
                 and p not in entries and kinds.get(mode) == kind and oid(obj),
                 'historical tree entry is not canonical')
            entries[p] = entry
            key = p.encode()+ (b'/' if kind == 'tree' else b'')
            encoded.append((key,mode.lstrip('0').encode()+b' '+p.encode()+b'\0'+bytes.fromhex(obj)))
        need(git_oid('tree',b''.join(raw for _,raw in sorted(encoded))) == target,
             'historical tree bytes do not match its Git object ID')
        entry = entries[name]
        leaf = i == len(parts)-1
        need(entry['mode'] == ('100644' if leaf else '040000'), 'workflow path is not a regular protected blob')
        target = entry['sha']
    obj = read('/git/blobs/'+target)
    size, content = obj['size'],obj['content']
    need(obj['sha'] == target and obj['encoding'] == 'base64' and type(size) is int and 0 < size <= 30000
         and type(content) is str and len(content) <= 41000, 'historical blob response differs or exceeds bound')
    try:
        encoded = content.replace('\n','')
        data = base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):
        raise Hold('historical blob encoding is untrusted') from None
    need(base64.b64encode(data).decode() == encoded and len(data) == size
         and git_oid('blob',data) == target and digest(data) == workflow['content_sha256'],
         'historical blob bytes do not match both pins')
    return data


def verify_run(contract, read, source, schedule, terminal, issue, *, collecting=False):
    workflow, target = schedule['workflow'], schedule['target']
    proof = terminal['capture']
    ids, inputs = proof['identity'], proof['inputs']
    binding, producer = inputs['binding'], inputs['producer']
    need(all(type(ids[k]) is int and ids[k] > 0 for k in ('run','attempt','job','command'))
         and ids['attempt'] == 1 and ids['publisher'] == schedule['publisher']
         and binding['head_sha'] == target['head_sha'] and binding['base_sha'] == target['base_sha']
         and binding['workflow_sha'] == target['base_sha']
         and binding['workflow_ref'] == REPO+'/'+workflow['path']+'@refs/heads/main'
         and binding['run_id'] == ids['run'] and binding['run_attempt'] == ids['attempt'],
         'selected capture lacks exact run binding')
    metadata = read(f"/actions/workflows/{workflow['id']}")
    url = f"/actions/runs/{ids['run']}/attempts/{ids['attempt']}"
    run = read(url)
    need(metadata['id'] == workflow['id'] and metadata['path'] == workflow['path']
         and run['id'] == ids['run'] and run['run_attempt'] == ids['attempt']
         and run['workflow_id'] == workflow['id'] and run['path'] == workflow['path']
         and run['repository']['id'] == RID and run['actor']['id'] == schedule['actor']
         and run['event'] == 'issue_comment' and run['head_sha'] == target['base_sha']
         and run['display_title'] == f"Native observation PR {target['pr']} comment {ids['command']}"
         and ((collecting and run['status'] == 'in_progress' and run['conclusion'] is None)
              or (run['status'] == 'completed' and run['conclusion'] == 'success')),
         'independent run identity or protected revision differs')
    workflow_source(workflow,run['head_sha'],source)
    command = read(f"/issues/comments/{ids['command']}")
    need(command['id'] == ids['command'] and command['user']['id'] == schedule['actor']
         and command['issue_url'] == f"{API_ROOT}/issues/{target['pr']}"
         and command['body'] == '@droid review --full'
         and command['created_at'] == command['updated_at']
         and contract.timestamp(issue['value']['issued_at']) <= contract.timestamp(command['created_at'])
         <= contract.timestamp(run['run_started_at']), 'authorized command or clock differs')
    jobs = read(url+'/jobs?per_page=100')
    rows = jobs['jobs']
    chosen = [j for j in rows if j['name'] == 'Factory publish']
    need(type(rows) is list and jobs['total_count'] == len(rows) <= 100 and len(chosen) == 1,
         'attempt job inventory is incomplete or ambiguous')
    job = chosen[0]
    steps = [s for s in job['steps'] if s['name'] == 'Publish from the exact stock action']
    need(job['id'] == ids['job'] and job['run_id'] == ids['run'] and job['run_attempt'] == ids['attempt']
         and job['head_sha'] == run['head_sha'] and job['status'] == 'completed' and job['conclusion'] == 'success'
         and len(steps) == 1 and steps[0]['status'] == 'completed' and steps[0]['conclusion'] == 'success'
         and steps[0]['started_at'] == producer['started_at']
         and steps[0]['completed_at'] == producer['completed_at'], 'independent publishing job or step differs')
    return command,run,steps[0]


def scope_evidence(command, merge, head, paths, prior):
    expected = sorted(paths)
    need(type(paths) is list and 0 < len(paths) <= 8 and len(set(paths)) == len(paths)
         and all(isinstance(p,str) and re.fullmatch(r'[A-Za-z0-9_./-]{1,180}',p)
                 and not p.startswith(('/', '-')) and all(x not in ('','.','..') for x in p.split('/'))
                 for p in paths), 'native public scope is not bounded')
    fields = command('diff','--name-status','-z','--no-renames',merge,head,'--').split(b'\0')
    need(fields[-1:] == [b''] and len(fields) == 2*len(expected)+1
         and all(x == b'M' for x in fields[:-1:2])
         and sorted(p.decode('ascii') for p in fields[1:-1:2]) == expected,
         'exact Git changes are outside eligible native scope')
    if prior is not None:
        old = prior['schedule']['target']
        need(oid(old['head_sha']) and old['merge_base_sha'] == merge
             and command('merge-base',head,old['head_sha']).strip() in (merge.encode(),old['head_sha'].encode()),
             'changed head has no verified shared remediation ancestry')


def current_schedule(contract, read, git_tuple, protected, trusted, policy_sha, author, *, ready):
    """Produce a current schedule from protected checkout bytes and fresh repository reads."""
    names = {'pr','node','head','rule','scope','paths','workflow','actor','publisher','start','expiry','prior'}
    need(set(protected) == names and type(protected['pr']) is int and 0 < protected['pr'] < 10**9
         and oid(protected['head']) and oid(trusted) and oid(policy_sha,64)
         and protected['actor'] == author, 'protected assignment is not exact')
    repo = read('')
    pr = read(f"/pulls/{protected['pr']}")
    base = read('/git/ref/heads/main')
    need(repo['id'] == RID and repo['full_name'] == REPO and repo['default_branch'] == 'main'
         and repo['private'] is False and repo['archived'] is False
         and pr['number'] == protected['pr'] and pr['node_id'] == protected['node']
         and pr['state'] == 'open' and pr['merged'] is False
         and pr['user']['id'] == author and pr['user']['type'] == 'User'
         and (not ready or pr['draft'] is False)
         and pr['base']['repo']['id'] == pr['head']['repo']['id'] == RID
         and pr['base']['ref'] == 'main' and pr['base']['sha'] == trusted == base['object']['sha']
         and pr['head']['sha'] == protected['head'], 'protected source or current target drifted')
    merge, diff = git_tuple(protected['head'],trusted,protected['paths'],protected['prior'])
    target = dict(repository=REPO, repository_id=RID, pr=protected['pr'], pr_node_id=protected['node'],
                  head_sha=protected['head'], base_sha=trusted, merge_base_sha=merge, diff_sha256=diff,
                  policy_sha256=policy_sha)
    need(contract.validate_tuple(target) == target, 'current exact Git scope differs')
    return dict({k: protected[k] for k in names-{'pr','node','head','paths'}}, target=target)


class Exact:
    def __init__(self, contract, read, policy, current, now,
                 validate_capture, source, *, comment_page=None):
        self.c, self.read, self.policy = contract, read, policy
        self.current, self.now, self.validate_capture = current, now, validate_capture
        self.source = source
        self.comment_page = comment_page

    def schedule(self):
        # The production binder must derive this from protected current main and exact PR/Git state,
        # not from a signed tag or the caller's requested head.
        s = self.current()
        need(set(s) == {'target','rule','scope','workflow','actor','publisher','start','expiry','prior'}
             and self.c.validate_tuple(s['target']) == s['target']
             and oid(s['scope'],64)
             and all(type(s[k]) is int and s[k] > 0 for k in ('actor','publisher'))
             and s['actor'] != s['publisher']
             and self.c.timestamp(s['start']) <= self.now() <= self.c.timestamp(s['expiry']),
             'no positively current exact schedule')
        check_rules(self.c, self.read, self.policy, s)
        workflow_source(s['workflow'],s['target']['base_sha'],self.source)
        return s

    def capture_result(self, schedule, value, issue, prior, *, historical=False, predecessor_seal=None):
        if self.policy.get('native_exact_notice_version') == 3:
            bound,seal = self.bound_attempt(schedule,issue)
            result = self.settlement().replay(schedule,value,issue,bound['value'],prior,historical=historical,
                                              predecessor_seal=predecessor_seal)
            need(self.bound_attempt(schedule,issue) == (bound,seal),'bound native attempt changed during replay')
            return result
        checked = verify_run(self.c,self.read,self.source,schedule,value,issue)
        if hasattr(self.validate_capture,'verified'):
            return self.validate_capture.verified(schedule,value,issue,prior,checked,historical)
        return self.validate_capture(schedule,value,issue,prior)

    def settlement(self):
        from native_settlement import Settlement
        need(type(self.validate_capture) is Settlement,'version 3 requires exact settlement rederivation')
        return self.validate_capture

    def prior_summary(self,prior):
        if self.policy.get('native_exact_notice_version') == 3:
            return self.settlement().prior_summary(prior)
        return prior['value']['capture']['inputs']['summary'] if prior else None

    def record(self, schedule, role, previous, value):
        need(oid(previous,64), 'invalid predecessor')
        if role == 'reserve':
            need(value is None and previous == '0'*64, 'invalid reservation')
        elif role == 'issue':
            fields = {'issued_at'}
            if self.policy.get('native_exact_notice_version') in (1,2,3):
                fields.add('pre_issue_receipt_sha256')
                need(oid(value.get('pre_issue_receipt_sha256'),64),'missing original pre-issue receipt commitment')
            if self.policy.get('native_exact_notice_version') == 3 and 'before_attempt' in value:
                fields.add('before_attempt')
                before = value['before_attempt']
                need(type(before) is dict and set(before) == {'workflow','run'}
                     and type(before['run']) is int and 0 < before['run'] < 2**63
                     and type(before['workflow']) is dict,'invalid original before-attempt designation')
            need(set(value) == fields and self.c.timestamp(schedule['start'])
                 <= self.c.timestamp(value['issued_at']) <= min(self.now(), self.c.timestamp(schedule['expiry'])),
                 'invalid issuance')
        elif role == 'attempt':
            need(self.policy.get('native_exact_notice_version') == 3 and type(value) is dict
                 and set(value) == {'workflow','issue','accepted'}
                 and type(value['workflow']) is int and value['workflow'] == schedule['workflow']['id']
                 and oid(value['issue'],64),'invalid durable native attempt binding')
            accepted = value['accepted']
            need(type(accepted) is dict and set(accepted) == {'command','run','attempt','consumed_at'}
                 and all(type(accepted[k]) is int and 0 < accepted[k] < 10**19 for k in ('command','run','attempt'))
                 and accepted['attempt'] == 1 and self.c.timestamp(schedule['start'])
                 <= self.c.timestamp(accepted['consumed_at']) <= min(self.now(),self.c.timestamp(schedule['expiry'])),
                 'native attempt has no exact pre-provider consume')
        else:
            need(role == 'terminal', 'unknown native role')
            if self.policy.get('native_exact_notice_version') == 3:
                self.settlement()
            self.validate_capture(schedule, value)
        return dict(schema=SCHEMA, role=role, target=schedule['target'],
                    schedule=digest(self.c.canonical(schedule)), previous=previous, value=value)

    def inspect(self, schedule, role, previous):
        name = ref(schedule['target'], role)
        observed = self.read('/git/ref/tags/'+name)
        need(observed['ref'] == 'refs/tags/'+name, 'exact protected ref differs')
        sha = object_sha(observed['object'],'tag')
        tag = self.read('/git/tags/'+sha)
        body = tag['message']
        need(tag['tag'] == name and tag['sha'] == sha
             and object_sha(tag['object'],'commit',schedule['target']['head_sha'])
             and isinstance(body,str) and body.startswith(self.c.MARKER)
             and len(body.encode()) <= self.c.MAX_RECORD, 'native annotation identity or size differs')
        sequence = ROLES.index(role)+1
        record = self.c.decode_record(body, self.c.review_keys(self.policy), sequence)
        need(self.c.MARKER+self.c.canonical(self.c.parse(body.removeprefix(self.c.MARKER))).decode() == body
             and self.record(schedule, role, previous, record['value']) == record, 'exact linked evidence differs')
        return record, digest(body.encode()), sha

    def bound_attempt(self, schedule, issue, issued=None):
        if issued is None:
            _, reserved, _ = self.inspect(schedule,'reserve','0'*64)
            found,issued,_ = self.inspect(schedule,'issue',reserved)
            need(found == issue,'native issue changed during attempt reconciliation')
        bound,seal,_ = self.inspect(schedule,'attempt',issued)
        need(bound['value']['issue'] == digest(self.c.canonical(issue))
             and self.c.timestamp(issue['value']['issued_at'])
             <= self.c.timestamp(bound['value']['accepted']['consumed_at']),
             'native attempt belongs to another original issue')
        return bound,seal

    def linked(self, schedule):
        _, reserved, _ = self.inspect(schedule, 'reserve', '0'*64)
        issue, issued, _ = self.inspect(schedule, 'issue', reserved)
        previous = self.bound_attempt(schedule,issue,issued)[1] if self.policy.get(
            'native_exact_notice_version') == 3 else issued
        terminal, sealed, _ = self.inspect(schedule, 'terminal', previous)
        return terminal, issue, sealed

    def predecessor(self, schedule):
        prior = schedule['prior']
        if prior is None:
            return None
        need(set(prior) == {'schedule','terminal_sha256'} and oid(prior['terminal_sha256'],64),
             'prior terminal is not positively designated')
        previous, target = prior['schedule'], schedule['target']
        old = previous['target']
        need(previous['prior'] is None and old['head_sha'] != target['head_sha']
             and all(old[k] == target[k] for k in ('repository','repository_id','pr','pr_node_id')),
             'prior terminal must belong to the same PR on a different head')
        terminal, issue, sealed = self.linked(previous)
        need(sealed == prior['terminal_sha256'], 'designated prior terminal differs')
        replay = {'predecessor_seal':sealed} if self.policy.get('native_exact_notice_version') == 3 else {}
        result = self.capture_result(previous, terminal['value'], issue, None,historical=True,**replay)
        if self.policy.get('native_exact_notice_version') == 3:
            self.confirm_v3(previous,sealed)
        need(self.c.verdict(result['report']) == 'fail', 'prior terminal is not an authoritative blocker')
        return terminal

    def terminal(self, expected=None):
        if hasattr(self.validate_capture,'reset'):
            self.validate_capture.reset()
        schedule = self.schedule()
        need(expected is None or expected == schedule['target'], 'scheduled current tuple differs')
        prior = self.predecessor(schedule)
        terminal, issue, sealed = self.linked(schedule)
        result = self.capture_result(schedule, terminal['value'], issue, prior)
        if self.policy.get('native_exact_notice_version') == 3:
            self.confirm_v3(schedule,sealed)
        need(self.schedule() == schedule, 'schedule moved while checking terminal')
        need(type(result) is dict and 'capture_sha256' not in result, 'invalid native review projection')
        return dict(result,capture_sha256=sealed), sealed

    def historical_terminal(self, schedule, expected, approved_at):
        """Replay retained evidence for follow-ups, never for current admission."""
        need(schedule['target'] == expected and self.c.timestamp(schedule['start']) <= approved_at
             <= self.c.timestamp(schedule['expiry']), 'historical native approval tuple or time differs')
        check_rules(self.c,self.read,self.policy,schedule)
        if hasattr(self.validate_capture,'reset'):
            self.validate_capture.reset()
        prior = self.predecessor(schedule)
        terminal, issue, sealed = self.linked(schedule)
        settled_at = (terminal['value']['settled_at'] if self.policy.get('native_exact_notice_version') == 3 else
                      terminal['value']['capture']['clocks']['collected'])
        need(self.c.timestamp(settled_at) <= approved_at,
             'native settlement is later than approval')
        result = self.capture_result(schedule,terminal['value'],issue,prior,historical=True)
        if self.policy.get('native_exact_notice_version') == 3:
            self.confirm_v3(schedule,sealed)
        return self.c.validate_record(dict(result,capture_sha256=sealed),expected,approved_at,
                                      passing=True,historical=True)

    def confirm_v3(self,schedule,seal):
        need(self.linked(schedule)[2] == seal,'exact terminal changed during replay')
        if schedule['prior'] is not None:
            prior = schedule['prior']
            need(self.linked(prior['schedule'])[2] == prior['terminal_sha256'],'predecessor changed during replay')


class Publisher:
    """Owned create-only endpoint boundary. Neither signing nor writer transport is acquired here."""
    def __init__(self, exact, create, sign, identity):
        policy = exact.policy
        need(identity == {'repository_id':RID, 'writer':WRITER, 'signer': next(iter(policy['portable_review_signers']))},
             'isolated publisher identity is not enrolled')
        self.exact, self.create, self.sign = exact, create, sign

    def publish(self, role, value, *, expected=None):
        need(role in ('reserve','issue','terminal') and self.exact.policy.get('native_exact_notice_version') != 3,
             'native v3 producer custody is disarmed')
        if hasattr(self.exact.validate_capture,'reset'):
            self.exact.validate_capture.reset()
        s = self.exact.schedule()
        need(expected is None or expected == s, 'publisher assignment moved before operation')
        c, previous = self.exact.c, '0'*64
        predecessor = self.exact.predecessor(s)
        if role != 'reserve':
            _, previous, _ = self.exact.inspect(s, 'reserve', previous)
        if role == 'terminal':
            issue, previous, _ = self.exact.inspect(s, 'issue', previous)
            self.exact.capture_result(s, value, issue, predecessor)
        def verify_issue_selection():
            if role == 'issue':
                prior = self.exact.prior_summary(predecessor)
                producer_comments(c,self.exact.comment_page,s['target']['pr'],s['publisher'],[prior] if prior else [])
        need(self.exact.schedule() == s, 'schedule drift before signing')
        verify_issue_selection()
        record = self.exact.record(s, role, previous, value)
        return self._publish_record(s,record,verify_issue_selection)[1]

    def _publish_record(self,s,record,recheck):
        c = self.exact.c
        role,previous = record['role'],record['previous']
        sequence = ROLES.index(role)+1
        maximum = dict(record=record, key_id='x'*64, sequence=sequence, signature='\x01'*2048)
        need(len(c.MARKER.encode())+len(c.canonical(maximum)) <= c.MAX_RECORD, 'native annotation exceeds signed cap')
        body = c.MARKER+c.canonical(self.sign(record,sequence)).decode()
        need(c.decode_record(body,c.review_keys(self.exact.policy),sequence) == record
             and len(body.encode()) <= c.MAX_RECORD, 'native publication has no enrolled signature')
        name, head = ref(s['target'], role), s['target']['head_sha']
        need(self.exact.schedule() == s, 'schedule drift before annotation')
        recheck()
        status, annotation = self.create('/git/tags', {'tag':name,'message':body,'object':head,'type':'commit'})
        sha = annotation['sha']
        need(type(status) is int and status == 201 and annotation.get('tag') == name and oid(sha)
             and annotation.get('message') == body and object_sha(annotation['object'],'commit',head)
             and self.exact.schedule() == s,
             'annotation creation or schedule is unconfirmed')
        recheck()
        # Adapter returns status from this request, not from a later GET. Exceptions are never retried.
        status, observed = self.create('/git/refs', {'ref':'refs/tags/'+name,'sha':sha})
        need(type(status) is int and status == 201 and observed['ref'] == 'refs/tags/'+name
             and object_sha(observed['object'],'tag',sha), 'first native creation unconfirmed')
        reread = self.exact.inspect(s, role, previous)
        need(reread == (record,digest(body.encode()),sha) and self.exact.schedule() == s,
             'exact publication or schedule drifted after create')
        recheck()
        return reread

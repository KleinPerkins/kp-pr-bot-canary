"""Detached settlement. All readers are explicit; no installed or write transport."""
from copy import deepcopy
from dataclasses import dataclass
from importlib import import_module
import os
from pathlib import Path
import stat
from subprocess import check_output, DEVNULL, SubprocessError

from native_capture import project_result
from native_exact import (REPO, RID, SCHEDULE_PATH, Exact, current_schedule, digest, load_schedule,
                          need, oid, verify_run, workflow_source)
from native_notice import PROVISIONAL, Receipts, assignment, validate_payload
from native_profile import slot

FINALITY = 'canary-same-attempt-success-observation/v1'
REPLAY_PROFILE = '.github/native-exact-replay.json'
REPLAY_POLICY = '.github/review-enrollments.json'
EVALUATOR_SHA256 = '59d963953e6c663c8da7266bb97b3a3d9796658229c5ebed94a2fd279c47914b'
SETTLEMENT_FILES = ('scripts/native_capture.py', 'scripts/native_exact.py', 'scripts/native_notice.py',
                    'scripts/native_profile.py', 'scripts/native_settlement.py')
EVALUATOR_FILES = dict(readback='native_review_readback',publication='native_review_publication',
                       scope='native_review_scope',material='native_review_material',
                       diff='native_review_diff',evidence='review_evidence')


class ApprovedReplay:
    """Independently supplied protected policy/profile bytes and a pinned evaluator closure."""
    def __init__(self,c,protected,scope_git,evaluator,evidence,resolutions,*,retained=None):
        self.c,self.protected,self.scope_git = c,protected,scope_git
        self.evaluator,self.evidence,self.resolutions = evaluator,evidence,resolutions
        self.retained = retained

    def __call__(self,schedule,inputs,at,history,tip):
        return self._evaluate(schedule,inputs,at,history,tip,self.protected(schedule))

    def predecessor(self,schedule,seal,inputs,at,history,tip):
        need(self.retained is not None and history == () and tip == self.evidence.GENESIS,
             'no bound first V3 predecessor replay')
        return self._evaluate(schedule,inputs,at,history,tip,self.retained(schedule,seal))

    def _evaluate(self,schedule,inputs,at,history,tip,pins):
        c = self.c
        policy_raw,profile_raw,manifest_raw = pins
        need(all(type(raw) is bytes and 0 < len(raw) <= 30000 for raw in
                 (policy_raw,profile_raw,manifest_raw)),'approved native replay pins are absent')
        policy,profile,manifest = (c.parse(raw) for raw in (policy_raw,profile_raw,manifest_raw))
        need(digest(policy_raw) == schedule['target']['policy_sha256']
             and digest(profile_raw) == policy['native_exact_profile_sha256']
             and digest(manifest_raw) == policy['native_exact_evaluator_sha256']
             and c.canonical(profile) == profile_raw and c.canonical(manifest) == manifest_raw
             and set(profile) == {'schema','slot','scope_sha256','policy'}
             and profile['schema'] == 'canary-exact-replay/v1' and profile['slot'] == slot(schedule)
             and profile['scope_sha256'] == schedule['scope']
             and digest(c.canonical([inputs[k] for k in ('brief_text','material','requested')])) == schedule['scope']
             and digest(self.evidence.canonical(profile['policy'])) == inputs['binding']['policy_sha256'],
             'protected replay profile or material differs')
        project = self.evaluator.project
        official = project.__globals__
        code = {'readback':self.evaluator.evaluate,'publication':project,
                'scope':self.evaluator.discover,'material':official['assess'],'diff':official['loci']}
        need(set(manifest) == set(code) | {'evidence'}
             and all(oid(value,64) for value in manifest.values()),'evaluator closure pin differs')
        need(official['E'] is self.evidence and self.evaluator.evidence is self.evidence,
             'evaluator evidence dependency differs')
        for name,function in code.items():
            need(digest(Path(function.__code__.co_filename).read_bytes()) == manifest[name],
                 'evaluator source differs from protected pin')
        need(digest(Path(self.evidence.__file__).read_bytes()) == manifest['evidence'],
             'evidence source differs from protected pin')
        def replay(git):
            return self.evaluator.evaluate(git,**inputs,policy=profile['policy'],history=history,history_tip=tip,
                                           now=at,attempt_observation=True,
                                           verified_resolutions=self.resolutions(schedule,git,inputs,history,tip))
        return self.scope_git(schedule['target'],replay)


def _protected_checkout(trusted):
    need(oid(trusted), 'no exact protected checkout revision')
    root = Path(__file__).resolve().parents[1]
    env = dict(PATH=os.defpath,LC_ALL='C',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,
               GIT_GRAFT_FILE=os.devnull,GIT_NO_LAZY_FETCH='1',GIT_ALLOW_PROTOCOL='',GIT_OPTIONAL_LOCKS='0',GIT_TERMINAL_PROMPT='0')

    def git(*args):
        return check_output(['git','--no-replace-objects','-C',str(root),*args],env=env,
                            stderr=DEVNULL,timeout=5)

    def checkout():
        need(git('rev-parse','--show-toplevel').rstrip() == os.fsencode(root)
             and git('rev-parse','HEAD').rstrip() == trusted.encode(),
             'trusted V3 checkout revision differs')

    def local(path,raw):
        file = root/path
        info = file.lstat()
        need(not file.parent.is_symlink() and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o111
             and info.st_size == len(raw) and file.read_bytes() == raw,
             'V3 checkout bytes differ from trusted blob')

    def blob(path,revision=trusted,*,materialized=True):
        row = git('ls-tree','-z',revision,'--',path)
        meta,sep,name = row.partition(b'\t')
        fields = meta.split()
        need(sep and name == path.encode()+b'\0' and len(fields) == 3
             and fields[:2] == [b'100644',b'blob'] and oid(fields[2].decode()),
             'V3 input is not an exact regular trusted blob')
        obj = fields[2].decode()
        size = git('cat-file','-s',obj).strip()
        maximum = 40000 if path in SETTLEMENT_FILES else 30000
        need(size.isdigit() and 0 < int(size) <= maximum,'trusted V3 blob exceeds bound')
        raw = git('cat-file','blob',obj)
        need(len(raw) == int(size),'trusted V3 blob size differs')
        if revision == trusted and materialized:
            local(path,raw)
        return raw

    return root, git, checkout, local, blob


def bind_v3_replay(c,trusted,policy_sha,number,*,current=None,scope_git=None,resolutions=None):
    """Current-slot, read-only entry; trusted revision, policy and readers must be independently supplied."""
    need(oid(trusted) and oid(policy_sha,64) and type(number) is int and 0 < number < 10**9
         and all(callable(reader) for reader in (current,scope_git,resolutions)),
         'no explicit protected V3 replay binding')
    root,git,checkout,local,blob = _protected_checkout(trusted)

    def pinned(read,policy_sha):
        policy_raw = read(REPLAY_POLICY)
        policy = c.parse(policy_raw)
        need(digest(policy_raw) == policy_sha and type(policy) is dict
             and policy.get('schema') == 'g1-review-enrollments/v1'
             and policy.get('repository_id') == RID and policy.get('enabled') is True
             and policy.get('native_exact_notice_version') == 3,
             'no pinned V3 policy')
        enrollment = policy.get('native_exact_assignment')
        need(type(enrollment) is dict and type(enrollment.get('pr')) is int,
             'no positively assigned V3 slot')
        frozen_raw = read(SCHEDULE_PATH)
        frozen = load_schedule(c,policy,lambda _:frozen_raw,number)
        need(type(frozen['pr']) is int and set(frozen) == {'pr','node','head','rule','scope','paths',
             'workflow','actor','publisher','start','expiry','prior'},'invalid frozen V3 assignment')
        profile_raw = read(REPLAY_PROFILE)
        profile = c.parse(profile_raw)
        need(digest(profile_raw) == policy.get('native_exact_profile_sha256')
             and type(profile) is dict and c.canonical(profile) == profile_raw
             and set(profile) == {'schema','slot','scope_sha256','policy'}
             and profile['schema'] == 'canary-exact-replay/v1'
             and profile['slot'] == [RID,number,frozen.get('node'),frozen.get('head')]
             and oid(profile['scope_sha256'],64) and profile['scope_sha256'] == frozen.get('scope')
             and type(profile['policy']) is dict,'unapproved canonical V3 replay profile')

        return policy_raw,policy,frozen_raw,frozen,profile_raw,profile

    def matches(s,source,pin,frozen,profile):
        need(type(s) is dict and type(s.get('target')) is dict,'no current exact V3 assignment')
        t = c.validate_tuple(s['target'])
        same = {k:v for k,v in s.items() if k != 'target'}
        return (t['repository'] == REPO and t['base_sha'] == source and t['policy_sha256'] == pin
                and slot(s) == profile['slot'] and s.get('scope') == profile['scope_sha256']
                and c.canonical(same) == c.canonical({k:v for k,v in frozen.items()
                                                    if k not in ('pr','node','head','paths')}))

    try:
        checkout()
        policy_raw,policy,frozen_raw,frozen,profile_raw,profile = pinned(blob,policy_sha)

        def exact_current():
            s = current(deepcopy(frozen))
            need(matches(s,trusted,policy_sha,frozen,profile),'current V3 assignment differs from protected schedule')
            return c.canonical(s)

        bound = exact_current()
        settle_raw = blob('scripts/native_settlement.py')
        need(Path(__file__) == root/'scripts/native_settlement.py'
             and digest(settle_raw) == policy.get('native_exact_settlement_sha256'),
             'settlement source differs from V3 policy')
        sources = {key:(f'scripts/{module}.py',blob(f'scripts/{module}.py'))
                   for key,module in EVALUATOR_FILES.items()}
        manifest_raw = c.canonical({key:digest(raw) for key,(_,raw) in sources.items()})
        need(digest(manifest_raw) == policy.get('native_exact_evaluator_sha256') == EVALUATOR_SHA256,
             'evaluator closure differs from V3 policy')
        modules = {key:import_module(name) for key,name in EVALUATOR_FILES.items()}
        need(all(Path(modules[key].__file__) == root/'scripts'/f'{module}.py'
                 for key,module in EVALUATOR_FILES.items()),'V3 evaluator is outside the trusted checkout')
        modules['evidence']._policy(profile['policy'])
    except (OSError,SubprocessError) as error:
        raise ValueError('cannot read exact V3 checkout inputs') from error

    def current_sources():
        try:
            checkout()
            for path,raw in ((REPLAY_POLICY,policy_raw),(SCHEDULE_PATH,frozen_raw),(REPLAY_PROFILE,profile_raw),
                             ('scripts/native_settlement.py',settle_raw),*sources.values()):
                local(path,raw)
        except (OSError,SubprocessError) as error:
            raise ValueError('cannot reread exact V3 checkout inputs') from error
    def protected(offered):
        need(c.canonical(offered) == bound == exact_current(),'current V3 assignment changed')
        current_sources()
        return policy_raw,profile_raw,manifest_raw

    def retained(offered,seal):
        designation = frozen['prior']
        need(type(designation) is dict and set(designation) == {'schedule','terminal_sha256'}
             and oid(seal,64) and seal == designation['terminal_sha256']
             and c.canonical(offered) == c.canonical(designation['schedule'])
             and bound == exact_current(),'V3 predecessor is not the designated sealed assignment')
        old = c.validate_tuple(offered['target'])
        target = c.parse(bound)['target']
        revision,pin = old['base_sha'],old['policy_sha256']
        need(offered['prior'] is None and old['head_sha'] != target['head_sha'] and revision != trusted
             and all(old[k] == target[k] for k in ('repository','repository_id','pr','pr_node_id','merge_base_sha')),
             'V3 predecessor source or same-PR lineage differs')
        current_sources()
        try:
            git('merge-base','--is-ancestor',revision,trusted)
            def read(path):
                return blob(path,revision)
            old_raw,old_policy,_,old_frozen,old_profile_raw,old_profile = pinned(read,pin)
            need(matches(offered,revision,pin,old_frozen,old_profile),'retained V3 assignment differs')
            # Exact checks both role chains with one writer policy. Rotation is not a replay fallback.
            custody = ('portable_review','portable_review_signers','portable_review_tag_writer',
                       'portable_review_tag_ruleset','portable_review_tag_ruleset_revision')
            need(all(k in old_policy and old_policy[k] == policy.get(k) for k in custody)
                 and offered['rule'] == frozen['rule'],'retained V3 custody policy differs')
            need(read('scripts/native_settlement.py') == settle_raw
                 and old_policy.get('native_exact_settlement_sha256') == digest(settle_raw),
                 'retained V3 settlement source differs')
            need(old_policy.get('native_exact_evaluator_sha256') == digest(manifest_raw)
                 and all(read(path) == raw for path,raw in sources.values()),
                 'retained V3 evaluator closure differs')
            modules['evidence']._policy(old_profile['policy'])
        except (OSError,SubprocessError) as error:
            raise ValueError('cannot read designated retained V3 source') from error
        return old_raw,old_profile_raw,manifest_raw

    return ApprovedReplay(c,protected,scope_git,modules['readback'],modules['evidence'],resolutions,retained=retained)


def bind_v3_draft(c,trusted,policy_sha,number,author,now,*,read,git_scope,scope_git,resolutions,
                  receipts=None,current_view=None,reconstruct=None,ready=False):
    """Bind a draft to protected checkout data, with no checkout, fetch or writer fallback."""
    _,git,checkout,local,blob = _protected_checkout(trusted)
    try:
        checkout()
        policy_raw = blob(REPLAY_POLICY)
        need(digest(policy_raw) == policy_sha, 'protected native draft policy drifted')
        policy = c.parse(policy_raw)
        need(type(policy) is dict and policy.get('portable_review') == 'v2'
             and policy.get('native_exact_notice_version') == 3, 'no pinned V3 draft policy')
        enrolled = policy.get('native_exact_assignment')
        need(type(enrolled) is dict and enrolled.get('state') == 'assigned'
             and enrolled.get('pr') == number, 'no positive native draft assignment')
        frozen_raw = blob(SCHEDULE_PATH)
        frozen = load_schedule(c,policy,lambda _:frozen_raw,number)
        sources = {path:blob(path) for path in SETTLEMENT_FILES}
    except (OSError,SubprocessError) as error:
        raise ValueError('cannot materialize exact V3 draft checkout') from error

    if receipts is None and current_view is None and reconstruct is None:
        from native_actions import Readback
        adapter = Readback(c,read,policy,blob,now)
        receipts,current_view,reconstruct = adapter.receipts(),adapter,adapter.reconstruct

    def draft_read(path):
        row = read(path)
        if path == f'/pulls/{number}':
            need(row.get('draft') is (not ready),
                 'native settlement requires the PR to remain ready' if ready else
                 'native settlement requires the draft to remain open')
        return row

    def current(expected):
        need(c.canonical(expected) == frozen_raw,'protected native draft assignment drifted')
        try:
            checkout()
            for path,raw in ((REPLAY_POLICY,policy_raw),(SCHEDULE_PATH,frozen_raw),*sources.items()):
                local(path,raw)
        except (OSError,SubprocessError) as error:
            raise ValueError('cannot reread exact V3 draft checkout') from error
        return current_schedule(c,draft_read,git_scope,frozen,trusted,policy_sha,author,ready=ready)

    def source(revision,path):
        prior = frozen['prior']
        try:
            if revision == trusted:
                need(path == frozen['workflow']['path'],'unapproved current workflow path')
            else:
                need(prior is not None and revision == prior['schedule']['target']['base_sha']
                     and path == prior['schedule']['workflow']['path'],'unapproved predecessor workflow')
                git('merge-base','--is-ancestor',revision,trusted)
            # Workflow source is data and need not be on disk in a sparse checkout.
            return blob(path,revision,materialized=False)
        except (OSError,SubprocessError) as error:
            raise ValueError('cannot read retained V3 draft workflow') from error

    replay = bind_v3_replay(c,trusted,policy_sha,number,current=current,
                            scope_git=scope_git,resolutions=resolutions)
    workflow_source(frozen['workflow'],trusted,source)
    observed = lambda:current(frozen)
    settlement = Settlement(c,read,source,observed,now,
                            Bindings(receipts,current_view,reconstruct,replay,replay.evidence))
    return Exact(c,read,policy,observed,now,settlement,source)


def check_collection(c, read, source, schedule, issue, payload, inputs):
    """Independent check at the supervisor, before the attempt can finish."""
    candidate = capture(schedule,payload,inputs)
    command,run,step = verify_run(c,read,source,schedule,candidate,issue,collecting=True)
    check_clocks(c,payload,command,run,step)
    need(run['status'] == 'in_progress' and run['conclusion'] is None,
         'original after collection is not inside the exact live attempt')


def capture(schedule,payload,inputs):
    data,obs = payload['data'],payload['observer']
    return dict(capture=dict(inputs=inputs,identity=dict(run=obs['run'],attempt=obs['attempt'],
                job=data['stock_job'],command=payload['accepted']['command'],publisher=schedule['publisher'])))


def check_clocks(c,payload,command,run,step):
    row,data = payload['data']['selection'],payload['data']
    need((row['command_at'],row['run_started'],data['stock_started'],data['stock_closed']) ==
         (command['created_at'],run['run_started_at'],step['started_at'],step['completed_at']),
         'independent exact stock or command clocks differ')


def publication(c,reader,schedule,inputs):
    observed = reader.complete_current_view(schedule['target'],inputs,schedule['publisher'])
    need(c.canonical(observed) == c.canonical({k:inputs[k] for k in ('summary','reviews','inline','files')}),
         'complete current producer selection differs')
    return observed


def settle(c,*, receipts, read, source, current, now, schedule, issue, bound, reconstruct, current_view,
           evaluate, expected=None, historical=False, publication_out=None, source_check=None):
    """Derive, or independently compare, a terminal value. Never publish or retry here."""
    need(isinstance(receipts,Receipts) and receipts.supervised and receipts.provisional
         and ((historical and expected is not None) or (not historical and current() == schedule))
         and issue['role'] == 'issue' and issue['schedule'] == assignment(c,schedule)
         and issue['target'] == schedule['target'],
         'current protected reconciliation is unavailable')
    issue_id = digest(c.canonical(issue))
    need(bound['workflow'] == schedule['workflow']['id'] and bound['issue'] == issue_id
         and bound['accepted'] == receipts.accepted(schedule,issue_id),
         'no exact original attempt binding and consume')
    before,first = receipts.read_phase(schedule,'before',completed_by=c.timestamp(issue['value']['issued_at']))
    after,original,carrier_closed = receipts.read_phase(schedule,'after',with_carrier=True)
    after_bytes = c.canonical(after)
    validate_payload(c,'after',after,schedule,receipts.public,provisional=True)
    need(after['schema'] == PROVISIONAL and oid(original,64)
         and before['reservation'] == after['reservation'] == issue['previous']
         and first == after['before'] == issue['value']['pre_issue_receipt_sha256']
         and after['issue'] == issue_id and after['accepted'] == bound['accepted'],
         'original receipt and protected command lineage differ')
    if expected is not None:
        need((expected['issue'],expected['original_sha256'],expected['run'],expected['attempt']) ==
             (issue_id,original,bound['accepted']['run'],bound['accepted']['attempt']),
             'terminal does not belong to the bound original attempt')
    inputs = deepcopy(reconstruct(after,before))
    row = after['data']['selection']
    need(inputs['producer']['terminal']['status'] == 'in_progress'
         and inputs['producer']['terminal']['conclusion'] is None
         and inputs['producer']['publisher_id'] == schedule['publisher']
         and inputs['summary']['id'] == row['id'] and inputs['summary']['created_at'] == row['created']
         and inputs['summary']['updated_at'] == row['updated']
         and [r['id'] for r in inputs['reviews']] == ([row['review']] if row['result'] == 'blocked' else [])
         and [r['id'] for r in inputs['inline']] == ([row['inline']] if row['result'] == 'blocked' else [])
         and (row['result'] != 'blocked' or
              (inputs['reviews'][0]['submitted_at'],inputs['inline'][0]['created_at']) ==
              (row['reviewed_at'],row['inline_at']))
         and all(inputs['binding'][k] == schedule['target'][k]
                 for k in ('repository','repository_id','pr','pr_node_id','head_sha','base_sha'))
         and inputs['producer']['diff_sha256'] == schedule['target']['diff_sha256']
         and inputs['producer']['merge_base_sha'] == schedule['target']['merge_base_sha'],
         'typed reconstruction or protected tuple differs')
    candidate = capture(schedule,after,inputs)
    command,run,step = verify_run(c,read,source,schedule,candidate,issue)
    read_at = now()
    check_clocks(c,after,command,run,step)
    attempt = (after['observer']['run'],after['observer']['attempt'])
    t = c.timestamp
    selected = ({k:inputs[k] for k in ('summary','reviews','inline','files')} if historical else
                publication(c,current_view,schedule,inputs))
    def recheck():
        command2,run2,step2 = verify_run(c,read,source,schedule,candidate,issue)
        reread,reread_sha,carrier_reread = receipts.read_phase(schedule,'after',with_carrier=True)
        need((command2,step2) == (command,step)
             and all(run2[k] == run[k] for k in ('run_started_at','check_suite_id'))
             and (historical or publication(c,current_view,schedule,inputs) == selected)
             and c.canonical(reread) == after_bytes and reread_sha == original and carrier_reread == carrier_closed
             and receipts.accepted(schedule,issue_id) == bound['accepted']
             and (historical or current() == schedule),'settlement source drifted')
    recheck()
    checked_at = now()
    # The exact-attempt response establishes success, not when the workflow finished.
    success_at = read_at.isoformat() if expected is None else expected['attempt_success_observed_at']
    verified_at = checked_at.isoformat() if expected is None else expected['settled_at']
    need(t(schedule['start']) <= t(after['observed']) <= t(carrier_closed) <= t(success_at)
         <= t(verified_at) <= min(t(schedule['expiry']),checked_at)
         and t(success_at) <= read_at <= checked_at
         and (historical or checked_at <= t(schedule['expiry'])),
         'exact attempt success observation is outside the assigned window')
    timing = dict(receipt_observed_at=after['observed'],carrier_closed_at=carrier_closed,
                  attempt_success_observed_at=success_at)
    producer = inputs['producer']
    views = [selected[k] for k in ('summary','reviews','inline','files')]
    views += [producer['threads'],producer.get('sticky_update')]
    producer['publication_final'] = dict(status='final',binding=inputs['binding'],
                                         observation_sha256=digest(c.canonical(views)))
    producer['terminal'] = dict(schema=FINALITY,binding=inputs['binding'],status='completed',
                                conclusion='success',original_sha256=original,**timing)
    result = evaluate(inputs,verified_at)
    common = result['record']
    need(result['outcome'] in ('blocked','pass') and type(common) is bytes
         and result['tip'] == digest(common)
         and (historical or (current() == schedule and t(verified_at) <= now() <= t(schedule['expiry']))),
         'no authoritative common settlement')
    value = dict(schema=FINALITY,assignment=after['assignment'],issue=after['issue'],original_sha256=original,
                 run=attempt[0],attempt=attempt[1],settled_at=verified_at,**timing,
                 publication_sha256=producer['publication_final']['observation_sha256'],
                 common=result['tip'],outcome=result['outcome'])
    need(expected is None or c.canonical(expected) == c.canonical(value),'conflicting terminal settlement')
    if publication_out is not None:
        publication_out(inputs)
    if source_check is not None:
        source_check(recheck)
    return value,result


@dataclass(frozen=True)
class Bindings:
    receipts: Receipts
    current_view: object
    reconstruct: object
    evaluate: object
    evidence: object


class Settlement:
    """Version 3 exact terminal binder; only independently designated sealed history is replayed."""
    def __init__(self,c,read,source,current,now,bindings):
        need(type(bindings) is Bindings and isinstance(bindings.receipts,Receipts)
             and bindings.receipts.supervised and bindings.receipts.provisional
             and callable(bindings.reconstruct) and callable(bindings.receipts.accepted)
             and type(bindings.evaluate) is ApprovedReplay and bindings.evaluate.evidence is bindings.evidence
             and callable(getattr(bindings.current_view,'complete_current_view',None)),
             'no qualified provisional settlement readers')
        self.c,self.read,self.source,self.current,self.now,self.b = c,read,source,current,now,bindings
        self.reset()

    def reset(self):
        self.earlier = {}

    def __call__(self,schedule,value):
        fields = {'schema','assignment','issue','original_sha256','run','attempt','receipt_observed_at',
                  'carrier_closed_at','attempt_success_observed_at','settled_at','publication_sha256','common','outcome'}
        need(type(value) is dict and set(value) == fields and value['schema'] == FINALITY
             and value['assignment'] == assignment(self.c,schedule) and type(value['run']) is int
             and value['run'] > 0 and type(value['attempt']) is int and value['attempt'] == 1
             and all(oid(value[k],64) for k in ('issue','original_sha256','publication_sha256','common'))
             and value['outcome'] in ('blocked','pass'),'not an exact settled terminal value')
        t = self.c.timestamp
        need(t(schedule['start']) <= t(value['receipt_observed_at']) <= t(value['carrier_closed_at'])
             <= t(value['attempt_success_observed_at'])
             <= t(value['settled_at']) <= t(schedule['expiry']),'terminal clocks do not belong to assignment')

    def prior_summary(self,prior):
        if prior is None:
            return None
        key = prior['value']['common']
        need(key in self.earlier,'no independently rederived historical publication')
        return deepcopy(self.earlier[key][1])

    def derive(self,schedule,issue,bound,prior,*,expected=None,historical=False,source_check=None,
               predecessor_seal=None):
        b,c = self.b,self.c
        tip,rows = b.evidence.GENESIS,()
        previous = self.prior_summary(prior)
        if prior is not None:
            tip = prior['value']['common']
            rows = (self.earlier[tip][0],)
        def reconstruct(after,before):
            need(before['data'] == ([previous] if previous is not None else []),
                 'original before does not preserve the designated blocker')
            return b.reconstruct(schedule,after,before)
        retained = []
        def evaluate(inputs,at):
            if predecessor_seal is not None:
                return b.evaluate.predecessor(schedule,predecessor_seal,inputs,at,rows,tip)
            return b.evaluate(schedule,inputs,at,rows,tip)
        value,result = settle(c,receipts=b.receipts,read=self.read,source=self.source,current=self.current,
                              now=self.now,schedule=schedule,issue=issue,bound=bound,reconstruct=reconstruct,
                              current_view=b.current_view,
                              evaluate=evaluate,
                              expected=expected,historical=historical,publication_out=retained.append,
                              source_check=source_check)
        self(schedule,value)
        return value,result,retained[0]

    def replay(self,schedule,value,issue,bound,prior,*,historical,predecessor_seal=None):
        self(schedule,value)
        need(predecessor_seal is None or (historical and prior is None and value['outcome'] == 'blocked'),
             'V3 predecessor must replay a retained first blocker')
        _,result,inputs = self.derive(schedule,issue,bound,prior,expected=value,historical=historical,
                                      predecessor_seal=predecessor_seal)
        if historical:
            self.earlier[value['common']] = (result['record'],inputs['summary'])
        return project_result(self.c,self.b.evidence,schedule['target'],value['run'],
                              inputs['producer']['started_at'],inputs['producer']['completed_at'],result)

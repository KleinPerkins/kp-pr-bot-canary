"""Read-side native binder. Only a protected public profile may supply replay inputs."""
from copy import deepcopy
from hashlib import sha256
from native_exact import complete_page, producer_comments, project_row


class Hold(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def digest(value):
    return sha256(value).hexdigest()


def p3_queue(contract, history):
    rows = []
    for active in history:
        f = active['finding']
        need(f['priority'] == 'P3','unsupported review follow-up priority')
        detail = (dict(trigger=f"At the reviewed line in {f['path']}", observed=f['combined_detail']['body'],
                       expected=f['combined_detail']['verification'], consequence=f['combined_detail']['why'],
                       acceptance=f['combined_detail']['verification']) if 'combined_detail' in f else
                  {key:f[key] for key in ('trigger','observed','expected','consequence','acceptance')})
        rows.append(dict(id=f['id'],severity='P3',path=f['path'],line=f['line'],title=f['title'],**detail))
    need(len({f['id'] for f in rows}) == len(rows), 'duplicate native follow-up root')
    contract.validate_report(dict(coverage='complete',summary='Native P3 queue',findings=rows,resolutions=[]))
    return rows


class Capture:
    def __init__(self, contract, read, evaluator, evidence, approved_profile, exact_git, now, *, comment_page=None,
                 publication_page=None):
        self.c, self.read, self.evaluator, self.e = contract, read, evaluator, evidence
        self.profile, self.exact_git, self.now = approved_profile, exact_git, now
        self.comment_page = comment_page
        self.publication_page = publication_page
        self.earlier = None

    def reset(self):
        self.earlier = None

    def approved(self, schedule, value):
        need(type(value) is dict and set(value) == {'capture','common'}
             and self.c.matching(value['common'],'[a-f0-9]{64}'), 'bad native capture shape')
        proof = value['capture']
        need(type(proof) is dict and set(proof) == {'identity','inputs','prior_sticky','receipt','clocks'}
             and set(proof['inputs']) == {'binding','producer','summary','reviews','inline','files'},
             'native public capture fields differ')
        # This closure must be pinned, independently authorized, and unable to admit unknown bytes.
        approved = self.profile(schedule, digest(self.c.canonical(proof)))
        need(type(approved) is tuple and len(approved) == 3, 'qualified public replay profile unavailable')
        scope, policy, resolutions = approved
        need(type(scope) is list and len(scope) == 3
             and digest(self.c.canonical(scope)) == schedule['scope']
             and digest(self.e.canonical(policy)) == proof['inputs']['binding']['policy_sha256'],
             'public scope or native policy commitment differs')
        return scope, policy, resolutions

    def __call__(self, schedule, value, issue=None, prior=None):
        self.approved(schedule,value)
        need(issue is None, 'native capture requires independent run verification')

    def current_view(self, target, inputs, publisher):
        pr = target['pr']
        root = f'/pulls/{pr}'

        def rows(route, name, *, one=False):
            suffix = route+'?per_page=100'
            actual = (complete_page(self.c,self.publication_page,suffix) if self.publication_page is not None
                      else self.read(suffix))
            need(type(actual) is list and len(actual) < 100, 'public selection is not complete and bounded')
            expected = [inputs[name]] if one else inputs[name]
            if name != 'files':
                actual = [row for row in actual if row['user']['id'] == publisher]
            need(len(actual) == len(expected), 'current producer selection differs')
            key = 'filename' if name == 'files' else 'id'
            indexed = {row[key]:row for row in actual}
            need(len(indexed) == len(actual), 'duplicate current publication identity')
            data = [project_row(indexed[row[key]],row) for row in expected]
            need(self.c.canonical(data) == self.c.canonical(expected), 'current exact publication bytes differ')
            return data[0] if one else data

        summary = (producer_comments(self.c,self.comment_page,pr,publisher,[inputs['summary']])[0]
                   if self.comment_page is not None else rows(f'/issues/{pr}/comments','summary',one=True))
        return {'summary': summary,
                'reviews':rows(root+'/reviews','reviews'),
                'inline':rows(root+'/comments','inline'),
                'files':rows(root+'/files','files')}

    def complete_current_view(self,target,inputs,publisher):
        need(callable(self.comment_page) and callable(self.publication_page),
             'no complete protected publication transport')
        return self.current_view(target,inputs,publisher)

    def verified(self, schedule, value, issue, prior, observed, historical):
        scope, policy, resolutions = self.approved(schedule,value)
        if hasattr(self.profile,'check_first'):
            self.profile.check_first(schedule,value,issue)
        proof = deepcopy(value['capture'])
        inputs, receipt, clocks = proof['inputs'],proof['receipt'],proof['clocks']
        ids, producer, binding = proof['identity'],inputs['producer'],inputs['binding']
        target = schedule['target']
        time = self.c.timestamp
        command, run, step = observed
        need(receipt['identity'] == ids and ids['publisher'] == schedule['publisher'] == producer['publisher_id']
             and all(binding[k] == target[k] for k in ('repository','repository_id','pr','pr_node_id','head_sha','base_sha'))
             and producer['merge_base_sha'] == target['merge_base_sha'] and producer['diff_sha256'] == target['diff_sha256']
             and clocks['command'] == command['created_at'] and clocks['run_started'] == run['run_started_at']
             and clocks['step_started'] == step['started_at'] and clocks['step_closed'] == step['completed_at']
             and clocks['closed'] == receipt['closed_at'] == step['completed_at']
             and time(issue['value']['issued_at']) <= time(clocks['command']) <= time(clocks['run_started'])
             <= time(clocks['step_started']) <= time(clocks['closed']) <= time(receipt['received_at'])
             <= time(clocks['collected']) <= self.now()
             and time(clocks['collected']) <= time(schedule['expiry']),
             'independent run, collection or scope chronology differs')
        history, tip = [], self.e.GENESIS
        note = proof['prior_sticky']
        if prior is None:
            need(not note,'unexpected original sticky witness')
        else:
            old = prior['value']['capture']
            original = old['inputs']['summary']
            tip = prior['value']['common']
            need(self.earlier is not None and self.earlier[0] == tip
                 and note['slot'] == ids['slot']
                 and note['selection_sha256'] == digest(self.c.canonical(original))
                 and time(old['clocks']['collected']) <= time(note['read_at']) <= time(issue['value']['issued_at']),
                 'original sticky or exact predecessor replay unavailable')
            history = [self.earlier[1]]
        if not historical:
            inputs.update(self.current_view(target,inputs,ids['publisher']))
        if prior is not None:
            producer['sticky_update'] = dict(binding=binding, observed_before=note['read_at'],
                                             previous=[original],current=[inputs['summary']])
        for key,val in zip(('brief_text','material','requested'),scope):
            inputs[key] = val
        views = [inputs[k] for k in ('summary','reviews','inline','files')]
        views += [producer.get('threads'),producer.get('sticky_update')]
        need(digest(self.e.canonical(views)) == receipt['selection_sha256']
             == producer['publication_final']['observation_sha256'], 'first publication does not reproduce exact bytes')

        def replay(git):
            return self.evaluator(git,**inputs,policy=policy,history=history,history_tip=tip,
                                  now=clocks['collected'] if historical else self.now().isoformat(),
                                  verified_resolutions=resolutions(git,inputs,history,tip))
        result = self.exact_git(target,replay)
        common = result['record']
        need(result['outcome'] in ('pass','blocked') and common is not None and digest(common) == value['common']
             and result['tip'] == value['common'], 'common history is not an exact supported settlement')
        if historical:
            self.earlier = (result['tip'],common)
        return project_result(self.c,self.e,target,ids['run'],clocks['step_started'],clocks['closed'],result)


def project_result(c,e,target,run,started,closed,result):
    row = e.parse_json(result['record'])
    findings = []
    for active in result['open_blockers']:
        f = active['finding']
        findings.append(dict(id=f['id'],severity=f['priority'],path=f['path'],line=f['line'],title=f['title'],
                             trigger='See exact protected finding',observed='The reviewed change has a blocker',
                             expected='Apply a verified resolution',consequence='Native admission held',
                             acceptance='Recheck the exact changed source'))
    report = dict(coverage='complete',summary='Exact protected native review',findings=findings,
                  resolutions=[dict(id=r['id'],evidence=r['evidence']) for r in row['applied_resolutions']])
    return dict(schema=c.SCHEMA,id=f"{run:032x}",tuple=target,route='factory-native-protected',
                started_at=started,completed_at=closed,report=report,p3=p3_queue(c,result['p3_history']),
                rubric_sha256=digest(c.RUBRIC.encode()))

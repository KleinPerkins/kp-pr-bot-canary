"""Fixed-operation boundary for a separately qualified local custody owner."""
from threading import Lock
from types import MappingProxyType

from native_exact import CreateResponse, Publisher, RID, digest, need, oid, producer_comments, ref

FILES = ('native_capture.py', 'native_exact.py', 'native_holder.py',
         'native_profile.py', 'review_contract.py', 'reviewer_app.py')
NOTICE_FILES = FILES + ('native_notice.py',)
SUPERVISED_FILES = NOTICE_FILES + ('native_supervisor.py',)
SETTLEMENT_FILES = SUPERVISED_FILES + ('native_settlement.py','native_actions.py','native_observer_child.py',
    'native_consume_guard.py','native_review_readback.py','native_review_scope.py','native_review_diff.py',
    'native_review_material.py','native_review_publication.py','review_evidence.py','native_stock_results.py')


def verify_package(manifest, read_installed, read_protected, *, notices=False, supervised=False, settlement=False):
    files = SETTLEMENT_FILES if settlement else SUPERVISED_FILES if supervised else NOTICE_FILES if notices else FILES
    need(type(manifest) is dict and set(manifest) == set(files), 'native package closure differs')
    for name in files:
        expected = manifest[name]
        need(oid(expected, 64), 'invalid native package pin')
        actual, protected = read_installed(name), read_protected(name)
        need(type(actual) is bytes and 0 < len(actual) <= 300_000 and actual == protected
             and digest(actual) == expected, 'installed native package differs from protected closure')


class Holder:
    def __init__(self, exact, custody, open_response, sign, identity, package_check, *, start=None, designated=None, before_designated=None):
        self.exact, self.custody = exact, custody
        self.open_response, self.sign, self.identity = open_response, sign, identity
        self.package_check = package_check
        self.start = start
        self.designated = designated
        self.before_designated = before_designated
        self._first_lock = Lock()
        self._first_scope = None
        self._first_stage = None
        self._issue_ack = self._attempt_ack = None

    def invoke(self, operation):
        need(type(operation) is str and operation in ('reserve', 'issue', 'terminal'),
             'unsupported native operation')
        self.package_check()
        schedule = self.exact.schedule()
        number = schedule['target']['pr']
        need(schedule['target']['repository_id'] == RID, 'outside native repository')
        if self.exact.policy.get('native_exact_notice_version') == 3:
            return self._invoke_settlement(operation,schedule)
        value = None
        if operation == 'terminal':
            value = self.custody.terminal(schedule)
        # No caller-selected path, tuple, payload, time, command, identity, or credential.
        publisher = Publisher(self.exact, CreateResponse(self.exact.c, self.open_response, number),
                              self.sign, self.identity)
        version = self.exact.policy.get('native_exact_notice_version')
        if version in (1,2):
            from native_notice import Receipts
            need(isinstance(self.custody.observer,Receipts) and self.custody.observer.supervised == (version == 2),
                 'no qualified protected notice reader')
            need(operation != 'reserve','notice reserve must not outlive its issuing invocation')
            if operation == 'issue':
                # A protected holder must atomically burn the stable slot durably, before
                # even the reserve POST. No proof of that first start means no write.
                from native_exact import ref
                need(self.start is not None and self.start(ref(schedule['target'],'reserve')) is True,
                     'no durable single-start authority')
                reserved = publisher.publish('reserve',None,expected=schedule)
                prior = self.exact.predecessor(schedule)
                selection = [] if prior is None else [prior['value']['capture']['inputs']['summary']]
                before = self.custody.observer.before(schedule,reserved,selection,self.exact.now())
                value = {'issued_at':self.exact.now().isoformat(),'pre_issue_receipt_sha256':before}
        elif operation == 'issue':
            value = {'issued_at': self.exact.now().isoformat()}
        seal = publisher.publish(operation, value, expected=schedule)
        return MappingProxyType({'operation': operation, 'sha256': seal,
                                 'dispatch_allowed': operation == 'issue'})

    def _invoke_settlement(self,operation,schedule):
        need(operation == 'terminal','native v3 issuance remains disarmed')
        # A missing exact terminal cannot distinguish pending work from lost acknowledgement.
        _,seal = self.exact.terminal(schedule['target'])
        need(self.exact.schedule() == schedule,'native schedule changed during reconciliation')
        return MappingProxyType(dict(state='confirmed',sha256=seal,dispatch_allowed=False))

    def first_result(self, operation):
        """Explicit producer replay. Never forwards a command or dispatches a provider."""
        exact = self.exact
        need(exact.policy.get('native_exact_notice_version') == 3 and callable(self.designated)
             and callable(self.start) and operation in ('issue','attempt','terminal'),
             'no explicit first-result binding')
        need(self._first_lock.acquire(blocking=False),'first-result operation already active')
        try:
            self.package_check()
            s = exact.schedule()
            if operation == 'terminal' and self._role(s,'terminal') is not None:
                return self._invoke_settlement(operation,s)
            expected = {'issue':None,'attempt':'issue','terminal':'attempt'}
            need(self._first_stage == expected[operation],'no original phase acknowledgement or first-result already attempted')
            # An ambiguous send never restores this phase, even if a ref is now visible.
            self._first_stage = 'held'
            need(operation == 'issue' or self._first_scope == exact.c.canonical(s),'original assignment changed')
            seal = self._first_write(operation,s)
            self._first_stage = operation
            return MappingProxyType(dict(state='first-acknowledged',sha256=seal,dispatch_allowed=False))
        finally:
            self._first_lock.release()

    def _role(self,s,role):
        # Only this explicit holder binding may report an exact absent ref as None.
        return self.exact.read('/git/ref/tags/'+ref(s['target'],role))

    def _first_write(self,operation,s):
        from native_notice import authorize_provider, provider_decision
        exact, c = self.exact,self.exact.c
        binder = exact.settlement()
        binder.reset()
        prior = exact.predecessor(s)
        reserve = exact.inspect(s,'reserve','0'*64)
        publisher = Publisher(exact,CreateResponse(c,self.open_response,s['target']['pr'],attempt=True),
                              self.sign,self.identity)
        parents = [('reserve','0'*64,reserve)]

        def recheck():
            need(exact.schedule() == s
                 and all(exact.inspect(s,role,prev) == ack for role,prev,ack in parents),
                 'producer assignment or role changed')
            if s['prior'] is not None:
                old = s['prior']
                need(exact.linked(old['schedule'])[2] == old['terminal_sha256'],
                     'producer predecessor changed')

        def send(role,previous,value,check):
            record = exact.record(s,role,previous,value)
            check()
            need(self._role(s,role) is None,'exact native role already exists')
            return publisher._publish_record(s,record,check)

        if operation == 'issue':
            need(all(self._role(s,k) is None for k in ('issue','attempt','terminal'))
                 and self.start(ref(s['target'],'issue')) is True,'no original first issue authority')
            need(callable(self.before_designated),'no original pre-issue Actions designation')
            from native_actions import Readback
            reader = binder.b.current_view
            need(type(reader) is Readback,'no bounded original Actions reader')
            designation = self.before_designated(s)
            expect = [exact.prior_summary(prior)] if prior else []
            before = reader.before_receipts(s,designation).before(s,reserve[1],expect,exact.now())
            def check():
                recheck()
                need(self.before_designated(s) == designation
                     and reader.before_receipts(s,designation).before(s,reserve[1],expect,exact.now()) == before,
                     'original before designation or receipt drifted')
                producer_comments(c,exact.comment_page,s['target']['pr'],s['publisher'],expect)
            value = dict(issued_at=exact.now().isoformat().replace('+00:00','Z'),
                         pre_issue_receipt_sha256=before,before_attempt=designation)
            self._issue_ack = send('issue',reserve[1],value,check)
            self._first_scope = c.canonical(s)
            return self._issue_ack[1]
        issue,issued,_ = self._issue_ack
        parents.append(('issue',reserve[1],self._issue_ack))
        recheck()
        if operation == 'attempt':
            w,run,attempt,command = self.designated(s)
            need(type(w) is int and w == s['workflow']['id'] and type(attempt) is int and attempt == 1
                 and self._role(s,'terminal') is None,'designated original attempt differs')
            accepted_at = exact.now()
            def consume(issue_id,decision):
                value = dict(workflow=w,issue=issue_id,accepted=decision)
                def check():
                    recheck()
                    need(self.designated(s) == (w,run,attempt,command) and provider_decision(
                         c,exact.read,exact.source,s,issue,issue['value']['pre_issue_receipt_sha256'],
                         run=run,command=command,now=accepted_at,provisional=True) == decision,
                         'original active attempt changed')
                self._attempt_ack = send('attempt',issued,value,check)
                return True
            authorize_provider(c,exact.read,exact.source,s,issue,issue['value']['pre_issue_receipt_sha256'],
                               run=run,command=command,now=accepted_at,current_schedule=exact.schedule,
                               consume=consume,provisional=True)
            return self._attempt_ack[1]
        parents.append(('attempt',issued,self._attempt_ack))
        recheck()
        bound,attempt_seal = exact.bound_attempt(s,issue,issued)
        need((bound,attempt_seal) == self._attempt_ack[:2],'original attempt acknowledgement differs')
        proofs = []
        value,_,_ = binder.derive(s,issue,bound['value'],prior,source_check=proofs.append)
        def check():
            recheck()
            proofs[0]()
        ack = send('terminal',attempt_seal,value,check)
        exact.confirm_v3(s,ack[1])
        return ack[1]

"""Protected observer process boundary. No hosted launcher or credential defaults."""
import base64
import os
import selectors
import subprocess
import tempfile
from time import monotonic

from native_exact import digest, need, oid
from native_notice import PATH, assignment, notices, original, stdout_receipt, validate_payload

CHILD = 'scripts/native_observer_child.py'
TITLE = 'Canary original observer v2'
MAX_CHILD = 38_000


def extension(c, payload, status, stdout, child_pin):
    need(oid(child_pin,64), 'observer child is not pinned')
    receipt = original(c,payload,status,stdout)
    claim = dict(schema='canary-observer-supervisor/v2', phase=payload['phase'],
                 assignment=payload['assignment'], observer=payload['observer'], reservation=payload['reservation'],
                 nonce=payload['nonce'], child_sha256=child_pin, stdout_sha256=receipt['stdout_sha256'],
                 child_stdout_sha256=digest(c.canonical(payload)+b'\n'+stdout),
                 original_sha256=digest(c.canonical(receipt)), exit=status)
    if payload['phase'] == 'after':
        claim.update(issue=payload['issue'],before=payload['before'],
                     accepted_sha256=digest(c.canonical(payload['accepted'])))
    return claim


def supervisor_notice(c, claim):
    data = c.canonical(claim)
    need(len(data) <= 2048,'supervisor attestation exceeds bound')
    return f'::notice file={PATH},line=1,col=1,title={TITLE}::{base64.urlsafe_b64encode(data).decode()}'


def decode_supervisor(c, notes):
    need(type(notes) is list and len(notes) == 1, 'exactly one supervisor attestation required')
    note = notes[0]
    need(type(note) is dict and note.get('title') == TITLE and note.get('path') == PATH
         and note.get('annotation_level') == 'notice' and note.get('start_line') == note.get('end_line') == 1
         and note.get('start_column') == note.get('end_column') == 1 and note.get('raw_details') in (None,'')
         and type(note.get('message')) is str and len(note['message']) <= 2732,
         'unexpected supervisor annotation')
    encoded = note['message']
    try:
        data = base64.b64decode(encoded,altchars=b'-_',validate=True)
    except (ValueError,TypeError):
        raise ValueError('supervisor attestation is not canonical') from None
    value = c.parse(data)
    need(type(value) is dict and len(data) <= 2048 and c.canonical(value) == data
         and base64.urlsafe_b64encode(data).decode() == encoded,'supervisor attestation bytes differ')
    return value


def supervise(c, phase, schedule, request, *, interpreter, read_source, child_pin, public, scratch, provisional=False):
    """Launch the one hash-pinned child, capture actual exit and stdout, and validate egress."""
    source = read_source(schedule['target']['base_sha'],CHILD)
    need(type(source) is bytes and 0 < len(source) <= 64_000 and oid(child_pin,64)
         and digest(source) == child_pin and os.path.isabs(interpreter) and os.path.isabs(scratch),
         'exact supervisor source or process location differs')
    data = c.canonical(request)
    need(len(data) <= MAX_CHILD,'collector request exceeds bound')
    try:
        program = source.decode('utf-8')
    except UnicodeError:
        raise ValueError('collector source encoding differs') from None
    with tempfile.TemporaryFile(dir=scratch) as inp:
        inp.write(data)
        inp.seek(0)
        with subprocess.Popen([interpreter,'-I','-S','-B','-c',program],stdin=inp,
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,cwd=scratch,
                              env={'HOME':scratch,'TMPDIR':scratch}) as child:
            output = bytearray()
            end = monotonic()+12
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(child.stdout,selectors.EVENT_READ)
                    while True:
                        remaining = end-monotonic()
                        need(remaining > 0 and bool(sel.select(remaining)), 'collector did not finish in time')
                        chunk = os.read(child.stdout.fileno(),4096)
                        if not chunk:
                            break
                        output.extend(chunk)
                        need(len(output) <= MAX_CHILD,'collector output exceeds bound')
                status = child.wait(timeout=max(0,end-monotonic()))
            finally:
                if child.poll() is None:
                    child.kill()
            need(status == 0,'collector did not exit successfully')
    encoded,sep,line = bytes(output).partition(b'\n')
    need(sep and line,'collector output is incomplete')
    payload = c.parse(encoded)
    need(c.canonical(payload) == encoded and line == stdout_receipt(c,payload),
         'collector stdout is not its exact canonical original receipt')
    validate_payload(c,phase,payload,schedule,public,provisional=provisional)
    claim = extension(c,payload,status,line,child_pin)
    return (payload,status,line),claim


def carrier_notices(c, phase, schedule, wire, *, observer, child_pin, reservation,
                    read_supervisor, authenticate_consume, issue, current, public, provisional=False):
    """Render approved public data only, using independently authenticated protected inputs."""
    need(phase in ('before','after') and type(wire) is bytes and 0 < len(wire) <= MAX_CHILD
         and current() == schedule and oid(reservation,64), 'carrier is outside current protected assignment')
    envelope = c.parse(wire)
    need(type(envelope) is dict and set(envelope) == {'exit','stdout_sha256','payload'}
         and c.canonical(envelope) == wire, 'carrier input is not the original canonical envelope')
    payload = envelope['payload']
    validate_payload(c,phase,payload,schedule,public,provisional=provisional)
    need(payload['observer'] == observer and payload['reservation'] == reservation,
         'carrier observer or reservation differs')
    if phase == 'before':
        need(issue is None, 'pre-issue carrier cannot bind a future issue')
    else:
        need(type(issue) is dict and issue['role'] == 'issue' and issue['schedule'] == assignment(c,schedule)
             and issue['previous'] == reservation and payload['before'] == issue['value']['pre_issue_receipt_sha256'],
             'post-step carrier issue and original before receipt differ')
        issue_sha = digest(c.canonical(issue))
        need(payload['issue'] == issue_sha and callable(authenticate_consume)
             and authenticate_consume(schedule,issue_sha) == payload['accepted'],
             'post-step carrier lacks the original protected command consume')
    stdout = stdout_receipt(c,payload)
    need(envelope == original(c,payload,envelope['exit'],stdout) and type(envelope['exit']) is int,
         'carrier receipt framing differs')
    claim = read_supervisor(schedule,phase,observer)
    need(claim == extension(c,payload,envelope['exit'],stdout,child_pin) and current() == schedule,
         'carrier lacks independent supervisor attestation or current schedule')
    return notices(c,phase,payload,schedule,public,envelope['exit'],stdout,provisional=provisional)

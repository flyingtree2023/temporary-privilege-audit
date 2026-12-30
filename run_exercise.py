"""Launch both isolated lab processes, exercise controls, and export evidence."""

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from detection import investigate, ordered_unique
from lab import AUDIT_RESOURCE, initialize, write_event


HERE = Path(__file__).resolve().parent
OPENER = build_opener(ProxyHandler({}))


@contextmanager
def service(name, state):
    output = state / f'{name}.process.txt'
    with output.open('w', encoding='utf-8') as stream:
        process = subprocess.Popen([sys.executable, str(HERE / 'lab.py'), name, str(state)],
                                   stdout=stream, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                first_line = output.read_text(encoding='utf-8').partition('\n')[0].strip()
                if first_line.isdecimal():
                    yield {'name': name, 'pid': process.pid, 'port': int(first_line)}
                    return
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            raise RuntimeError(f'{name} did not start. See {output}')
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def request(port, path, token=None, body=None):
    headers = {'Authorization': f'Bearer {token}'} if token else {}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    call = Request(f'http://127.0.0.1:{port}{path}',
                   data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        response = OPENER.open(call, timeout=4)
    except HTTPError as error:
        response = error
    with response:
        return {'status': response.code, 'request_id': response.headers['X-Request-ID'],
                'body': json.load(response)}


def export_feeds(directory, events):
    directory.mkdir()
    with ExitStack() as stack:
        approvals, access, revocations = (
            stack.enter_context((directory / f'{name}.jsonl').open('w', encoding='utf-8'))
            for name in ('approvals', 'access', 'revocations')
        )
        for event in events:
            record = dict(version=1, id=event['id'], time=event['utc'], origin=event['origin'])
            if event['kind'] == 'grant_created':
                expires = datetime.fromtimestamp(event['expires_at'], timezone.utc).isoformat()
                print(json.dumps(dict(record, type='approval', actor=event['subject'],
                                      grant_id=event['grant_id'], scope=event['resource'], expires_at=expires)),
                      file=approvals)
            elif event['kind'] == 'revocation' and event['status'] == 200:
                print(json.dumps(dict(record, type='revocation', actor=event['subject'],
                                      session_id=event['subject_session_id'])), file=revocations)
            elif (event['source'] == 'audit' and event['kind'] in ('audit_read', 'authentication')
                  and event.get('session_id') and event.get('resource')):
                print(json.dumps(dict(record, type='access', actor=event['actor'],
                                      session_id=event['session_id'], scope=event['resource'],
                                      grant_id=event.get('grant_id'),
                                      outcome='allow' if event['status'] == 200 else 'deny')), file=access)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path, help='new evidence directory')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    state = output / 'runtime'
    state.mkdir(mode=0o700)
    tokens = initialize(state)
    results = []

    def check(identifier, title, expected, actual, *, evidence=None):
        results.append({'id': identifier, 'title': title, 'expected': expected,
                        'actual': actual, 'pass': actual == expected, 'evidence': evidence})

    with ExitStack() as stack:
        tickets, audit = [stack.enter_context(service(name, state)) for name in ('tickets', 'audit')]
        services = [tickets, audit]

        def call(identifier, title, target, path, actor, expected, body=None):
            reply = request(target['port'], path, tokens.get(actor), body)
            check(identifier, title, expected, reply['status'], evidence=reply['request_id'])
            return reply['body']

        check('S01', 'Separate service processes and ports', True,
              tickets['pid'] != audit['pid'] and tickets['port'] != audit['port'])
        write_event(state / 'signals.jsonl', 'exercise_mail', 'mail_report', origin='synthetic',
                    actor='hr-normal', note='Suspicious attachment reported. No identity signal supplied.')
        call('H01', 'Employee reads own ticket', tickets, '/tickets/T200', 'hr-normal', 200)
        call('H02', 'Employee denied another employee ticket', tickets, '/tickets/T100', 'hr-normal', 403)
        call('H03', 'Ordinary employee denied core audit', audit, f'/audit/{AUDIT_RESOURCE}', 'hr-normal', 403)
        call('H04', 'Unauthenticated request is denied', audit, f'/audit/{AUDIT_RESOURCE}', None, 401)
        expired = call('H05', 'Pre-expired audit grant is denied', audit, f'/audit/{AUDIT_RESOURCE}', 'hr-expired', 403)
        check('H06', 'Expired grant explained in response', 'grant_expired', expired.get('reason'))

        write_event(state / 'signals.jsonl', 'exercise_mail', 'mail_report', origin='synthetic',
                    actor='hr-risk', note='Simulated suspicious recruitment message report.')
        write_event(state / 'signals.jsonl', 'exercise_identity', 'identity_risk', origin='synthetic',
                    actor='hr-risk', note='Simulated unfamiliar session signal. Training fixture only.')
        call('H07', 'At-risk exercise identity reads own ticket', tickets, '/tickets/T100', 'hr-risk', 200)
        call('H08', 'Core denies exercise identity before approved grant', audit, f'/audit/{AUDIT_RESOURCE}', 'hr-risk', 403)
        grant_request = {'subject': 'hr-risk', 'resource': AUDIT_RESOURCE, 'reason': 'Controlled audit exercise'}
        call('H09', 'Employee cannot approve own temporary role', tickets, '/approvals', 'hr-risk', 403, grant_request)
        call('H10', 'Formal approver grants limited access', tickets, '/approvals', 'supervisor', 201, grant_request)
        call('H11', 'Scoped audit access succeeds', audit, f'/audit/{AUDIT_RESOURCE}', 'hr-risk', 200)
        call('H12', 'Other audit scope remains denied', audit, '/audit/other-records', 'hr-risk', 403)
        revoke_request = {'subject': 'hr-risk', 'reason': 'Exercise containment'}
        call('H13', 'Approver revokes session and active grants', tickets, '/revocations', 'supervisor', 200, revoke_request)
        call('H14', 'Original audit session rejected after revocation', audit, f'/audit/{AUDIT_RESOURCE}', 'hr-risk', 401)
        call('H15', 'Original ticket session rejected after revocation', tickets, '/tickets/T100', 'hr-risk', 401)
        call('H16', 'Unaffected employee retains own business access', tickets, '/tickets/T200', 'hr-normal', 200)
        call('H17', 'Revoked identity cannot receive new grant', tickets, '/approvals', 'supervisor', 409, grant_request)
        call('H18', 'Approver cannot access audit data without its own grant', audit, f'/audit/{AUDIT_RESOURCE}', 'supervisor', 403)

    events = ordered_unique(json.loads(line) for path in state.glob('*.jsonl')
                            for line in path.read_text(encoding='utf-8').splitlines())
    standard = investigate(events)
    findings = standard['findings']
    check('D01', 'Only controlled risky access produces investigative finding',
          ['review_risky_access'], [finding['category'] for finding in findings])
    check('D02', 'Mail-only employee generates no risk-access finding', False,
          any(finding['actor'] == 'hr-normal' for finding in findings))
    check('D03', 'Duplicated and reordered records preserve outcome', True,
          investigate(list(reversed(events)) + events) == standard)
    gap = investigate([event for event in events if event['kind'] != 'grant_created'])
    check('D04', 'Dropped approval record is classified as evidence gap',
          ['approval_evidence_gap'], [finding['category'] for finding in gap['findings']])
    source_gap = investigate([event for event in events if event['source'] != 'audit'], missing_sources=['audit'])
    check('D05', 'Missing audit feed is represented separately from finding count',
          {'missing_sources': ['audit'], 'findings': []},
          {key: source_gap[key] for key in ('missing_sources', 'findings')})
    lookup = {event.get('request_id'): event for event in events if event.get('request_id')}
    check('D06', 'Every exercised HTTP request has matching observed audit event', True,
          all(lookup.get(result['evidence'], {}).get('status') == result['actual']
              for result in results if result['evidence']))
    check('D07', 'Finding links to observed audit and approval evidence', True,
          len(findings) == 1 and all(findings[0][key] for key in ('observed_access', 'observed_approval', 'synthetic_risks')))
    check('D08', 'No plaintext exercise token in exported events', True,
          not any(token in json.dumps(events) for token in tokens.values()))
    mismatched = [dict(event, subject='hr-normal') if event['kind'] == 'grant_created' else event
                  for event in events]
    check('D09', 'Approval for different identity cannot cover audit access',
          ['approval_evidence_gap'], [item['category'] for item in investigate(mismatched)['findings']])
    synthetic_access = [dict(event, origin='synthetic') if event['kind'] == 'audit_read' else event
                        for event in events]
    check('D10', 'Synthetic access alone cannot establish observed audit success', [],
          investigate(synthetic_access)['findings'])

    metadata = {'system': platform.platform(), 'python': platform.python_version(),
                'wsl_distro': os.environ.get('WSL_DISTRO_NAME'), 'services': services,
                'source_dir': str(HERE), 'services_stopped_after_run': True,
                'passed': sum(test['pass'] for test in results), 'total': len(results),
                'event_count': len(events), 'synthetic_count': sum(event['origin'] == 'synthetic' for event in events)}
    for filename, value in [('results.json', {'run': metadata, 'tests': results}),
                            ('findings.json', {'standard': standard, 'approval_gap': gap, 'audit_feed_gap': source_gap})]:
        (output / filename).write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
    (output / 'timeline.jsonl').write_text(''.join(json.dumps(event) + '\n' for event in events), encoding='utf-8')
    export_feeds(output / 'feeds', events)
    print(json.dumps(metadata, indent=2))
    if metadata['passed'] != metadata['total']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()

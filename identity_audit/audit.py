"""Input validation and evidence correlation for the version 1 feed format."""

import json
import re
from collections import defaultdict
from datetime import datetime, timezone


FEEDS = ('approvals', 'access', 'revocations')
EVENT_TYPES = dict(zip(FEEDS, ('approval', 'access', 'revocation')))
COMMON_FIELDS = ('id', 'actor', 'origin')
TYPE_FIELDS = {
    'approval': ('grant_id', 'scope'),
    'access': ('session_id', 'scope', 'outcome'),
    'revocation': ('session_id',),
}
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,127}')


def timestamp(value, field):
    if not isinstance(value, str) or 'T' not in value:
        raise ValueError(f'{field} must be an ISO 8601 timestamp with a time zone')
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError(f'{field} must be an ISO 8601 timestamp with a time zone') from None
    if parsed.utcoffset() is None:
        raise ValueError(f'{field} must include a time zone')
    try:
        return parsed.astimezone(timezone.utc)
    except OverflowError:
        raise ValueError(f'{field} is outside the supported UTC range') from None


def normalize(raw, kind):
    if not isinstance(raw, dict) or type(raw.get('version')) is not int or raw['version'] != 1:
        raise ValueError('expected an event object with integer version 1')
    if raw.get('type') != kind:
        raise ValueError(f'expected event type {kind}')
    event = {'type': kind, 'time': timestamp(raw.get('time'), 'time')}
    fields = COMMON_FIELDS + TYPE_FIELDS[kind]
    if kind == 'access' and raw.get('grant_id') is not None:
        fields += ('grant_id',)
    for field in fields:
        value = raw.get(field)
        if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
            raise ValueError(f'missing or invalid {field}')
        event[field] = value
    if event['origin'] not in ('observed', 'synthetic'):
        raise ValueError('origin must be observed or synthetic')
    if kind == 'access' and event['outcome'] not in ('allow', 'deny'):
        raise ValueError('outcome must be allow or deny')
    if kind == 'approval':
        event['expires_at'] = timestamp(raw.get('expires_at'), 'expires_at')
        if event['expires_at'] <= event['time']:
            raise ValueError('expires_at must be later than the approval')
    return event


def load_feeds(directory):
    if not directory.is_dir():
        raise ValueError('input must be a directory')
    events = {}
    missing = []
    duplicates = 0
    for feed in FEEDS:
        file = directory / f'{feed}.jsonl'
        try:
            stream = file.open(encoding='utf-8')
        except FileNotFoundError:
            missing.append(feed)
            continue
        with stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    event = normalize(json.loads(line), EVENT_TYPES[feed])
                    existing = events.get(event['id'])
                    if existing is not None and existing != event:
                        raise ValueError(f'conflicting event ID {event["id"]}')
                    duplicates += existing is not None
                    events[event['id']] = event
                except ValueError as error:
                    raise ValueError(f'{file.name}:{line_number}: {error}') from None
    if len(missing) == len(FEEDS):
        raise ValueError('input directory has no recognized feeds')
    return list(events.values()), missing, duplicates


def analyze(events, missing, duplicates):
    approvals = {}
    revoked = {}
    access_events = []
    findings = []

    def add(event, code, severity, related=None):
        findings.append({
            'code': code, 'severity': severity, 'access_id': event['id'],
            'related_id': related['id'] if related else None, 'actor': event['actor'],
            'session_id': event['session_id'], 'scope': event['scope'],
            'time': event['time'].isoformat(), 'origin': event['origin'],
        })

    for event in sorted(events, key=lambda item: (item['time'], item['id'])):
        if event['type'] == 'approval':
            key = (event['origin'], event['grant_id'])
            if key in approvals:
                raise ValueError(f'multiple approval records for grant {event["grant_id"]} in {event["origin"]} data')
            approvals[key] = event
        elif event['type'] == 'revocation':
            key = (event['origin'], event['actor'], event['session_id'])
            revoked.setdefault(key, event)
        else:
            access_events.append(event)

    outcomes = defaultdict(int)
    for event in access_events:
        if event['outcome'] == 'deny':
            outcomes['denied'] += 1
            continue
        before = len(findings)
        key = (event['origin'], event['actor'], event['session_id'])
        revocation = revoked.get(key)
        if revocation and revocation['time'] <= event['time']:
            add(event, 'access_after_revocation', 'violation', revocation)

        approval = approvals.get((event['origin'], event.get('grant_id')))
        if approval is None:
            add(event, 'approval_evidence_missing', 'evidence_gap')
        elif (approval['actor'], approval['scope']) != (event['actor'], event['scope']):
            add(event, 'approval_mismatch', 'violation', approval)
        elif event['time'] < approval['time']:
            add(event, 'access_before_approval', 'violation', approval)
        elif event['time'] >= approval['expires_at']:
            add(event, 'access_after_expiry', 'violation', approval)

        if len(findings) == before:
            outcomes['authorized' if 'revocations' not in missing else 'approval_matches_revocation_unverified'] += 1

    return {
        'version': 1, 'missing_feeds': missing,
        'counts': {
            'events': len(events), 'duplicates': duplicates, 'accesses': len(access_events),
            'synthetic_events': sum(event['origin'] == 'synthetic' for event in events),
            'authorized': outcomes['authorized'], 'denied': outcomes['denied'],
            'approval_matches_revocation_unverified': outcomes['approval_matches_revocation_unverified'],
            'violations': sum(finding['severity'] == 'violation' for finding in findings),
            'evidence_gaps': sum(finding['severity'] == 'evidence_gap' for finding in findings),
        },
        'findings': findings,
    }


MESSAGES = {
    'access_after_revocation': 'Access was recorded as allowed at or after session revocation.',
    'approval_evidence_missing': 'No matching approval was available in the supplied evidence.',
    'approval_mismatch': 'The claimed approval belongs to a different identity or resource.',
    'access_before_approval': 'Access was recorded as allowed before approval took effect.',
    'access_after_expiry': 'Access was recorded as allowed at or after grant expiration.',
}


def markdown(report):
    counts = report['counts']
    missing = ', '.join(report['missing_feeds']) or 'None reported'
    lines = [
        '# Temporary privilege audit', '',
        f"Events: {counts['events']} ({counts['synthetic_events']} synthetic, {counts['duplicates']} duplicates removed)",
        f"Sensitive accesses: {counts['accesses']} ({counts['authorized']} matched approval with no supplied revocation, "
        f"{counts['denied']} denied, {counts['approval_matches_revocation_unverified']} matched approval with revocations unavailable)",
        f"Rule violations: {counts['violations']}. Approval evidence gaps: {counts['evidence_gaps']}.",
        f'Missing feeds: {missing}.', '',
        'Results apply to the supplied records. A present feed can still be incomplete.', '', '## Findings', '',
    ]
    if not report['findings']:
        lines.append('No findings in the supplied records.')
    for finding in report['findings']:
        related = f"`{finding['related_id']}`" if finding['related_id'] else 'unavailable'
        lines.extend([
            f"- **{finding['severity']}** ({finding['origin']}) at `{finding['time']}`: {MESSAGES[finding['code']]}",
            f"  Actor `{finding['actor']}`, session `{finding['session_id']}`, scope `{finding['scope']}`. "
            f"Access `{finding['access_id']}`, related evidence {related}.",
        ])
    return '\n'.join(lines) + '\n'

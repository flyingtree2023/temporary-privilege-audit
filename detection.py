"""Correlate exercise evidence without treating synthetic events as incident proof."""

from datetime import datetime, timedelta


def when(event):
    return datetime.fromisoformat(event['utc'])


def ordered_unique(events):
    return sorted({event['id']: event for event in events}.values(), key=when)


def investigate(events, *, missing_sources=()):
    events = ordered_unique(events)
    observed = [event for event in events if event['origin'] == 'observed']
    risks = [event for event in events if event['kind'] == 'identity_risk']
    approvals = {event['grant_id']: event for event in observed if event['kind'] == 'grant_created'}
    findings = []
    for event in observed:
        if event['source'] != 'audit' or event['kind'] != 'audit_read' or event['status'] != 200:
            continue
        approval = approvals.get(event.get('grant_id'))
        approved = (approval is not None and approval['subject'] == event['actor']
                    and approval['resource'] == event['resource']
                    and when(approval) <= when(event)
                    and when(event).timestamp() < approval['expires_at'])
        related = [risk for risk in risks if risk['actor'] == event['actor']
                   and timedelta(0) <= when(event) - when(risk) <= timedelta(minutes=10)]
        if not approved or related:
            findings.append({
                'actor': event['actor'],
                'category': 'review_risky_access' if approved else 'approval_evidence_gap',
                'observed_access': event['id'],
                'observed_approval': approval['id'] if approved else None,
                'synthetic_risks': [risk['id'] for risk in related if risk['origin'] == 'synthetic'],
            })
    return {'missing_sources': list(missing_sources), 'findings': findings,
            'distinct_events': len(events)}

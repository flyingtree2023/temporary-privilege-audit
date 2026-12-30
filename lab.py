"""Two loopback-only services for an identity and authorization exercise."""

import argparse
import hashlib
import json
import secrets
import sqlite3
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


AUDIT_RESOURCE = 'synthetic-records'
ACTORS = {
    'hr-risk': 'employee',
    'hr-normal': 'employee',
    'hr-expired': 'employee',
    'supervisor': 'approver',
}
TICKET_OWNERS = {'hr-risk': 'T100', 'hr-normal': 'T200', 'hr-expired': 'T300'}


def connect(directory):
    connection = sqlite3.connect(directory / 'state.sqlite3', timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute('PRAGMA foreign_keys = ON')
    return connection


def digest(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def initialize(directory):
    """Create new, disposable state and return in-memory demonstration tokens."""
    with closing(connect(directory)) as db, db:
        db.executescript('''
            CREATE TABLE sessions (
                token_hash TEXT PRIMARY KEY, public_id TEXT NOT NULL UNIQUE, actor TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE grants (
                grant_id TEXT PRIMARY KEY, subject TEXT NOT NULL REFERENCES sessions(actor),
                approver TEXT NOT NULL REFERENCES sessions(actor),
                resource TEXT NOT NULL, reason TEXT NOT NULL, expires_at REAL NOT NULL
            );
        ''')
        tokens = {actor: secrets.token_urlsafe(24) for actor in ACTORS}
        db.executemany('INSERT INTO sessions (token_hash, public_id, actor, role) VALUES (?, ?, ?, ?)',
                       [(digest(token), uuid.uuid4().hex, actor, ACTORS[actor]) for actor, token in tokens.items()])
        db.execute('INSERT INTO grants VALUES (?, ?, ?, ?, ?, ?)',
                   ('fixture-expired', 'hr-expired', 'supervisor', AUDIT_RESOURCE,
                    'Pre-expired exercise fixture', time.time() - 60))
    return tokens


def write_event(path, source, kind, *, origin='observed', **fields):
    event = {
        'id': uuid.uuid4().hex,
        'utc': datetime.now(timezone.utc).isoformat(timespec='microseconds'),
        'origin': origin,
        'source': source,
        'kind': kind,
        **fields,
    }
    with path.open('a', encoding='utf-8') as stream:
        stream.write(json.dumps(event, ensure_ascii=False) + '\n')
    return event


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def send_json(self, status, payload, request_id):
        body = json.dumps(payload).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Request-ID', request_id)
        self.end_headers()
        self.wfile.write(body)

    def read_object(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 4096:
                return None
            value = json.loads(self.rfile.read(length))
            return value if isinstance(value, dict) else None
        except (ValueError, UnicodeError):
            return None

    def handle_request(self):
        directory = self.server.directory
        source = self.server.source
        request_id = uuid.uuid4().hex
        header = self.headers.get('Authorization', '')
        token = header.removeprefix('Bearer ') if header.startswith('Bearer ') else ''
        with closing(connect(directory)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            session = db.execute('SELECT * FROM sessions WHERE token_hash = ?',
                                 (digest(token),)).fetchone() if len(token) <= 128 else None
            actor = session['actor'] if session else None
            if not session or session['revoked']:
                status, kind, fields = 401, 'authentication', {'reason': 'revoked' if session else 'unknown_session'}
                if source == 'audit' and self.command == 'GET' and self.path.startswith('/audit/'):
                    fields['resource'] = self.path.removeprefix('/audit/')
            else:
                status, kind, fields = self.dispatch(db, actor, session['role'])

        write_event(directory / f'{source}.jsonl', source, kind, actor=actor,
                    request_id=request_id, status=status, session_id=session['public_id'] if session else None,
                    **fields)
        public_fields = {key: value for key, value in fields.items()
                         if key in {'resource', 'grant_id', 'reason', 'revoked'}}
        self.send_json(status, public_fields, request_id)

    def dispatch(self, db, actor, role):
        if self.server.source == 'tickets':
            return self.handle_tickets(db, actor, role)
        return self.handle_audit(db, actor)

    def handle_tickets(self, db, actor, role):
        if self.command == 'GET' and self.path.startswith('/tickets/'):
            resource = self.path.removeprefix('/tickets/')
            if resource not in TICKET_OWNERS.values():
                return 404, 'ticket_read', {'reason': 'unknown_ticket'}
            allowed = TICKET_OWNERS.get(actor) == resource
            return (200 if allowed else 403), 'ticket_read', {
                'resource': resource, 'reason': 'owner' if allowed else 'owner_required',
            }

        operations = {'/approvals': 'grant_review', '/revocations': 'revocation'}
        if self.command != 'POST' or self.path not in operations:
            return 404, 'route', {'reason': 'unknown_route'}
        kind = operations[self.path]
        if role != 'approver':
            return 403, kind, {'reason': 'approver_required'}
        body = self.read_object()
        subject = body.get('subject') if body else None
        reason = body.get('reason') if body else None
        if (not isinstance(subject, str) or ACTORS.get(subject) != 'employee'
                or not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 160):
            return 400, kind, {'reason': 'invalid_subject_or_reason'}
        if self.path == '/revocations':
            target = db.execute('SELECT public_id FROM sessions WHERE actor = ?', (subject,)).fetchone()
            db.execute('UPDATE sessions SET revoked = 1 WHERE actor = ?', (subject,))
            removed = db.execute('DELETE FROM grants WHERE subject = ?', (subject,)).rowcount
            return 200, kind, {'subject': subject, 'subject_session_id': target['public_id'],
                               'revoked': True, 'removed_grants': removed, 'reason': reason}

        if body.get('resource') != AUDIT_RESOURCE:
            return 400, kind, {'reason': 'invalid_scope'}
        target = db.execute('SELECT revoked FROM sessions WHERE actor = ?', (subject,)).fetchone()
        if target['revoked']:
            return 409, kind, {'reason': 'subject_revoked'}
        grant_id = uuid.uuid4().hex
        expires = time.time() + 300
        db.execute('INSERT INTO grants VALUES (?, ?, ?, ?, ?, ?)',
                   (grant_id, subject, actor, AUDIT_RESOURCE, reason, expires))
        return 201, 'grant_created', {'subject': subject, 'resource': AUDIT_RESOURCE,
                                      'grant_id': grant_id, 'expires_at': expires, 'reason': reason}

    def handle_audit(self, db, actor):
        if self.command != 'GET' or not self.path.startswith('/audit/'):
            return 404, 'route', {'reason': 'unknown_route'}
        resource = self.path.removeprefix('/audit/')
        grant = db.execute('''SELECT grant_id, expires_at FROM grants
                              WHERE subject = ? AND resource = ? ORDER BY expires_at DESC LIMIT 1''',
                           (actor, resource)).fetchone()
        if not grant:
            return 403, 'audit_read', {'resource': resource, 'reason': 'scope_denied'}
        allowed = grant['expires_at'] > time.time()
        return (200 if allowed else 403), 'audit_read', {
            'resource': resource, 'grant_id': grant['grant_id'],
            'reason': 'scoped_grant' if allowed else 'grant_expired',
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', choices=('tickets', 'audit'))
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    with HTTPServer(('127.0.0.1', 0), Handler) as server:
        server.directory = args.directory
        server.source = args.source
        print(server.server_port, flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()

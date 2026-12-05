"""Deterministic CloudTrail enrichment with persistent deduplication and correlation state.

The engine emits JSON context consumed by native Wazuh rules
(``detections/replay_rules.xml``). It is separate from Wazuh's supported AWS S3
collector; see docs/architecture.md.
"""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone

from . import config as config_module
from .policy import high_privilege, policy_document  # noqa: F401  (public re-export)
from .rules import RULES, USER_GRANT_EVENTS, max_severity

VERSION = '0.2.0'
LATE_SECONDS = 900


def timestamp(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('timestamp must include a timezone')
    return dt.timestamp()


def _object(value, field):
    value = value or {}
    if not isinstance(value, dict):
        raise ValueError(f'{field} must be an object')
    return value


def normalize(event, source, received_at):
    if not isinstance(event, dict):
        raise ValueError('event must be an object')
    for field in ('eventID', 'eventTime', 'eventName', 'eventSource', 'recipientAccountId'):
        if not isinstance(event.get(field), str) or not event[field]:
            raise ValueError(f'missing or invalid {field}')
    ts = timestamp(event['eventTime'])
    identity = _object(event.get('userIdentity'), 'userIdentity')
    params = _object(event.get('requestParameters'), 'requestParameters')
    response = _object(event.get('responseElements'), 'responseElements')
    actor = identity.get('arn') or identity.get('principalId') or 'unknown'
    resource = next((params[k] for k in ('bucketName', 'userName', 'roleName', 'trailName', 'name',
                                         'groupId', 'keyId') if isinstance(params.get(k), str) and params[k]),
                    'unknown')
    return {
        'event_id': event['eventID'], 'event_time': event['eventTime'], 'ts': ts,
        'account': event['recipientAccountId'], 'region': event.get('awsRegion', 'unknown'),
        'name': event['eventName'], 'service': event['eventSource'],
        'actor': actor, 'identity_type': identity.get('type', 'unknown'),
        'username': identity.get('userName'), 'access_key_id': identity.get('accessKeyId'),
        'source_ip': event.get('sourceIPAddress', 'unknown'), 'resource': resource,
        'failed': bool(event.get('errorCode')) or response.get('ConsoleLogin') == 'Failure',
        'error': event.get('errorCode'), 'params': params, 'response': response,
        'source_reference': source, 'received_at': received_at,
        'late': timestamp(received_at) - ts > LATE_SECONDS,
        'service_context': bool(identity.get('invokedBy')),
        'detail': {},
    }


SCHEMA = [
    'CREATE TABLE IF NOT EXISTS events (account TEXT, id TEXT, ts REAL, actor TEXT, ip TEXT, name TEXT, '
    'failed INTEGER, PRIMARY KEY(account,id))',
    'CREATE TABLE IF NOT EXISTS results (account TEXT, id TEXT, result TEXT, PRIMARY KEY(account,id))',
    'CREATE TABLE IF NOT EXISTS credentials (account TEXT, key_id TEXT, user TEXT, ts REAL, '
    'PRIMARY KEY(account,key_id))',
    'CREATE TABLE IF NOT EXISTS grants (account TEXT, user TEXT, ts REAL, event_id TEXT, name TEXT)',
    'CREATE TABLE IF NOT EXISTS windows (rule TEXT, key TEXT, last_ts REAL, PRIMARY KEY(rule,key))',
    'CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)',
]
INDEXES = [
    'CREATE INDEX IF NOT EXISTS events_lookup ON events(account, actor, name, ts)',
    'CREATE INDEX IF NOT EXISTS grants_lookup ON grants(account, user, ts)',
]


class Engine:
    def __init__(self, database=':memory:', config=None):
        self.config = config if config is not None else config_module.load()
        self.db = sqlite3.connect(database)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=NORMAL')
        for statement in SCHEMA:
            self.db.execute(statement)
        self._migrate()
        for statement in INDEXES:
            self.db.execute(statement)
        self.db.commit()
        self.metrics = {'processed': 0, 'duplicates': 0, 'parse_failures': 0, 'late': 0,
                        'alerts': 0, 'suppressed': 0, 'expired_suppressions': 0}
        self._pending = []

    def _migrate(self):
        """Upgrade a v0.1.0 state database in place without losing dedup history."""
        columns = {row[1] for row in self.db.execute('PRAGMA table_info(events)')}
        for column in ('resource', 'key_id'):
            if column not in columns:
                self.db.execute(f'ALTER TABLE events ADD COLUMN {column} TEXT')
        self.db.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', '2')")

    # State queries used by rules -------------------------------------------------
    def recent_failed_logins(self, e, window):
        return self.db.execute(
            'SELECT count(*) FROM events WHERE account=? AND actor=? AND ip=? AND name=? AND failed=1 '
            'AND ts BETWEEN ? AND ?',
            (e['account'], e['actor'], e['source_ip'], 'ConsoleLogin', e['ts'] - window, e['ts'])).fetchone()[0]

    def count_events(self, e, name, window):
        return self.db.execute(
            'SELECT count(*) FROM events WHERE account=? AND actor=? AND name=? AND resource=? AND failed=0 '
            'AND ts BETWEEN ? AND ?',
            (e['account'], e['actor'], name, e['resource'], e['ts'] - window, e['ts'])).fetchone()[0]

    def claim_window(self, rule, key, ts, window):
        """Allow one alert per rule/key per window; the claim commits with the event."""
        row = self.db.execute('SELECT last_ts FROM windows WHERE rule=? AND key=?', (rule, key)).fetchone()
        if row and ts - row[0] < window:
            return False
        self._pending.append(('INSERT OR REPLACE INTO windows VALUES (?,?,?)', (rule, key, ts)))
        return True

    def credential_privilege_chain(self, account, key_id, ts, window):
        cred = self.db.execute('SELECT user, ts FROM credentials WHERE account=? AND key_id=? AND ts BETWEEN ? AND ?',
                               (account, key_id, ts - window, ts)).fetchone()
        if not cred:
            return None
        grant = self.db.execute('SELECT event_id, name, ts FROM grants WHERE account=? AND user=? AND ts BETWEEN ? AND ? '
                                'ORDER BY ts LIMIT 1', (account, cred[0], cred[1], ts)).fetchone()
        if not grant:
            return None
        return {'user': cred[0], 'credential_created_ts': cred[1], 'grant_event_id': grant[0],
                'grant_name': grant[1], 'grant_ts': grant[2]}

    # Processing -----------------------------------------------------------------
    def _record_state(self, e):
        if e['failed']:
            return
        if e['name'] == 'CreateAccessKey':
            key = e['response'].get('accessKey') if isinstance(e['response'].get('accessKey'), dict) else {}
            key_id = key.get('accessKeyId')
            user = key.get('userName') or e['params'].get('userName') or e['username']
            if key_id and user:
                self._pending.append(('INSERT OR IGNORE INTO credentials VALUES (?,?,?,?)',
                                      (e['account'], key_id, user, e['ts'])))
        elif e['name'] in USER_GRANT_EVENTS and e['params'].get('userName'):
            self._pending.append(('INSERT INTO grants VALUES (?,?,?,?,?)',
                                  (e['account'], e['params']['userName'], e['ts'], e['event_id'], e['name'])))

    def _suppression(self, rule, e, now):
        for s in self.config['suppressions']:
            if s['rule'] != rule:
                continue
            if all(e.get(field) == value for field, value in s['conditions'].items()):
                if s['expires_ts'] <= now:
                    self.metrics['expired_suppressions'] += 1
                    continue
                return s['id']
        return None

    def process(self, event, source='fixture://unknown', received_at=None, context=None):
        received_at = received_at or datetime.now(timezone.utc).isoformat()
        ctx = {**self.config, **(context or {})}
        self._pending = []
        try:
            e = normalize(event, source, received_at)
        except (ValueError, TypeError, AttributeError) as exc:
            self.metrics['parse_failures'] += 1
            return {'error': str(exc), 'source_reference': source}
        if self.db.execute('SELECT 1 FROM events WHERE account=? AND id=?', (e['account'], e['event_id'])).fetchone():
            self.metrics['duplicates'] += 1
            return None
        matches, missing, suppressed = [], [], []
        if not e['failed']:
            now = timestamp(received_at)
            for rule_id, rule in RULES:
                matched, gaps = rule(e, ctx, self)
                missing.extend(gaps)
                if not matched:
                    continue
                suppression = self._suppression(rule_id, e, now)
                if suppression:
                    suppressed.append({'rule': rule_id, 'suppression_id': suppression})
                else:
                    matches.append(rule_id)
            self._record_state(e)
        hidden = ('params', 'response', 'ts')
        result = {'integration': 'cloud_breach_lab', 'cbd': {
            **{k: v for k, v in e.items() if k not in hidden},
            'rule_version': VERSION, 'matches': ','.join(matches), 'missing_evidence': '; '.join(missing),
            'severity': max_severity(matches), 'suppressed': suppressed,
            'outcome': 'failed' if e['failed'] else 'successful',
            'alert_ids': [hashlib.sha256(f"{e['account']}:{e['event_id']}:{r}:{VERSION}".encode()).hexdigest()[:24]
                          for r in matches],
        }}
        # Atomic input + output + correlation-state persistence: a retry cannot lose a committed alert.
        with self.db:
            self.db.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)',
                            (e['account'], e['event_id'], e['ts'], e['actor'], e['source_ip'], e['name'],
                             e['failed'], e['resource'], e['access_key_id']))
            self.db.execute('INSERT INTO results VALUES (?,?,?)', (e['account'], e['event_id'], json.dumps(result)))
            for statement, values in self._pending:
                self.db.execute(statement, values)
        self._pending = []
        self.metrics['processed'] += 1
        self.metrics['late'] += int(e['late'])
        self.metrics['alerts'] += len(matches)
        self.metrics['suppressed'] += len(suppressed)
        return result

    def results(self, after_rowid=0):
        return [json.loads(row[0]) for row in
                self.db.execute('SELECT result FROM results WHERE rowid > ? ORDER BY rowid', (after_rowid,))]

    def results_with_rowid(self, after_rowid=0):
        return [(row[0], json.loads(row[1])) for row in
                self.db.execute('SELECT rowid, result FROM results WHERE rowid > ? ORDER BY rowid', (after_rowid,))]

    def meta(self, key, default=None):
        row = self.db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        with self.db:
            self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (key, str(value)))

    def close(self):
        self.db.close()

import gzip
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from breach_detector import config as config_module
from breach_detector import response
from breach_detector.engine import Engine
from breach_detector.policy import high_privilege, risky_trust
from breach_detector.rules import exposed_ports
from breach_detector.stream import Stream

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = '111122223333'
RECEIVED = '2026-10-28T10:10:00Z'


def event(name, event_id='e-1', params=None, response_elements=None, time='2026-10-28T10:00:00Z', **identity):
    ident = {'type': 'IAMUser', 'arn': f'arn:aws:iam::{ACCOUNT}:user/alice', 'userName': 'alice', **identity}
    return dict(eventID=event_id, eventTime=time, eventName=name, eventSource='iam.amazonaws.com',
                recipientAccountId=ACCOUNT, userIdentity=ident, sourceIPAddress='192.0.2.10',
                requestParameters=params or {}, responseElements=response_elements or {})


def matches(result):
    return [m for m in result['cbd']['matches'].split(',') if m]


class PolicyTests(unittest.TestCase):
    def test_not_action_allow_is_broad(self):
        self.assertTrue(high_privilege({'Statement': [{'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': '*'}]}))

    def test_scoped_wildcard_is_not_broad(self):
        self.assertFalse(high_privilege({'Statement': [{'Effect': 'Allow', 'Action': '*', 'Resource': 'arn:aws:s3:::x/*'}]}))

    def test_trust_conditioned_wildcard_is_unknown_not_risky(self):
        risky, unknown = risky_trust({'Statement': [{'Effect': 'Allow', 'Principal': '*',
                                                     'Condition': {'StringEquals': {'aws:PrincipalOrgID': 'o-1'}}}]}, {ACCOUNT})
        self.assertEqual(risky, set())
        self.assertTrue(unknown)

    def test_federated_unknown(self):
        _, unknown = risky_trust({'Statement': [{'Effect': 'Allow', 'Principal': {'Federated': 'accounts.google.com'}}]}, {ACCOUNT})
        self.assertIn('Federated:accounts.google.com', unknown)

    def test_ingress_port_range_covers_sensitive(self):
        params = {'ipPermissions': {'items': [{'ipProtocol': 'tcp', 'fromPort': 3000, 'toPort': 3400,
                                               'ipRanges': {'items': [{'cidrIp': '0.0.0.0/0'}]}}]}}
        self.assertEqual(exposed_ports(params, [22, 3306, 3389]), [3306, 3389])

    def test_ingress_legacy_form(self):
        params = {'cidrIp': '0.0.0.0/0', 'ipProtocol': 'tcp', 'fromPort': 22, 'toPort': 22}
        self.assertEqual(exposed_ports(params, [22]), [22])


class DetectionTests(unittest.TestCase):
    def test_customer_policy_resolved_from_snapshot(self):
        arn = f'arn:aws:iam::{ACCOUNT}:policy/Custom'
        cfg = config_module.load(overrides={'managed_policies': {
            arn: {'Statement': [{'Effect': 'Allow', 'Action': 'iam:*', 'Resource': '*'}]}}})
        result = Engine(config=cfg).process(event('AttachUserPolicy', params={'policyArn': arn, 'userName': 'bob'}),
                                            received_at=RECEIVED)
        self.assertEqual(matches(result), ['D04'])
        self.assertEqual(result['cbd']['missing_evidence'], '')

    def test_iam_full_access_is_high_privilege(self):
        result = Engine().process(event('AttachRolePolicy', params={'policyArn': 'arn:aws:iam::aws:policy/IAMFullAccess'}),
                                  received_at=RECEIVED)
        self.assertEqual(matches(result), ['D04'])

    def test_severity_is_highest_match(self):
        root = event('StopLogging', type='Root', arn=f'arn:aws:iam::{ACCOUNT}:root')
        result = Engine().process(root, received_at=RECEIVED)
        self.assertEqual(matches(result), ['D01', 'D05'])
        self.assertEqual(result['cbd']['severity'], 'high')

    def test_d10_alerts_once_per_window(self):
        cfg = config_module.load(overrides={'object_access': {'window_seconds': 300, 'default_threshold': 2,
                                                              'bucket_thresholds': {}}})
        engine = Engine(config=cfg)
        hits = []
        for i in range(10):
            e = event('GetObject', f'g-{i}', {'bucketName': 'b'}, time=f'2026-10-28T10:00:{i:02d}Z')
            hits += matches(engine.process(e, received_at=RECEIVED))
        self.assertEqual(hits, ['D10'])

    def test_d12_detail_records_chain(self):
        engine = Engine()
        engine.process(event('CreateAccessKey', 'k', {'userName': 'bob'},
                             {'accessKey': {'accessKeyId': 'TESTKEY0000000001', 'userName': 'bob'}}),
                       received_at=RECEIVED, context={'approved_provisioning': True})
        engine.process(event('PutUserPolicy', 'p', {'userName': 'bob', 'policyDocument': '{"Statement":[]}'},
                             time='2026-10-28T10:01:00Z'), received_at=RECEIVED)
        result = engine.process(event('GetObject', 'g', {'bucketName': 'b'}, time='2026-10-28T10:02:00Z',
                                      accessKeyId='TESTKEY0000000001'), received_at=RECEIVED)
        self.assertIn('D12', matches(result))
        self.assertEqual(result['cbd']['detail']['sequence']['grant_event_id'], 'p')

    def test_v01_database_is_migrated(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / 'old.db')
            db = sqlite3.connect(path)
            db.execute('CREATE TABLE events (account TEXT, id TEXT, ts REAL, actor TEXT, ip TEXT, name TEXT, failed INTEGER, PRIMARY KEY(account,id))')
            db.execute('CREATE TABLE results (account TEXT, id TEXT, result TEXT, PRIMARY KEY(account,id))')
            db.execute("INSERT INTO events VALUES (?, 'old', 0, 'a', 'ip', 'X', 0)", (ACCOUNT,))
            db.commit()
            db.close()
            engine = Engine(path)
            self.assertIsNone(engine.process(event('ListUsers', 'old')))
            self.assertIsNotNone(engine.process(event('ListUsers', 'new')))
            engine.close()


class SuppressionTests(unittest.TestCase):
    def suppression(self, **changes):
        value = dict(id='S1', rule='D05', conditions={'actor': f'arn:aws:iam::{ACCOUNT}:user/alice'},
                     expires='2026-11-01T00:00:00Z', approved_by='owner', reason='maintenance LAB-1')
        value.update(changes)
        return value

    def test_active_suppression_is_recorded_not_dropped(self):
        engine = Engine(config=config_module.load(overrides={'suppressions': [self.suppression()]}))
        result = engine.process(event('StopLogging'), received_at=RECEIVED)
        self.assertEqual(matches(result), [])
        self.assertEqual(result['cbd']['suppressed'], [{'rule': 'D05', 'suppression_id': 'S1'}])
        self.assertEqual(engine.metrics['suppressed'], 1)

    def test_expired_suppression_does_not_apply(self):
        cfg = config_module.load(overrides={'suppressions': [self.suppression(expires='2026-10-01T00:00:00Z')]})
        engine = Engine(config=cfg)
        self.assertEqual(matches(engine.process(event('StopLogging'), received_at=RECEIVED)), ['D05'])
        self.assertEqual(engine.metrics['expired_suppressions'], 1)

    def test_non_matching_condition(self):
        cfg = config_module.load(overrides={'suppressions': [self.suppression(conditions={'resource': 'other'})]})
        self.assertEqual(matches(Engine(config=cfg).process(event('StopLogging'), received_at=RECEIVED)), ['D05'])

    def test_requires_approval_fields(self):
        with self.assertRaises(ValueError):
            config_module.load(overrides={'suppressions': [self.suppression(approved_by='')]})

    def test_rejects_long_suppression(self):
        with self.assertRaises(ValueError):
            config_module.load(overrides={'suppressions': [self.suppression(created='2026-01-01T00:00:00Z')]})

    def test_rejects_unknown_condition_field(self):
        with self.assertRaises(ValueError):
            config_module.load(overrides={'suppressions': [self.suppression(conditions={'eventSource': 'x'})]})

    def test_unknown_config_key_rejected(self):
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
            json.dump({'treshold': 1}, handle)
        with self.assertRaises(ValueError):
            config_module.load(handle.name)

    def test_example_config_loads(self):
        self.assertEqual(len(config_module.load(ROOT / 'config.example.json')['suppressions']), 1)


class StreamTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        self.inbox = self.root / 'inbox'
        self.inbox.mkdir()
        self.feed = self.root / 'feed.jsonl'

    def tearDown(self):
        self.dir.cleanup()

    def stream(self, db='state.db', emit='alerts'):
        engine = Engine(str(self.root / db))
        return engine, Stream(engine, self.inbox, self.feed, self.root / 'health.json', emit)

    def write(self, name, records, gz=False):
        data = json.dumps({'Records': records}).encode()
        path = self.inbox / name
        path.write_bytes(gzip.compress(data) if gz else data)

    def lines(self):
        return [json.loads(line) for line in self.feed.read_text().splitlines()] if self.feed.exists() else []

    def test_incremental_append_and_restart(self):
        self.write('a.json.gz', [event('StopLogging', 'a1'), event('ListUsers', 'a2')], gz=True)
        engine, stream = self.stream()
        stream.run_once()
        self.assertEqual([r['cbd']['event_id'] for r in self.lines()], ['a1'])
        engine.close()
        engine, stream = self.stream()   # restart: nothing re-emitted
        stream.run_once()
        self.assertEqual(len(self.lines()), 1)
        self.write('b.json', [event('DeleteTrail', 'b1'), event('StopLogging', 'a1')])
        health = stream.run_once()
        self.assertEqual([r['cbd']['event_id'] for r in self.lines()], ['a1', 'b1'])
        self.assertEqual(health['duplicates'], 1)
        self.assertTrue(self.lines()[1]['cbd']['source_reference'].startswith('file://b.json#'))
        engine.close()

    def test_malformed_file_quarantined(self):
        (self.inbox / 'bad.json').write_text('{not json')
        self.write('good.json', [event('StopLogging', 'g1')])
        engine, stream = self.stream()
        health = stream.run_once()
        self.assertEqual(health['files_failed'], 1)
        self.assertEqual(health['files_processed'], 1)
        self.assertEqual(len(self.lines()), 1)
        engine.close()

    def test_emit_all(self):
        self.write('a.json', [event('ListUsers', 'x1'), event('ListUsers', 'x2')])
        engine, stream = self.stream(emit='all')
        stream.run_once()
        self.assertEqual(len(self.lines()), 2)
        engine.close()


class ResponseTests(unittest.TestCase):
    KEY = {'user_name': 'bob', 'access_key_id': 'TESTKEY0000000001'}

    def driver(self, status='Active', tags=None):
        return response.FakeDriver(ACCOUNT, keys={'TESTKEY0000000001': status},
                                   tags={'bob': tags if tags is not None else {'Project': 'cloude-breach-detection'}})

    def approved(self, now=1000.0):
        request = response.propose('disable_access_key', ACCOUNT, self.KEY, ['alert-1'], 'analyst', ACCOUNT, now=now)
        return response.approve(request, 'lead', 'confirmed D12 sequence', now=now + 60)

    def test_full_lifecycle_with_rollback(self):
        driver = self.driver()
        done = response.execute(self.approved(), driver, 'lead', now=1100)
        self.assertEqual((done['status'], done['pre_state'], done['post_state']), ('executed', 'Active', 'Inactive'))
        undone = response.rollback(done, driver, 'lead', 'false positive', now=1200)
        self.assertEqual(undone['status'], 'rolled-back')
        self.assertEqual(driver.keys['TESTKEY0000000001'], 'Active')
        self.assertEqual([h['action'] for h in undone['history']], ['proposed', 'approved', 'executed', 'rolled-back'])

    def test_self_approval_rejected(self):
        request = response.propose('disable_access_key', ACCOUNT, self.KEY, ['a'], 'analyst', ACCOUNT)
        with self.assertRaises(response.ResponseError):
            response.approve(request, 'analyst', 'ok')

    def test_stale_approval_rejected(self):
        with self.assertRaises(response.ResponseError):
            response.execute(self.approved(), self.driver(), 'lead', now=1000 + 60 + 901)

    def test_unapproved_cannot_execute(self):
        request = response.propose('disable_access_key', ACCOUNT, self.KEY, ['a'], 'analyst', ACCOUNT)
        with self.assertRaises(response.ResponseError):
            response.execute(request, self.driver(), 'lead')

    def test_idempotent_no_op(self):
        driver = self.driver(status='Inactive')
        done = response.execute(self.approved(), driver, 'lead', now=1100)
        self.assertEqual(done['status'], 'no-op')
        self.assertEqual(driver.calls, [])

    def test_untagged_target_refused(self):
        driver = self.driver(tags={})
        with self.assertRaises(response.ResponseError):
            response.execute(self.approved(), driver, 'lead', now=1100)
        self.assertEqual(driver.calls, [])

    def test_wrong_account_credentials_refused(self):
        driver = self.driver()
        driver.account = '999988887777'
        with self.assertRaises(response.ResponseError):
            response.execute(self.approved(), driver, 'lead', now=1100)

    def test_out_of_scope_proposal(self):
        with self.assertRaises(response.ResponseError):
            response.propose('disable_access_key', '999988887777', self.KEY, ['a'], 'analyst', ACCOUNT)

    def test_ingress_and_public_access_block(self):
        perm = {'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}
        tags = {'sg-1': {'Project': 'cloude-breach-detection'}, 'lab-b': {'Project': 'cloude-breach-detection'}}
        driver = response.FakeDriver(ACCOUNT, groups={'sg-1': [perm]}, buckets={'lab-b': None}, tags=tags)
        for action, target in (('remove_ingress_rule', {'group_id': 'sg-1', 'ip_permission': perm}),
                               ('restore_public_access_block', {'bucket': 'lab-b'})):
            request = response.propose(action, ACCOUNT, target, ['a'], 'analyst', ACCOUNT, now=0)
            request = response.approve(request, 'lead', 'ok', now=1)
            done = response.execute(request, driver, 'lead', now=2)
            self.assertEqual(done['status'], 'executed')
            self.assertEqual(response.rollback(done, driver, 'lead', 'test', now=3)['status'], 'rolled-back')
        self.assertEqual(driver.groups['sg-1'], [perm])
        self.assertIsNone(driver.buckets['lab-b'])


class StubClient:
    """Minimal stand-in for boto3 clients; records calls in AWS API shape."""

    def __init__(self, **methods):
        self.calls = []
        self.methods = methods

    def __getattr__(self, name):
        def call(**kwargs):
            self.calls.append((name, kwargs))
            result = self.methods[name]
            return result(**kwargs) if callable(result) else result
        return call


class AwsDriverTests(unittest.TestCase):
    def test_disable_key_uses_expected_api_calls(self):
        state = {'Status': 'Active'}
        iam = StubClient(list_user_tags={'Tags': [{'Key': 'Project', 'Value': 'cloude-breach-detection'}]},
                         list_access_keys=lambda **_: {'AccessKeyMetadata': [{'AccessKeyId': 'K1', 'Status': state['Status']}]},
                         update_access_key=lambda **kw: state.update(Status=kw['Status']))
        driver = response.AwsDriver(clients={'sts': StubClient(get_caller_identity={'Account': ACCOUNT}),
                                             'iam': iam, 'ec2': StubClient(), 's3': StubClient()})
        request = response.propose('disable_access_key', ACCOUNT, {'user_name': 'bob', 'access_key_id': 'K1'},
                                   ['a'], 'analyst', ACCOUNT, now=0)
        done = response.execute(response.approve(request, 'lead', 'ok', now=1), driver, 'lead', now=2)
        self.assertEqual(done['status'], 'executed')
        self.assertIn(('update_access_key', {'UserName': 'bob', 'AccessKeyId': 'K1', 'Status': 'Inactive'}), iam.calls)

    def test_missing_public_access_block_reads_as_none(self):
        class Missing(Exception):
            response = {'Error': {'Code': 'NoSuchPublicAccessBlockConfiguration'}}

        def raise_missing(**_):
            raise Missing()
        driver = response.AwsDriver(clients={'s3': StubClient(get_public_access_block=raise_missing)})
        self.assertIsNone(driver.read_state('restore_public_access_block', {'bucket': 'b'}))


if __name__ == '__main__':
    unittest.main()

"""NFR benchmark: process 10,000 synthetic CloudTrail events through the durable engine.

Measures this engine on this machine only (file-backed SQLite, WAL). It does not
measure S3 delivery, the Wazuh manager or the indexer. Writes evidence/benchmark.json.
"""
import json
import os
import platform
import random
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from breach_detector import __version__
from breach_detector.engine import Engine

TARGET_EVENTS, TARGET_SECONDS = 10_000, 600
root = Path(__file__).resolve().parents[1]


def synthetic(count, seed=7):
    rng = random.Random(seed)
    base = datetime(2026, 10, 28, tzinfo=timezone.utc)
    users = [f'user{i}' for i in range(50)]
    names = (['GetObject'] * 50 + ['ListBuckets', 'DescribeInstances', 'AssumeRole'] * 10 +
             ['ConsoleLogin', 'CreateAccessKey', 'PutBucketPolicy', 'AuthorizeSecurityGroupIngress', 'StopLogging'])
    for i in range(count):
        user, name = rng.choice(users), rng.choice(names)
        params = {'bucketName': f'bucket{rng.randrange(5)}'} if name in ('GetObject', 'PutBucketPolicy') else {}
        if name == 'AuthorizeSecurityGroupIngress':
            params = {'groupId': 'sg-1', 'ipPermissions': {'items': [{'ipProtocol': 'tcp', 'fromPort': 22, 'toPort': 22,
                                                                     'ipRanges': {'items': [{'cidrIp': '0.0.0.0/0'}]}}]}}
        yield {'eventID': f'bench-{i}', 'eventTime': (base + timedelta(seconds=i * 0.06)).isoformat().replace('+00:00', 'Z'),
               'eventName': name, 'eventSource': 'bench.amazonaws.com', 'recipientAccountId': '111122223333',
               'userIdentity': {'type': 'IAMUser', 'arn': f'arn:aws:iam::111122223333:user/{user}', 'userName': user},
               'sourceIPAddress': '192.0.2.10', 'requestParameters': params,
               'responseElements': {'ConsoleLogin': 'Success'} if name == 'ConsoleLogin' else {}}


def main():
    events = list(synthetic(TARGET_EVENTS))
    with tempfile.TemporaryDirectory() as directory:
        engine = Engine(os.path.join(directory, 'bench.sqlite3'))
        received = '2026-10-28T00:20:00Z'
        start = time.perf_counter()
        latencies = []
        for record in events:
            t = time.perf_counter()
            engine.process(record, 'bench://synthetic', received)
            latencies.append(time.perf_counter() - t)
        elapsed = time.perf_counter() - start
        metrics = dict(engine.metrics)
        engine.close()
    latencies.sort()
    report = dict(version=__version__, measured_at=datetime.now(timezone.utc).isoformat(timespec='seconds'),
                  events=TARGET_EVENTS, elapsed_seconds=round(elapsed, 3),
                  events_per_second=round(TARGET_EVENTS / elapsed),
                  latency_ms=dict(p50=round(latencies[len(latencies) // 2] * 1000, 3),
                                  p99=round(latencies[int(len(latencies) * 0.99)] * 1000, 3),
                                  max=round(latencies[-1] * 1000, 3)),
                  target=f'{TARGET_EVENTS} events in {TARGET_SECONDS} s', passed=elapsed < TARGET_SECONDS,
                  engine_metrics=metrics,
                  environment=dict(python=platform.python_version(), machine=platform.machine(), system=platform.system()),
                  scope='Engine + durable SQLite only. Excludes S3 delivery, Wazuh ingestion and indexing.')
    if '--no-write' not in sys.argv:
        (root / 'evidence/benchmark.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())

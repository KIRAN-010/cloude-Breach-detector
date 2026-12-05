"""Incremental, checkpointed processing of CloudTrail log files into an append-only Wazuh feed.

Point ``--input-dir`` at a directory that is synchronised from the CloudTrail
archive (for example ``aws s3 sync`` run by the collector identity). Each file
is processed once, identified by its SHA-256. Results are appended to the feed
using a durable cursor, so delivery is at-least-once: a crash between append
and cursor update can repeat lines, and consumers should de-duplicate on
``cbd.alert_ids``/``cbd.event_id``. Events are never silently lost.
"""
import argparse
import gzip
import hashlib
import json
import logging
import os
import signal
import time
from datetime import datetime, timezone
from pathlib import Path

from . import config as config_module
from .engine import Engine, timestamp

MAX_FILE_BYTES = 100 * 1024 * 1024
log = logging.getLogger('breach_detector.stream')


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def read_records(path):
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rb') as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError('file exceeds 100 MiB after decompression')
    records = json.loads(data).get('Records')
    if not isinstance(records, list):
        raise ValueError('Records must be an array')
    return records


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


class Stream:
    def __init__(self, engine, input_dir, feed, health, emit='alerts'):
        self.engine, self.input_dir, self.feed, self.health, self.emit = engine, Path(input_dir), Path(feed), Path(health), emit
        engine.db.execute('CREATE TABLE IF NOT EXISTS files (sha256 TEXT PRIMARY KEY, path TEXT, status TEXT, '
                          'detail TEXT, processed_at TEXT)')
        engine.db.commit()
        self.stats = {'files_processed': 0, 'files_failed': 0, 'lines_emitted': 0,
                      'newest_event_time': engine.meta('newest_event_time'), 'last_success': None}

    def pending_files(self):
        candidates = sorted(p for p in self.input_dir.rglob('*') if p.is_file() and p.name.endswith(('.json', '.json.gz')))
        for path in candidates:
            digest = sha256(path)
            if not self.engine.db.execute('SELECT 1 FROM files WHERE sha256=?', (digest,)).fetchone():
                yield path, digest

    def _mark(self, digest, path, status, detail=''):
        with self.engine.db:
            self.engine.db.execute('INSERT OR REPLACE INTO files VALUES (?,?,?,?,?)',
                                   (digest, str(path), status, detail, now_iso()))

    def process_file(self, path, digest):
        try:
            records = read_records(path)
        except (OSError, ValueError, EOFError, json.JSONDecodeError) as exc:
            log.error('quarantined %s: %s', path, exc)
            self._mark(digest, path, 'failed', str(exc))
            self.stats['files_failed'] += 1
            return
        relative = path.relative_to(self.input_dir)
        received = now_iso()
        valid, invalid = [], []
        for index, record in enumerate(records):
            try:
                valid.append((timestamp(record['eventTime']), index, record))
            except (KeyError, TypeError, ValueError, AttributeError):
                invalid.append((index, record))
        for ts, index, record in sorted(valid, key=lambda item: item[0]):
            self.engine.process(record, f'file://{relative}#{index}', received)
            newest = self.stats['newest_event_time']
            if newest is None or ts > timestamp(newest):
                self.stats['newest_event_time'] = record['eventTime']
        for index, record in invalid:
            self.engine.process(record, f'file://{relative}#{index}', received)
        self.flush()
        self._mark(digest, path, 'processed', f'{len(records)} records')
        if self.stats['newest_event_time']:
            self.engine.set_meta('newest_event_time', self.stats['newest_event_time'])
        self.stats['files_processed'] += 1

    def flush(self):
        cursor = int(self.engine.meta('feed_cursor', 0))
        rows = self.engine.results_with_rowid(cursor)
        if not rows:
            return
        lines = [json.dumps(result) for _, result in rows
                 if self.emit == 'all' or result['cbd']['matches'] or result['cbd']['suppressed']
                 or result['cbd']['missing_evidence']]
        if lines:
            with open(self.feed, 'a', encoding='utf-8') as handle:
                handle.write('\n'.join(lines) + '\n')
                handle.flush()
                os.fsync(handle.fileno())
        self.engine.set_meta('feed_cursor', rows[-1][0])
        self.stats['lines_emitted'] += len(lines)

    def write_health(self):
        newest = self.stats['newest_event_time']
        lag = round(time.time() - timestamp(newest)) if newest else None
        health = {**self.engine.metrics, **self.stats, 'event_lag_seconds': lag, 'written_at': now_iso()}
        temporary = self.health.with_suffix('.tmp')
        temporary.write_text(json.dumps(health, indent=2))
        temporary.replace(self.health)
        return health

    def run_once(self):
        for path, digest in self.pending_files():
            self.process_file(path, digest)
        self.stats['last_success'] = now_iso()
        return self.write_health()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Incrementally process CloudTrail files into an append-only Wazuh feed')
    parser.add_argument('--input-dir', required=True, type=Path)
    parser.add_argument('--feed', required=True, type=Path, help='append-only JSONL read by Wazuh localfile')
    parser.add_argument('--database', default='stream.sqlite3')
    parser.add_argument('--health', type=Path, default=Path('stream.health.json'))
    parser.add_argument('--config', type=Path, help='operator configuration JSON (see config.example.json)')
    parser.add_argument('--emit', choices=('alerts', 'all'), default='alerts',
                        help='alerts: only matches, suppressed matches and missing-evidence records')
    parser.add_argument('--interval', type=int, default=60, help='seconds between scans')
    parser.add_argument('--once', action='store_true', help='process pending files and exit')
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s %(message)s')
    if not args.input_dir.is_dir():
        parser.error(f'{args.input_dir} is not a directory')
    engine = Engine(args.database, config_module.load(args.config))
    stream = Stream(engine, args.input_dir, args.feed, args.health, args.emit)
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    try:
        while True:
            health = stream.run_once()
            log.info('scan complete %s', json.dumps({k: health[k] for k in ('processed', 'alerts', 'files_failed', 'event_lag_seconds')}))
            if args.once or stopping:
                break
            for _ in range(args.interval):
                if stopping:
                    break
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        engine.close()
    return 1 if stream.stats['files_failed'] else 0


if __name__ == '__main__':
    raise SystemExit(main())

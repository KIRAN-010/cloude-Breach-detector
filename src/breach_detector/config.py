"""Operator configuration: trusted context, baselines and expiring suppressions.

Configuration is trusted input. It must be writable only by the detection
owner, never derived from CloudTrail fields.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

DEFAULTS = {
    'trusted_accounts': [],            # D08: accounts allowed in role trust (event account is always trusted)
    'trusted_providers': [],           # D08: federated identity providers allowed in role trust
    'sensitive_ports': [22, 23, 445, 1433, 1521, 3306, 3389, 5432, 5601, 5900, 6379, 9200, 9300, 11211, 27017],
    'protected_kms_keys': [],          # D11: key IDs/ARNs; empty list means every key is protected
    'object_access': {'window_seconds': 300, 'default_threshold': 100, 'bucket_thresholds': {}},  # D10
    'sequence_window_seconds': 3600,   # D12
    'managed_policies': {},            # D04: policy ARN -> default version document snapshot
    'suppressions': [],
}

SUPPRESSION_FIELDS = ('id', 'rule', 'conditions', 'expires', 'approved_by', 'reason')
MATCHABLE = ('actor', 'resource', 'source_ip', 'account', 'region', 'name')
MAX_SUPPRESSION_DAYS = 90


def _parse_time(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('suppression timestamps must include a timezone')
    return dt


def validate_suppression(s):
    missing = [f for f in SUPPRESSION_FIELDS if not s.get(f)]
    if missing:
        raise ValueError(f"suppression {s.get('id', '?')} missing {', '.join(missing)}")
    if not isinstance(s['conditions'], dict) or not set(s['conditions']) <= set(MATCHABLE):
        raise ValueError(f"suppression {s['id']} conditions may only use {', '.join(MATCHABLE)}")
    expires = _parse_time(s['expires'])
    if 'created' in s:
        days = (expires - _parse_time(s['created'])).days
        if days > MAX_SUPPRESSION_DAYS:
            raise ValueError(f"suppression {s['id']} exceeds {MAX_SUPPRESSION_DAYS} days")
    return dict(s, expires_ts=expires.timestamp())


def load(path=None, overrides=None):
    config = json.loads(json.dumps(DEFAULTS))
    if path:
        loaded = json.loads(Path(path).read_text())
        unknown = set(loaded) - set(DEFAULTS)
        if unknown:
            raise ValueError(f"unknown configuration keys: {', '.join(sorted(unknown))}")
        for key, value in loaded.items():
            if isinstance(config[key], dict) and isinstance(value, dict):
                config[key].update(value)
            else:
                config[key] = value
    for key, value in (overrides or {}).items():
        config[key] = value
    if isinstance(config['managed_policies'], str):
        # Path to a snapshot from scripts/export_policy_snapshot.py, relative to the config file.
        base = Path(path).parent if path else Path('.')
        config['managed_policies'] = json.loads((base / config['managed_policies']).read_text())
    config['suppressions'] = [validate_suppression(s) for s in config['suppressions']]
    ids = [s['id'] for s in config['suppressions']]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate suppression id')
    return config


def active_suppressions(config, now=None):
    now = now if now is not None else datetime.now(timezone.utc).timestamp()
    return [s for s in config['suppressions'] if s['expires_ts'] > now]

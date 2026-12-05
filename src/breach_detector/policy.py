"""IAM policy and trust-policy analysis used by D04 and D08.

Analysis is deliberately conservative: it recognises clearly broad grants and
clearly external trust. Anything it cannot evaluate is reported as missing
evidence rather than silently treated as safe.
"""
import json
import re
from urllib.parse import unquote

# AWS managed policies that grant administrative or IAM-administrative power.
KNOWN_HIGH_PRIVILEGE_MANAGED = frozenset({
    'AdministratorAccess',
    'IAMFullAccess',
})

_ACCOUNT_RE = re.compile(r'^(?:arn:aws[a-z-]*:iam::)?(\d{12})(?::|$)')


def policy_document(value):
    """Return a policy as a dict. CloudTrail often URL-encodes policy strings."""
    if isinstance(value, str):
        value = json.loads(unquote(value))
    if not isinstance(value, dict):
        raise ValueError('policy must be an object')
    return value


def _as_list(value):
    if value is None:
        return []
    return [value] if isinstance(value, (str, dict)) else list(value)


def statements(doc):
    return [s for s in _as_list(policy_document(doc).get('Statement')) if isinstance(s, dict)]


def high_privilege(value):
    """True when an Allow statement grants all actions or all IAM actions on all resources."""
    for s in statements(value):
        if s.get('Effect') != 'Allow':
            continue
        resources = _as_list(s.get('Resource'))
        if '*' not in resources:
            continue
        actions = [a.lower() for a in _as_list(s.get('Action')) if isinstance(a, str)]
        if any(a in ('*', '*:*', 'iam:*') for a in actions):
            return True
        # Allow + NotAction on * grants everything except the listed actions.
        if 'NotAction' in s and 'Action' not in s:
            return True
    return False


def managed_policy_name(arn):
    return arn.rsplit('/', 1)[-1] if isinstance(arn, str) and '/' in arn else None


def is_aws_managed(arn):
    return isinstance(arn, str) and ':iam::aws:policy/' in arn


def principal_account(value):
    match = _ACCOUNT_RE.match(value) if isinstance(value, str) else None
    return match.group(1) if match else None


def risky_trust(value, trusted_accounts, trusted_providers=()):
    """Return (risky principal descriptions, unknown principal descriptions).

    Risky: wildcard principals without a Condition, and AWS principals from
    accounts outside ``trusted_accounts``. Service principals are expected.
    Federated principals outside ``trusted_providers`` cannot be judged
    offline and are returned as unknown.
    """
    risky, unknown = set(), set()
    trusted_accounts = set(trusted_accounts)
    for s in statements(value):
        if s.get('Effect') != 'Allow':
            continue
        principal = s.get('Principal')
        conditioned = bool(s.get('Condition'))
        if principal == '*':
            if not conditioned:
                risky.add('*')
            else:
                unknown.add('* (conditioned)')
            continue
        if not isinstance(principal, dict):
            continue
        for aws in _as_list(principal.get('AWS')):
            if aws == '*':
                (unknown if conditioned else risky).add('AWS:*' + (' (conditioned)' if conditioned else ''))
                continue
            account = principal_account(aws)
            if account is None:
                unknown.add(f'AWS:{aws}')
            elif account not in trusted_accounts:
                risky.add(f'AWS:{aws}')
        for federated in _as_list(principal.get('Federated')):
            if federated not in trusted_providers:
                unknown.add(f'Federated:{federated}')
    return risky, unknown

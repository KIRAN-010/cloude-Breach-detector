"""Detection logic D01-D12.

Each rule receives the normalized event ``e``, the merged trusted context
``ctx`` and the engine state ``state``. It returns a tuple of
``(matched, missing_evidence)``. Rules only run for successful events unless
stated otherwise, so a denied API call never produces a breach claim.
"""
from .policy import (KNOWN_HIGH_PRIVILEGE_MANAGED, high_privilege, is_aws_managed,
                     managed_policy_name, risky_trust)

SEVERITY = {'D01': 'high', 'D02': 'medium', 'D03': 'medium', 'D04': 'high', 'D05': 'high',
            'D06': 'medium', 'D07': 'high', 'D08': 'high', 'D09': 'medium', 'D10': 'medium',
            'D11': 'high', 'D12': 'critical'}
SEVERITY_ORDER = ['low', 'medium', 'high', 'critical']

PERMISSION_EVENTS = ('AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy',
                     'PutUserPolicy', 'PutRolePolicy', 'PutGroupPolicy')
USER_GRANT_EVENTS = ('AttachUserPolicy', 'PutUserPolicy', 'AddUserToGroup')
S3_ACL_EVENTS = ('PutBucketPolicy', 'PutBucketPublicAccessBlock', 'DeleteBucketPublicAccessBlock',
                 'PutPublicAccessBlock', 'DeletePublicAccessBlock')
OBJECT_ACCESS_EVENTS = ('GetObject', 'PutObject', 'DeleteObject', 'CopyObject',
                        'ListObjects', 'ListObjectsV2')
OPEN_IPV4, OPEN_IPV6 = '0.0.0.0/0', '::/0'


def d01_root(e, ctx, state):
    return e['identity_type'] == 'Root' and not e['service_context'], []


def d02_bruteforce_success(e, ctx, state):
    if e['name'] != 'ConsoleLogin' or e['response'].get('ConsoleLogin') != 'Success':
        return False, []
    if e['actor'] == 'unknown' or e['late']:
        return False, []
    return state.recent_failed_logins(e, 600) >= 5, []


def d03_access_key(e, ctx, state):
    if e['name'] != 'CreateAccessKey':
        return False, []
    p = e['params']
    cross_user = bool(p.get('userName')) and p['userName'] != e['username']
    return (not ctx.get('approved_provisioning', False)) or cross_user, []


def d04_privilege(e, ctx, state):
    if e['name'] not in PERMISSION_EVENTS:
        return False, []
    p = e['params']
    arn = p.get('policyArn')
    if arn:
        if is_aws_managed(arn) and managed_policy_name(arn) in KNOWN_HIGH_PRIVILEGE_MANAGED:
            return True, []
        snapshot = ctx.get('managed_policies', {}).get(arn) or ctx.get('policy_document')
        if snapshot is None:
            return False, ['managed policy version unavailable; privilege unknown']
        document = snapshot
    else:
        document = p.get('policyDocument') or ctx.get('policy_document')
        if not document:
            return False, ['policy document unavailable; privilege unknown']
    try:
        return high_privilege(document), []
    except (ValueError, TypeError, AttributeError):
        return False, ['invalid policy document']


def d05_logging(e, ctx, state):
    p, name = e['params'], e['name']
    if name in ('StopLogging', 'DeleteTrail'):
        return True, []
    if name == 'UpdateTrail':
        if (p.get('isMultiRegionTrail') is False or p.get('includeGlobalServiceEvents') is False
                or p.get('enableLogFileValidation') is False):
            return True, []
        if not ctx.get('previous_trail'):
            return False, ['prior trail state unavailable; destination changes need investigation']
    return False, []


def d06_s3_access_control(e, ctx, state):
    if e['name'] in S3_ACL_EVENTS:
        # Candidate alert, deliberately never a claim of effective public access.
        return True, ['effective exposure unknown; verify bucket and account blocks, policy and ACL']
    return False, []


def _items(value):
    if isinstance(value, dict):
        value = value.get('items', [])
    return value if isinstance(value, list) else []


def _ports(perm):
    if str(perm.get('ipProtocol')) in ('-1', 'all'):
        return 0, 65535
    try:
        return int(perm.get('fromPort')), int(perm.get('toPort'))
    except (TypeError, ValueError):
        return None


def exposed_ports(params, sensitive):
    """Sensitive ports opened to the whole internet by an ingress request."""
    perms = _items(params.get('ipPermissions'))
    if not perms and params.get('cidrIp'):  # legacy single-rule form
        perms = [{'ipProtocol': params.get('ipProtocol'), 'fromPort': params.get('fromPort'),
                  'toPort': params.get('toPort'), 'ipRanges': [{'cidrIp': params['cidrIp']}]}]
    exposed = set()
    for perm in perms:
        if not isinstance(perm, dict):
            continue
        cidrs = [r.get('cidrIp') for r in _items(perm.get('ipRanges')) if isinstance(r, dict)]
        cidrs += [r.get('cidrIpv6') for r in _items(perm.get('ipv6Ranges')) if isinstance(r, dict)]
        if OPEN_IPV4 not in cidrs and OPEN_IPV6 not in cidrs:
            continue
        span = _ports(perm)
        if span is None:
            continue
        exposed.update(port for port in sensitive if span[0] <= port <= span[1])
    return sorted(exposed)


def d07_ingress(e, ctx, state):
    if e['name'] != 'AuthorizeSecurityGroupIngress':
        return False, []
    ports = exposed_ports(e['params'], ctx['sensitive_ports'])
    if ports:
        e['detail']['exposed_ports'] = ports
        return True, []
    return False, []


def d08_role_trust(e, ctx, state):
    if e['name'] == 'UpdateAssumeRolePolicy':
        document = e['params'].get('policyDocument')
    elif e['name'] == 'CreateRole':
        document = e['params'].get('assumeRolePolicyDocument')
    else:
        return False, []
    if not document:
        return False, ['trust policy unavailable']
    trusted = set(ctx['trusted_accounts']) | {e['account']}
    try:
        risky, unknown = risky_trust(document, trusted, ctx['trusted_providers'])
        if ctx.get('previous_trust'):
            before, _ = risky_trust(ctx['previous_trust'], trusted, ctx['trusted_providers'])
            risky -= before
    except (ValueError, TypeError, AttributeError):
        return False, ['invalid trust policy']
    missing = [f'unverified trust principal {u}' for u in sorted(unknown)]
    if risky:
        e['detail']['risky_principals'] = sorted(risky)
    return bool(risky), missing


def d09_login_profile(e, ctx, state):
    if e['name'] not in ('CreateLoginProfile', 'UpdateLoginProfile'):
        return False, []
    return not ctx.get('approved_login_profile', False), []


def d10_object_volume(e, ctx, state):
    if e['name'] != 'GetObject' or e['actor'] == 'unknown':
        return False, []
    settings = ctx['object_access']
    window = settings['window_seconds']
    threshold = settings['bucket_thresholds'].get(e['resource'], settings['default_threshold'])
    count = state.count_events(e, 'GetObject', window) + 1
    if count <= threshold:
        return False, []
    key = f"{e['account']}|{e['actor']}|{e['resource']}"
    if not state.claim_window('D10', key, e['ts'], window):
        return False, []
    e['detail']['object_reads_in_window'] = count
    return True, []


def d11_kms(e, ctx, state):
    if e['name'] not in ('DisableKey', 'ScheduleKeyDeletion'):
        return False, []
    if ctx.get('kms_maintenance', False):
        return False, []
    key = e['params'].get('keyId', '')
    protected = ctx['protected_kms_keys']
    if not protected:
        return True, []
    return any(key == k or key.endswith('/' + k) or k.endswith('/' + key) for k in protected), []


def d12_sequence(e, ctx, state):
    key_id = e['access_key_id']
    if e['name'] not in OBJECT_ACCESS_EVENTS or not key_id:
        return False, []
    window = ctx['sequence_window_seconds']
    chain = state.credential_privilege_chain(e['account'], key_id, e['ts'], window)
    if not chain or not state.claim_window('D12', f"{e['account']}|{key_id}", e['ts'], window):
        return False, []
    e['detail']['sequence'] = chain
    return True, []


RULES = [('D01', d01_root), ('D02', d02_bruteforce_success), ('D03', d03_access_key),
         ('D04', d04_privilege), ('D05', d05_logging), ('D06', d06_s3_access_control),
         ('D07', d07_ingress), ('D08', d08_role_trust), ('D09', d09_login_profile),
         ('D10', d10_object_volume), ('D11', d11_kms), ('D12', d12_sequence)]


def max_severity(rule_ids):
    levels = [SEVERITY[r] for r in rule_ids]
    return max(levels, key=SEVERITY_ORDER.index) if levels else None

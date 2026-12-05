"""Approval-gated containment with pre-state capture, readback verification and rollback.

Lifecycle: propose -> approve (a second person, before expiry) -> execute -> optional rollback.
Every step re-validates scope. Execution re-reads the live target, refuses targets
outside the lab account or without the lab Project tag, records the previous state,
treats an already-contained target as a no-op, and verifies the result by reading
it back. Drivers isolate cloud calls so the workflow is testable without AWS.
"""
import json
import uuid
from copy import deepcopy
from datetime import datetime, timezone

LAB_TAG = ('Project', 'cloude-breach-detection')
REQUEST_TTL_SECONDS = 24 * 3600
APPROVAL_TTL_SECONDS = 900
FULL_BLOCK = {'BlockPublicAcls': True, 'IgnorePublicAcls': True,
              'BlockPublicPolicy': True, 'RestrictPublicBuckets': True}
ACTIONS = {
    'disable_access_key': ('user_name', 'access_key_id'),
    'remove_ingress_rule': ('group_id', 'ip_permission'),
    'restore_public_access_block': ('bucket',),
}


class ResponseError(ValueError):
    pass


def _now(now):
    return now if now is not None else datetime.now(timezone.utc).timestamp()


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def _event(request, actor, action, now, **extra):
    request['history'].append(dict(actor=actor, action=action, at=_iso(now), **extra))


def desired(action, state):
    if action == 'disable_access_key':
        return state == 'Inactive'
    if action == 'remove_ingress_rule':
        return state is False
    return state == FULL_BLOCK


def propose(action, account, target, evidence, requested_by, allowed_account, now=None,
            approval_ttl=APPROVAL_TTL_SECONDS):
    now = _now(now)
    if action not in ACTIONS:
        raise ResponseError('action not allowed')
    if account != allowed_account:
        raise ResponseError('target outside lab scope')
    if not isinstance(target, dict) or any(not target.get(k) for k in ACTIONS[action]):
        raise ResponseError(f"target requires {', '.join(ACTIONS[action])}")
    if not evidence or not requested_by:
        raise ResponseError('evidence and requester are required')
    request = dict(request_id=str(uuid.uuid4()), action=action, account=account, target=target,
                   evidence=list(evidence), requested_by=requested_by, requested_at=now,
                   approval_ttl_seconds=approval_ttl, status='pending', approval=None,
                   pre_state=None, post_state=None, history=[])
    _event(request, requested_by, 'proposed', now)
    return request


def approve(request, approver, reason, now=None):
    now = _now(now)
    request = deepcopy(request)
    if request['status'] != 'pending':
        raise ResponseError(f"cannot approve a {request['status']} request")
    if not approver or not reason or not reason.strip():
        raise ResponseError('approver and reason are required')
    if approver == request['requested_by']:
        raise ResponseError('requester cannot approve their own request')
    if now - request['requested_at'] > REQUEST_TTL_SECONDS:
        request['status'] = 'expired'
        _event(request, approver, 'expired', now)
        raise ResponseError('request expired before approval')
    request['status'] = 'approved'
    request['approval'] = dict(by=approver, reason=reason, at=now, expires_at=now + request['approval_ttl_seconds'])
    _event(request, approver, 'approved', now, reason=reason)
    return request


def reject(request, actor, reason, now=None):
    now = _now(now)
    request = deepcopy(request)
    if request['status'] not in ('pending', 'approved'):
        raise ResponseError(f"cannot reject a {request['status']} request")
    request['status'] = 'rejected'
    _event(request, actor, 'rejected', now, reason=reason)
    return request


def _verify_scope(request, driver):
    if driver.account_id() != request['account']:
        raise ResponseError('driver credentials are for a different account')
    tags = driver.read_tags(request['action'], request['target'])
    if tags.get(LAB_TAG[0]) != LAB_TAG[1]:
        raise ResponseError('target is missing the lab Project tag')


def plan(request, driver):
    """Read-only preview: verifies scope and reports the current state."""
    _verify_scope(request, driver)
    state = driver.read_state(request['action'], request['target'])
    return dict(request_id=request['request_id'], action=request['action'], target=request['target'],
                current_state=state, already_contained=desired(request['action'], state))


def execute(request, driver, actor, now=None):
    now = _now(now)
    request = deepcopy(request)
    if request['status'] != 'approved':
        raise ResponseError(f"cannot execute a {request['status']} request")
    if now >= request['approval']['expires_at']:
        request['status'] = 'expired'
        _event(request, actor, 'approval-expired', now)
        raise ResponseError('approval is stale; request a new approval')
    _verify_scope(request, driver)
    action, target = request['action'], request['target']
    before = driver.read_state(action, target)
    request['pre_state'] = before
    if desired(action, before):
        request['status'] = 'no-op'
        request['post_state'] = before
        _event(request, actor, 'no-op', now, detail='target already contained')
        return request
    driver.apply(action, target)
    after = driver.read_state(action, target)
    request['post_state'] = after
    if not desired(action, after):
        request['status'] = 'failed'
        _event(request, actor, 'verification-failed', now)
        raise ResponseError('readback did not confirm containment')
    request['status'] = 'executed'
    _event(request, actor, 'executed', now)
    return request


def rollback(request, driver, actor, reason, now=None):
    now = _now(now)
    request = deepcopy(request)
    if request['status'] != 'executed':
        raise ResponseError(f"cannot roll back a {request['status']} request")
    if not reason or not reason.strip():
        raise ResponseError('rollback reason required')
    _verify_scope(request, driver)
    driver.restore(request['action'], request['target'], request['pre_state'])
    restored = driver.read_state(request['action'], request['target'])
    if restored != request['pre_state']:
        raise ResponseError('readback did not confirm rollback')
    request['status'] = 'rolled-back'
    _event(request, actor, 'rolled-back', now, reason=reason)
    return request


# Drivers -----------------------------------------------------------------------

def _rule_present(permissions, wanted):
    def cidrs(perm):
        return ({r.get('CidrIp') for r in perm.get('IpRanges', [])} |
                {r.get('CidrIpv6') for r in perm.get('Ipv6Ranges', [])}) - {None}
    for perm in permissions:
        if (str(perm.get('IpProtocol')) == str(wanted.get('IpProtocol')) and
                perm.get('FromPort') == wanted.get('FromPort') and perm.get('ToPort') == wanted.get('ToPort') and
                cidrs(wanted) <= cidrs(perm)):
            return True
    return False


class FakeDriver:
    """In-memory driver for tests and demonstrations. Never touches AWS."""

    def __init__(self, account, keys=None, groups=None, buckets=None, tags=None):
        self.account = account
        self.keys = keys or {}          # access_key_id -> status
        self.groups = groups or {}      # group_id -> list of IpPermissions
        self.buckets = buckets or {}    # bucket -> block configuration or None
        self.tags = tags or {}          # target identifier -> tags
        self.calls = []

    def account_id(self):
        return self.account

    def _id(self, action, target):
        return {'disable_access_key': target.get('user_name'), 'remove_ingress_rule': target.get('group_id'),
                'restore_public_access_block': target.get('bucket')}[action]

    def read_tags(self, action, target):
        return self.tags.get(self._id(action, target), {})

    def read_state(self, action, target):
        if action == 'disable_access_key':
            return self.keys[target['access_key_id']]
        if action == 'remove_ingress_rule':
            return _rule_present(self.groups[target['group_id']], target['ip_permission'])
        return deepcopy(self.buckets.get(target['bucket']))

    def apply(self, action, target):
        self.calls.append(('apply', action))
        if action == 'disable_access_key':
            self.keys[target['access_key_id']] = 'Inactive'
        elif action == 'remove_ingress_rule':
            self.groups[target['group_id']] = [p for p in self.groups[target['group_id']]
                                               if not _rule_present([p], target['ip_permission'])]
        else:
            self.buckets[target['bucket']] = dict(FULL_BLOCK)

    def restore(self, action, target, previous):
        self.calls.append(('restore', action))
        if action == 'disable_access_key':
            self.keys[target['access_key_id']] = previous
        elif action == 'remove_ingress_rule':
            if previous:
                self.groups[target['group_id']].append(deepcopy(target['ip_permission']))
        else:
            self.buckets[target['bucket']] = deepcopy(previous)


def _error_code(exc):
    return getattr(exc, 'response', {}).get('Error', {}).get('Code')


class AwsDriver:
    """boto3-backed driver. Each call is a single documented AWS API operation."""

    def __init__(self, session=None, region=None, clients=None):
        if clients is None:
            import boto3  # optional dependency: pip install 'cloude-breach-detection[aws]'
            session = session or boto3.Session(region_name=region)
            clients = {name: session.client(name) for name in ('sts', 'iam', 'ec2', 's3')}
        self.c = clients

    def account_id(self):
        return self.c['sts'].get_caller_identity()['Account']

    def read_tags(self, action, target):
        try:
            if action == 'disable_access_key':
                tags = self.c['iam'].list_user_tags(UserName=target['user_name'])['Tags']
            elif action == 'remove_ingress_rule':
                tags = self.c['ec2'].describe_security_groups(GroupIds=[target['group_id']])['SecurityGroups'][0].get('Tags', [])
            else:
                tags = self.c['s3'].get_bucket_tagging(Bucket=target['bucket'])['TagSet']
        except Exception as exc:  # noqa: BLE001 - botocore is optional, inspect the error code
            if _error_code(exc) == 'NoSuchTagSet':
                return {}
            raise
        return {t['Key']: t['Value'] for t in tags}

    def read_state(self, action, target):
        if action == 'disable_access_key':
            keys = self.c['iam'].list_access_keys(UserName=target['user_name'])['AccessKeyMetadata']
            for key in keys:
                if key['AccessKeyId'] == target['access_key_id']:
                    return key['Status']
            raise ResponseError('access key not found for user')
        if action == 'remove_ingress_rule':
            group = self.c['ec2'].describe_security_groups(GroupIds=[target['group_id']])['SecurityGroups'][0]
            return _rule_present(group.get('IpPermissions', []), target['ip_permission'])
        try:
            return self.c['s3'].get_public_access_block(Bucket=target['bucket'])['PublicAccessBlockConfiguration']
        except Exception as exc:  # noqa: BLE001
            if _error_code(exc) == 'NoSuchPublicAccessBlockConfiguration':
                return None
            raise

    def apply(self, action, target):
        if action == 'disable_access_key':
            self.c['iam'].update_access_key(UserName=target['user_name'], AccessKeyId=target['access_key_id'],
                                            Status='Inactive')
        elif action == 'remove_ingress_rule':
            self.c['ec2'].revoke_security_group_ingress(GroupId=target['group_id'],
                                                        IpPermissions=[target['ip_permission']])
        else:
            self.c['s3'].put_public_access_block(Bucket=target['bucket'],
                                                 PublicAccessBlockConfiguration=dict(FULL_BLOCK))

    def restore(self, action, target, previous):
        if action == 'disable_access_key':
            self.c['iam'].update_access_key(UserName=target['user_name'], AccessKeyId=target['access_key_id'],
                                            Status=previous)
        elif action == 'remove_ingress_rule':
            if previous:
                self.c['ec2'].authorize_security_group_ingress(GroupId=target['group_id'],
                                                               IpPermissions=[target['ip_permission']])
        elif previous is None:
            self.c['s3'].delete_public_access_block(Bucket=target['bucket'])
        else:
            self.c['s3'].put_public_access_block(Bucket=target['bucket'], PublicAccessBlockConfiguration=previous)


def dumps(request):
    return json.dumps(request, indent=2, sort_keys=True) + '\n'

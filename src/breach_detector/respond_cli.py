"""breach-respond: file-based, auditable containment workflow.

Each command reads a request JSON, writes the updated request back atomically
and appends one line to the audit log. Only ``execute`` and ``rollback`` change
AWS, and only with ``--confirm-account`` matching both the request and the
credentials in use.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import response


def _write(path, request):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(response.dumps(request))
    temporary.replace(path)


def _audit(path, command, actor, request, outcome):
    entry = dict(at=datetime.now(timezone.utc).isoformat(), command=command, actor=actor,
                 request_id=request.get('request_id'), status=request.get('status'), outcome=outcome)
    with open(path, 'a', encoding='utf-8') as handle:
        handle.write(json.dumps(entry) + '\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Approval-gated lab containment')
    parser.add_argument('--audit-log', type=Path, default=Path('response-audit.jsonl'))
    sub = parser.add_subparsers(dest='command', required=True)

    p = sub.add_parser('propose')
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--action', choices=sorted(response.ACTIONS), required=True)
    p.add_argument('--account', required=True)
    p.add_argument('--allowed-account', required=True)
    p.add_argument('--target', required=True, help='JSON object, e.g. \'{"user_name":"bob","access_key_id":"..."}\'')
    p.add_argument('--evidence', nargs='+', required=True, help='alert IDs or event IDs')
    p.add_argument('--requested-by', required=True)

    for name in ('approve', 'reject'):
        p = sub.add_parser(name)
        p.add_argument('--request', type=Path, required=True)
        p.add_argument('--actor', required=True)
        p.add_argument('--reason', required=True)

    for name in ('plan', 'execute', 'rollback'):
        p = sub.add_parser(name)
        p.add_argument('--request', type=Path, required=True)
        p.add_argument('--actor', required=True)
        p.add_argument('--region')
        if name != 'plan':
            p.add_argument('--confirm-account', required=True, help='must equal the request account')
        if name == 'rollback':
            p.add_argument('--reason', required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == 'propose':
            request = response.propose(args.action, args.account, json.loads(args.target), args.evidence,
                                       args.requested_by, args.allowed_account)
            _write(args.out, request)
            _audit(args.audit_log, 'propose', args.requested_by, request, 'ok')
            print(f"proposed {request['request_id']} -> {args.out}")
            return 0
        request = json.loads(args.request.read_text())
        if args.command == 'approve':
            updated = response.approve(request, args.actor, args.reason)
        elif args.command == 'reject':
            updated = response.reject(request, args.actor, args.reason)
        else:
            if args.command != 'plan' and args.confirm_account != request['account']:
                raise response.ResponseError('--confirm-account does not match the request account')
            driver = response.AwsDriver(region=args.region)
            if args.command == 'plan':
                print(json.dumps(response.plan(request, driver), indent=2))
                _audit(args.audit_log, 'plan', args.actor, request, 'ok')
                return 0
            if args.command == 'execute':
                updated = response.execute(request, driver, args.actor)
            else:
                updated = response.rollback(request, driver, args.actor, args.reason)
        _write(args.request, updated)
        _audit(args.audit_log, args.command, args.actor, updated, 'ok')
        print(f"{updated['request_id']}: {updated['status']}")
        return 0
    except (response.ResponseError, KeyError, json.JSONDecodeError) as exc:
        _audit(args.audit_log, args.command, getattr(args, 'actor', getattr(args, 'requested_by', '')),
               locals().get('request', {}), f'refused: {exc}')
        print(f'refused: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

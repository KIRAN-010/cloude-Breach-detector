"""Export default versions of customer-managed IAM policies for D04 enrichment.

Read-only. Requires AWS CLI v2 and an identity allowed iam:ListPolicies and
iam:GetPolicyVersion in the lab account. Writes a JSON object suitable for the
``managed_policies`` key of the operator configuration:

    python3 scripts/export_policy_snapshot.py > output/managed-policies.json

Re-run on a schedule: D04 judges a policy by the snapshot it is given, so an
old snapshot can miss a later policy version.
"""
import json
import subprocess
import sys


def aws(*args):
    output = subprocess.run(['aws', *args, '--output', 'json'], check=True, capture_output=True, text=True).stdout
    return json.loads(output)


def main():
    snapshot = {}
    policies = aws('iam', 'list-policies', '--scope', 'Local')['Policies']
    for policy in policies:
        version = aws('iam', 'get-policy-version', '--policy-arn', policy['Arn'],
                      '--version-id', policy['DefaultVersionId'])['PolicyVersion']
        snapshot[policy['Arn']] = version['Document']
    json.dump(snapshot, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write('\n')
    print(f'exported {len(snapshot)} customer-managed policies', file=sys.stderr)


if __name__ == '__main__':
    main()

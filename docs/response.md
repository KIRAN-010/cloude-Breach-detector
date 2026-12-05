# Approval-gated containment

`breach-respond` is the only component that changes AWS. It supports three reversible lab actions:

| Action | Target JSON | Change | Rollback |
|---|---|---|---|
| `disable_access_key` | `{"user_name": "...", "access_key_id": "..."}` | Key set to `Inactive` | Previous status restored |
| `remove_ingress_rule` | `{"group_id": "sg-...", "ip_permission": {EC2 IpPermission}}` | Rule revoked | Rule re-authorized |
| `restore_public_access_block` | `{"bucket": "..."}` | All four block settings enabled | Previous configuration (or none) restored |

Keys are disabled, never deleted, so containment stays reversible.

## Guarantees

- **Two people:** the requester cannot approve their own request.
- **Fresh approval:** approval expires after 15 minutes, and a pending request after 24 hours.
- **Scope:** the request account must equal the configured lab account, the credentials in use must be for that same account, `--confirm-account` must match it, and the live target must carry `Project=cloude-breach-detection`. These are re-checked at execute and rollback time.
- **Evidence:** the previous state is recorded before any change, and the result is read back. If readback doesn't show containment, the request is marked `failed`.
- **Idempotency:** an already-contained target becomes `no-op` and no API call is made. An executed request cannot be executed again.
- **Audit:** every command, including refusals, is appended to `response-audit.jsonl`.

## Workflow

```bash
pip install '.[aws]'
breach-respond propose --out req.json --action disable_access_key \
  --account 111122223333 --allowed-account 111122223333 \
  --target '{"user_name":"bob","access_key_id":"<key id>"}' \
  --evidence <alert id> --requested-by analyst1
breach-respond approve --request req.json --actor lead1 --reason "D12 sequence confirmed, ticket LAB-7"
breach-respond plan    --request req.json --actor lead1            # read-only preview
breach-respond execute --request req.json --actor lead1 --confirm-account 111122223333
breach-respond rollback --request req.json --actor lead1 --confirm-account 111122223333 --reason "false positive"
```

Record the request ID in the case's `response_actions`.

## Least-privilege response role

Use a separate role from the read-only collector, assumed only by named responders with MFA. Scope resources to the lab:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["iam:ListAccessKeys", "iam:UpdateAccessKey", "iam:ListUserTags"],
     "Resource": "arn:aws:iam::111122223333:user/*"},
    {"Effect": "Allow", "Action": ["ec2:DescribeSecurityGroups"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["ec2:RevokeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupIngress"],
     "Resource": "arn:aws:ec2:*:111122223333:security-group/*",
     "Condition": {"StringEquals": {"aws:ResourceTag/Project": "cloude-breach-detection"}}},
    {"Effect": "Allow", "Action": ["s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock", "s3:GetBucketTagging"],
     "Resource": "arn:aws:s3:::*"}
  ]
}
```

`s3:PutBucketPublicAccessBlock` also covers deleting the block during rollback. Narrow the IAM user and S3 bucket ARNs to your lab naming convention.

## Verification status

The workflow is tested with an in-memory driver, and the boto3 driver is tested with stub clients that check the exact API calls and arguments. It has **not** been run against a live AWS account yet. Do that in the isolated lab as acceptance step 6 and record the request/audit output in `evidence/`.

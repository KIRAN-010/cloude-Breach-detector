# Changelog

## 0.2.0 - 2026-12-05

### Added
- Detections D07 (sensitive ingress), D08 (role trust), D09 (login profile), D10 (object read volume), D11 (KMS key disruption) and D12 (credential, privilege, access sequence), with 23 labeled scenarios, catalog entries and Wazuh rules.
- `breach-stream`: incremental, checkpointed CloudTrail-to-Wazuh feed with quarantine, health and lag metrics; systemd unit and Dockerfile.
- Operator configuration with trusted accounts, protected KMS keys, per-bucket baselines, managed-policy snapshots and expiring, approved suppressions.
- `breach-respond`: two-person, time-limited, scope-checked containment with pre-state, readback, idempotency, rollback and audit log; boto3 driver.
- 10,000-event benchmark, CI matrix (Python 3.11-3.13) with ruff and packaging checks, Dependabot.

### Changed
- Rules moved to `rules.py` and policy analysis to `policy.py`. Output adds `severity`, `suppressed`, `detail` and `access_key_id`.
- D04 now also flags `IAMFullAccess` and Allow+NotAction on `*`, and only treats the AWS-managed `AdministratorAccess` (not a customer policy with the same name) as known admin.
- Existing v0.1.0 state databases are migrated in place.

## 0.1.0 - 2026-10-28
- Initial offline lab: D01-D06, replay, cases, Terraform, Wazuh rules.

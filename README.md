# Cloude Breach Detection

An AWS CloudTrail + Wazuh breach-detection lab: twelve detections covering identity, permissions, logging, network exposure, KMS and data access; multi-step correlation; analyst cases; and approval-gated containment with rollback.

**Status: v0.2.0. All offline engineering gates are implemented and tested. The live AWS + Wazuh acceptance run is still pending (see [release gates](docs/release-gates.md)).** No AWS resources have been provisioned by this repository.

## Run the local demo

Python 3.11+ with no third-party runtime dependencies and no AWS credentials needed.

```bash
git clone https://github.com/KIRAN-010/cloude-Breach-detector.git
cd cloude-Breach-detector
export PYTHONPATH="$PWD/src"
python3 -m unittest discover -s tests -v       # 50 tests
python3 scripts/evaluate.py                     # 42 labeled scenarios, D01-D12
python3 scripts/benchmark.py --no-write         # 10,000-event throughput check
python3 -m breach_detector.cli fixtures/demo.json --received-at 2026-10-28T10:10:00Z
python3 scripts/demo_case.py
```

Or install the commands: `pip install .` (add `.[aws]` on the host that runs containment).

## Detections

| ID | Detection | Severity | Native Wazuh candidate | Replay rule |
|---|---|---|---|---|
| D01 | Root activity outside service context | high | 110101 | 110001 |
| D02 | Five failed console logins then success (10 min) | medium | 110102 | 110002 |
| D03 | Unapproved or cross-user access-key creation | medium | 110103 | 110003 |
| D04 | Broad privilege grant (AdministratorAccess, IAMFullAccess, `*`/`iam:*` on `*`, Allow+NotAction; customer-managed policies via snapshot) | high | 110104 | 110004 |
| D05 | CloudTrail logging stopped, deleted or reduced | high | 110105 | 110005 |
| D06 | S3 bucket policy / public-access-block change | medium | 110106 | 110006 |
| D07 | Sensitive port opened to `0.0.0.0/0` or `::/0` | high | 110107 | 110007 |
| D08 | Role trust adds an external account or unconditioned wildcard | high | 110108 | 110008 |
| D09 | Console login profile created/changed outside approval | medium | 110109 | 110009 |
| D10 | S3 object reads above per-bucket baseline | medium | 110110 (frequency) | 110010 |
| D11 | Protected KMS key disabled or scheduled for deletion | high | 110111 | 110011 |
| D12 | New access key, then privilege grant, then data access with that key | critical | none | 110012 |

Rules only fire on successful API calls. Anything the engine cannot judge offline (an unknown managed policy, an unverifiable federated principal, effective S3 exposure) goes into `cbd.missing_evidence` instead of being treated as safe. Full definitions are in [`detections/catalog.json`](detections/catalog.json).

## Components

| Component | Implementation |
|---|---|
| AWS infrastructure | Terraform: multi-region trail, optional S3 data events, TLS-only encrypted/versioned archive, read-only collector role, budget alert |
| Engine | `src/breach_detector/`: normalization, 12 rules, SQLite correlation state, atomic persistence, deduplication across restarts, schema migration from v0.1.0 |
| Live feed | `breach-stream`: processes CloudTrail `.json`/`.json.gz` files once each (SHA-256 checkpoint), appends to a Wazuh JSONL feed with a durable cursor, quarantines malformed files, writes health/lag metrics. Ships with a systemd unit and Dockerfile |
| Tuning | [`config.example.json`](config.example.json): trusted accounts, protected KMS keys, per-bucket baselines, managed-policy snapshot, and **expiring, approved suppressions**. Suppressed matches stay visible in `cbd.suppressed` |
| Cases | Structured cases with audited transitions, playbooks and saved search |
| Response | `breach-respond`: propose, then two-person approval (15-minute validity), then execute with scope/tag re-check, pre-state capture, no-op when already contained, readback verification, and rollback. Every step goes to an audit log |
| Validation | 50 unit/integration tests, 42 labeled scenarios, 10k-event benchmark, ruff, CI on Python 3.11-3.13, Terraform validate, Dependabot |

## Measured results (offline)

- [Evaluation](evidence/evaluation.json): 42 synthetic scenarios, 15 true positives, 0 false positives, 0 false negatives.
- [Benchmark](evidence/benchmark.json): 10,000 events in about 1.3 s (target: 600 s) on the engine with durable SQLite. This excludes S3 delivery and Wazuh indexing.

These are hand-authored fixtures. They show that the logic does what it specifies; they do not show real-world accuracy or native Wazuh equivalence.

## Deploy

1. [Deploy the AWS lab](docs/deployment.md) into one isolated account (`ap-south-1` by default).
2. [Integrate Wazuh](docs/wazuh.md): native candidate rules plus the `breach-stream` feed.
3. [Set up containment](docs/response.md) with the least-privilege response role.
4. Run the [acceptance sequence](docs/release-gates.md#acceptance-sequence) and commit the real evidence.

The USD 15 budget is a notification, **not a spending cap**. Cost drivers: Wazuh compute/storage, CloudTrail data events, S3 storage/requests.

## Project map

- `src/breach_detector/`: `engine.py`, `rules.py`, `policy.py`, `config.py`, `stream.py`, `response.py`, `cases.py`, CLIs
- `detections/`: native Wazuh XML and versioned catalog
- `infra/`: Terraform; `deploy/`: systemd unit; `Dockerfile`
- `fixtures/`, `tests/`, `scripts/`: evaluation, benchmark, policy snapshot export
- `dashboards/`, `playbooks/`, `docs/`, `evidence/`

## Teardown

Use [the teardown runbook](docs/operations.md#teardown). Raw logs and object versions are protected against force deletion; review retention before removing them.

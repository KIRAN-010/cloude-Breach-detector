# Requirement traceability and release gates

The supplied PDF is the target specification. v0.2.0 completes every gate that can be closed without a live AWS account and Wazuh installation. The remaining gates are all live verification and are listed below.

| Requirement group | Delivered (offline, tested) | Gate still open (live only) |
|---|---|---|
| INF-01..06 | Terraform archive/trail/collector/budget, state configuration, teardown guide, CI validate | Backend bootstrap, lockfile, clean plan/apply and second deployment |
| ING-01..06 | Normalization, durable dedup, source references, late flag; `breach-stream` incremental checkpointed feed with quarantine and lag health; native S3 config | Live collection and actual CloudTrail digest validation |
| D01..06 | Semantic rules with positive/negative fixtures; managed-policy snapshot lookup (D04); native candidate/context XML | Native `wazuh-logtest` equivalence; effective S3 exposure check |
| D07..12 | Implemented with 23 labeled scenarios, catalog entries, replay rules and native candidates for D07-D11 | Live observation; D10 baselines from measured traffic |
| DET-01..06 | Versioned catalog, evaluation, expiring approved suppressions with visible suppressed matches | Live observation period and review cadence |
| UI-01..02 | Saved search export and investigation guide | Operational dashboard panels and real screenshot |
| CASE-01..03 | Case fields, history-preserving workflow, report template, synthetic examples | Live case/export access controls and redaction verification |
| CASE-04 | Stable deterministic alert IDs; feed consumers de-duplicate on them | Notification adapter (optional) |
| RES-01..05 | Two-person approval, stale-approval rejection, scope and tag re-check, pre-state, idempotent no-op, readback, rollback, audit log; boto3 driver tested against stub clients | Execute and roll back each action once in the lab account |
| SEC-01..06 | No public API, least-privilege collector and response policies, threat model, secret scan, Dependabot, hardened systemd unit and non-root container | Live MFA/RBAC/TLS tests, SBOM/image scanning |
| NFR-01..06 | Health/lag metrics, restart and migration tests, 10,000-event benchmark (about 1.3 s vs 600 s target, engine only) | End-to-end live latency, index rebuild and measured RTO |
| T01..05 | 50 automated tests, 42 labeled scenarios, CI on Python 3.11-3.13 | Real cloud-to-index integration, failure injection and live security tests |

## Acceptance sequence

1. CI passes; review Terraform plan and policy boundaries.
2. Deploy clean lab; record exact tool/service versions and coverage manifest.
3. Confirm real CloudTrail object delivery and trace a benign event through Wazuh.
4. Run all positive/negative scenarios (D01-D11 native candidates, D01-D12 via the feed) through native logtest and live ingestion; retain actual outputs.
5. Verify viewer/analyst/admin boundaries and protected raw access; collect a redacted real screenshot.
6. Demonstrate two investigations, an approved containment and rollback (docs/response.md), collector restart and index rebuild.
7. Publish measured latency and cost only after the declared benchmark. Current performance targets are not achievements.
8. Record every live result in `evidence/`, then tag v1.0.0. Twelve detections and response approval tests (P1) are implemented offline.

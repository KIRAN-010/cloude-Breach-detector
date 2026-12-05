# Architecture and decision record ADR-001

Accepted for v0.1.0, extended in v0.2.0: use Wazuh as the analyst platform, CloudTrail S3 as raw evidence, and Terraform for AWS configuration. Avoid a second custom SIEM or public API.

The primary live route is CloudTrail -> protected S3 -> supported Wazuh AWS module -> native candidate rules -> indexer -> authenticated Wazuh dashboard. The native rules deliberately say “attempt” or “verify”; they do not claim that an API name establishes a successful breach.

A separate Python enrichment engine normalizes sanitized fixtures, evaluates deeper D01-D06 semantics and emits JSON context consumed by `replay_rules.xml`. This adapter is not automatically attached to the live S3 collector. Its interface is CloudTrail `Records` input -> `integration=cloud_breach_lab` JSONL output, with persistent SQLite input/results and separate errors/health files. Do not treat its context matches as native live coverage. Wazuh typically emits one winning rule per event, whereas replay can record several matches; validate this difference during acceptance.

Trust boundaries: AWS IAM controls log delivery/collection; the Wazuh host and local replay files are trusted processing boundaries; dashboard RBAC controls analyst access; repository write permission controls rules and case files. An attacker who can write the local replay feed can forge context, so restrict it to the integration service account.

Raw S3 keys/event IDs are authoritative evidence references. Replay uses explicit fixture:// references, never fabricated S3 evidence. CloudTrail collection metadata available in live Wazuh must be inspected and mapped before claiming complete per-object lineage. Alerts alone do not preserve every benign raw event. Enable an appropriately protected archives index only after sizing and a 14-day deletion policy are tested.

v0.2.0 adds `breach-stream`, which turns a synced CloudTrail directory into an append-only feed (at-least-once, de-duplicated by stable alert IDs). It also adds a managed-policy snapshot for D04 and a separate approval-gated `breach-respond` tool, the only component that holds write credentials. The engine stays standard-library only. Multi-account collection is out of scope: run one stream per account and keep accounts in separate databases.

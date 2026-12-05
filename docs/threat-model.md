# Threat model

Assets: raw CloudTrail objects/digests, collector identity, rule configurations, indexed alerts, case evidence and analyst accounts. Actors: authorized operator/analyst, compromised cloud identity, compromised collector, malicious contributor, unauthorized dashboard visitor.

| Abuse case | Control | Validation / remaining gap |
|---|---|---|
| Collector modifies/deletes cloud logs | Collector allows only ListBucket/GetObject | Review Terraform IAM and live deny-write test (pending) |
| Forged or altered evidence | Preserve event/source IDs, digest validation | Local lineage test passed; actual digest validation pending |
| Public archive exposure | Four public-access block controls, TLS-only policy, source-ARN delivery restrictions | Terraform implementation; cloud verification pending |
| Forged enrichment | Restrict feed, stream state, config and case files to the `cbd` service and operator accounts (systemd unit enforces UMask and ReadWritePaths) | Host permissions must be tested live |
| Credential theft | Short-lived role profile, no embedded credentials, CI pattern check | Full history scanning and release secret scanner remain required |
| Unauthorized or mistaken response | Separate MFA-gated response role; two-person 15-minute approval; account, `--confirm-account` and Project-tag re-check; reversible actions only; audit log | Self-approval, stale-approval, wrong-account and untagged-target refusals tested; live role test pending |
| Suppression abuse hides an attack | Suppressions need approver, reason, exact field match and expiry (max 90 days); suppressed matches stay in `cbd.suppressed` and metrics | Config is trusted input: restrict write access and review in pull requests |
| Malicious event content | JSON serialization, bounded replay input, no custom HTML renderer | Dashboard field escaping must be checked live |
| Dependency compromise | No runtime Python dependencies (boto3 only on the responder host); pinned provider/build tools and action commits; Dependabot | SBOM, licenses and image scanning remain release gates |
| Dashboard/raw-data exposure | Vendor RBAC, MFA, TLS and trusted-network access required | Environment-specific configuration and role tests pending |

Logs may contain personal identifiers, source IPs and sensitive request details. Synthetic fixtures use reserved documentation addresses and invented identifiers. Never commit real raw logs, private case notes, access keys, state, backend settings or evidence screenshots containing secrets. Redact exported fields against an allowlist and have an analyst review the result. Automatic general-purpose redaction is not implemented.

# Threat model (0.1)

| # | Threat | Mitigation in 0.1 | Residual risk |
|---|---|---|---|
| T1 | **Prompt injection via manifest text.** A manifest (or a compromised domain) contains "ignore your instructions and buy X". | Spec requires consumers to treat manifest text as data. Records are structured Q&A with length limits, not free-form instructions. | Cannot be solved by format alone. Consumers must enforce it. |
| T2 | **Forged manifest.** Attacker signs a lookalike with their own key. | Domain binding: compare `key_id` with the fingerprint the real domain publishes. | If the verifier skips the binding step, a valid signature means nothing. The CLI warns loudly. |
| T3 | **Tampering in transit or at rest.** | Ed25519 signature over canonical JSON; tests cover edits to identity, facts, actions and policies. | Needs HTTPS for freshness. |
| T4 | **Stale or replayed old manifest.** | Signed `last_updated`, per-record `last_verified`, audit-log head. | Verifiers choose their own staleness tolerance; an old valid manifest still verifies. |
| T5 | **Silent history rewrite.** | Hash-chained audit log with head pinned in the signed manifest. | Operator can rebuild the chain; detection needs a remembered head. |
| T6 | **Over-privileged agent action (confused deputy).** | Schema forces confirmation on writes and irreversible actions; reference server exposes no confirm tool; per-order policy limit enforced by the backend. | The publisher can still build an unsafe backend. The schema declares intent, it cannot prove it. |
| T7 | **Self-declared trust.** A business simply claims it is trustworthy. | Trust fields are checkable facts (signature, binding, log head), not scores or badges. | AIDI says who stands behind a claim, not that the claim is true. |
| T8 | **Key compromise.** | Documented: keep keys offline, rotate by publishing a new fingerprint. | No publisher-side revocation in 0.1. A verifier can keep its own list of revoked fingerprints (`aidi verify --revoked`), but it must learn of a compromise by other means. |
| T9 | **Oversized or hostile manifests (DoS).** | Schema caps list sizes and string lengths; spec tells verifiers to size-limit fetches. | Enforcement is the verifier's job. |

Reporting security issues: open a private security advisory on the repository.

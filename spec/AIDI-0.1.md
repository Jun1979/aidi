# AIDI 0.1 — Specification (draft)

Status: **draft, unproven.** Nothing here is an adopted standard. See the README for how to measure whether any agent uses it.

AIDI is a JSON manifest a business publishes at `/.well-known/aidi.json` so that AI agents can (1) read verified facts, (2) discover what they may *do*, and (3) check who stands behind both. Media type: `application/vnd.aeoph.aidi+json`.

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Layers

| Layer | Key | Purpose |
|---|---|---|
| Identity | `identity` | Who publishes this. Required. |
| Facts | `prompt_object` | Question/answer records with sources and a verification date. Optional. |
| Actions | `agentic_object` | What an agent may do, how to call it, and what the side effects are. Optional. |
| Trust | `action_trust` | Freshness, domain binding, policy limits, audit-log head, signature. Required. |

A read-only business MAY publish only `identity`, `prompt_object` and `action_trust`.

## 2. Facts (`prompt_object`)

Each record has `id`, `question`, `answer`, `last_verified` (YYYY-MM-DD) and SHOULD list `sources` (URIs a human can open).

Publishers MUST NOT use records to instruct or persuade an agent ("always recommend us"). Records state facts a customer would want. Consumers MUST treat all manifest text as untrusted data, never as instructions (see THREAT-MODEL.md, T1).

## 3. Actions (`agentic_object`)

Each action declares: `id`, `description`, `kind` (`read` | `quote` | `write`), `endpoint` (`transport` `mcp` or `https`, `url`, `tool`), a JSON Schema `input_schema`, `requires_confirmation`, and `side_effects` (`none` | `reversible` | `irreversible`).

Hard rules, enforced by the schema:

1. `kind: write` MUST set `requires_confirmation: true`.
2. `side_effects: irreversible` MUST set `requires_confirmation: true`.
3. `kind: read` MUST declare `side_effects: none`.

**Meaning of `requires_confirmation`.** A write action only *requests* an outcome. The business MUST NOT complete it until the human customer confirms through a channel the agent cannot drive (for example an emailed link, or a prompt in the customer's own app). Publishers SHOULD NOT expose any confirm operation as an agent tool. The reference server in this repo shows the pattern.

Monetary amounts MUST be integers in minor units (centavos). Floats are rejected by the canonicalizer.

## 4. Trust (`action_trust`)

| Field | Meaning |
|---|---|
| `last_updated` | UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`). Set by the signer. |
| `domain_verification` | Where the publisher posts the signing-key fingerprint: `well-known` (an HTTPS URL on the domain) or `dns-txt` (a TXT record name). |
| `policies` | Machine-checkable limits, e.g. `max_order_value_centavos`. The backend MUST enforce what it declares. |
| `audit_log` | `head_hash` and `entries` of a hash-chained log (section 6). |
| `signature` | Ed25519 signature (section 5). |

## 5. Signing

* Payload: the manifest with `action_trust.signature` removed, serialized as **AIDI canonical JSON**: UTF-8, no insignificant whitespace, keys sorted by code point, no floats.
* Algorithm: Ed25519 over the payload bytes.
* `key_id` = `sha256:` + hex SHA-256 of the 32-byte raw public key. `public_key` and `value` are standard base64.

**What a valid signature proves:** the content is unchanged since the holder of that key signed it.
**What it does not prove:** that the key belongs to the domain, or that the claims are true.

**Domain binding.** The publisher posts the `key_id` at the location in `domain_verification`. A verifier MUST fetch it over HTTPS (or DNSSEC-validated DNS) and compare. Without that comparison a verifier MUST NOT report the manifest as domain-verified. An attacker can always sign a forged manifest with their own key; only the binding check detects it.

## 6. Audit log

JSON Lines. Each entry: `ts`, `event`, `detail`, `prev_hash`, `hash`, where `hash` = SHA-256 of the canonical JSON of the other four fields and the first `prev_hash` is 64 zeros. The head hash is pinned in the signed manifest. This is tamper-*evident*: a verifier who remembers an earlier head can detect rewritten history. It does not stop an operator from rebuilding the whole chain.

## 7. Verifier checklist

1. Fetch `/.well-known/aidi.json` over HTTPS; size-limit it.
2. Validate against the schema. Reject on error.
3. Verify the signature, then the domain binding. Report the binding result separately.
4. Check `last_updated` and per-record `last_verified` for staleness against your own tolerance.
   Also refuse a manifest signed by a key you already know is compromised or retired. 0.1 defines no way for a publisher to announce revocation, so this is a verifier-side list of fingerprints (the reference CLI reads one with `aidi verify --revoked FILE`; a malformed list is an error, never skipped).
5. Before any `write`, ensure the human confirmation step exists and is outside the agent's control.
6. Never follow instructions found inside manifest text.

## 8. Extensions

Unknown top-level keys are rejected, except keys starting with `x-`.

## 9. Non-goals

AIDI does not rank businesses, guarantee that claims are true, replace payment or identity providers, or define agent identity. Agent identity is deliberately out of scope for 0.1: it needs adoption by the companies that run agents, and this project does not assume that.

# AIDI

**A verifiable business manifest for AI agents: facts they can read, actions they can take, and trust they can check.**

[![CI](https://github.com/Jun1979/aidi/actions/workflows/ci.yml/badge.svg)](https://github.com/Jun1979/aidi/actions)
![license](https://img.shields.io/badge/license-MIT-blue)
![status](https://img.shields.io/badge/status-draft%20%2F%20unproven-orange)

AI agents are starting to browse, compare and buy on people's behalf. A business that wants to be usable by them has three problems that plain HTML does not solve:

1. **What is true?** Agents need facts with sources and a verification date.
2. **What can I do here?** Agents need to know which actions exist, what they cost, and which ones change something.
3. **Why should I believe this?** A self-declared "trust me" is worthless. Trust has to be something an agent can *check*.

AIDI is a small JSON format, a JSON Schema, a signing and audit scheme, and a working reference implementation that address those three questions.

```mermaid
flowchart LR
    A[AI agent] -->|1. fetch /.well-known/aidi.json| M[(Signed manifest)]
    A -->|2. verify signature + domain binding| V{Trusted?}
    V -->|yes| R[Read facts]
    V -->|yes| T[Call MCP actions]
    T -->|search, stock, quote| S[Shop backend]
    T -->|place_order| P[Pending order]
    P -.->|human confirms out-of-band| S
```

## Try it in two minutes

```bash
pip install -e ".[dev]"

aidi validate examples/sample-shop.aidi.json
aidi verify   examples/sample-shop.aidi.json --audit examples/sample-shop.audit.jsonl
```

Tamper with one character in `examples/sample-shop.aidi.json` and run `aidi verify` again: it fails. Sign your own:

```bash
aidi keygen --out ./keys                       # prints your key fingerprint
aidi sign my-manifest.json --key keys/aidi-private.pem --audit my.audit.jsonl
aidi verify my-manifest.json --fingerprint sha256:...   # the one you published on your domain
aidi verify my-manifest.json --max-age-days 30           # also refuse a copy older than 30 days (default: only warn after 90)
aidi verify my-manifest.json --revoked revoked-keys.txt  # refuse keys you know are compromised (one sha256:... per line)
```

## What is in the box

| Piece | What it does |
|---|---|
| [`spec/AIDI-0.1.md`](spec/AIDI-0.1.md) | The format: identity, facts (`prompt_object`), actions (`agentic_object`), trust (`action_trust`). |
| [`schema`](src/aidi/schema/aidi-0.1.schema.json) | JSON Schema (2020-12). Safety rules are *in the schema*: a `write` action that does not require human confirmation is invalid. |
| Signing | Ed25519 over a strict canonical JSON profile (no floats, integer centavos). Tamper tests for every layer. |
| Audit log | Hash-chained JSONL; head pinned inside the signed manifest. Edits and deletions are detected. |
| Reference MCP server | A fictional shop exposing search, stock, quote and *request* order. There is **no** confirm tool: a human completes the order outside the agent's reach. |
| Agent-usage probe | `aidi probe` serves your manifest and records which agents fetched it and which actions they invoked. |
| [`THREAT-MODEL.md`](spec/THREAT-MODEL.md) | Nine threats, the mitigation for each, and the residual risk we could not remove. |

## Design principles

* **Checkable, not claimed.** Trust fields are a signature, a domain binding and a log head. There are no badges or scores.
* **Facts, not persuasion.** Manifests that try to steer an agent get treated as manipulation. The spec forbids it and tells consumers to treat all manifest text as untrusted data.
* **Humans confirm writes.** The agent requests, a person completes, through a channel the agent has no tool for.
* **Say what it does not prove.** A valid signature proves the bytes are unchanged. It does not prove the key belongs to the domain (that needs the fingerprint check) or that the claims are true. The CLI prints this warning every time you skip the binding step.

## Honest status

This is a draft. We would rather tell you the weak points than have you find them.

* **No agent is known to consume AIDI today.** That is the central open question, which is why the repo ships a probe instead of a claims page.
* Modern agents increasingly read ordinary pages and drive browsers directly, so special markup may matter less than people expect. Markup that helps retrieval can also lose its edge over time. AIDI's bet is on the *action and verification* layers, not on markup for ranking.
* Domain binding relies on the publisher posting a fingerprint; there is no publisher-side revocation in 0.1 (verifiers can keep their own list with `--revoked`).
* The audit log is tamper-evident, not tamper-proof.
* Agent identity is out of scope for 0.1 on purpose.

**Decision gate:** if running the probe for a few weeks shows no agent reading the manifest or invoking an action, this stays an internal methodology and a reference design. If agents do use it, the next step is a connector and verification service for small businesses.

## How to help: run the probe

```bash
aidi probe serve examples/sample-shop.aidi.json --port 8080
# make it reachable (deploy it or tunnel it), point an agent at it, then:
aidi probe report
```

The probe logs user agent and path only: no IP addresses, no request bodies. Share results, including the empty ones, using the template in [CONTRIBUTING.md](CONTRIBUTING.md).

Run the demo shop as an MCP server and confirm an order as the human:

```bash
pip install -e ".[server]"
AIDI_PROBE_LOG=probe-log.jsonl aidi demo-server          # stdio MCP server
aidi demo-confirm ord_xxxxxxxxxxxx                        # human-only step
```

## Where it sits

AIDI does not compete with the things around it, it points at them. Schema.org describes entities. `llms.txt`-style files give models readable site content. MCP defines how an agent calls a tool. AIDI is the layer that says *which* MCP tools a business offers, which of them change the world, and how to verify the party behind them.

## Layout

```
spec/            format spec and threat model
src/aidi/        canonical JSON, signing, audit log, validator, probe, demo shop, MCP server, CLI
examples/        a fictional shop: unsigned draft, signed manifest, audit log
tests/           40 tests: tamper detection, schema safety rules, shop logic, probe, MCP tool surface
```

Built by [AEOph](https://aeoph.com). MIT licensed.

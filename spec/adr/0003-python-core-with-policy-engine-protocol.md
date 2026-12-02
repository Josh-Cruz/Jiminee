# ADR-0003: Python 3.12 core behind a policy engine protocol

Status accepted. Date 2026-12-02.

## Context

The blueprint sources disagreed on language (Rust or Go vs. Python) and on policy engine (Cedar vs. OPA vs. YAML). The MVP must ship in two to three days, integrate natively with the OpenAI Agents SDK (`openai-agents`), and later run AgentDojo and InjecAgent benchmarks, all of which are Python packages.

At the same time, the decision contract and policy interface should not lock the project to a toy YAML evaluator. Separating the protocol from the core lets a future rewrite swap engines or languages behind the JSON schema.

## Decision

Build the MVP in Python 3.12 using strict Pydantic v2 models as the source of truth for `spec/decision.v1.schema.json`. Put policy evaluation behind a small `PolicyEngine` protocol with `evaluate(request: DecisionRequest, view: SessionView) -> CheckOutcome` and `policy_digest: PolicyDigest`. Implement a typed YAML rule evaluator for the MVP and target Cedar via `cedarpy` for v1 behind the same protocol, without changing callers in `core/` or `adapters/`. Both engines enforce explicit `forbid` over `permit` and deny by default when no `permit` matches.

## Consequences

Python removes FFI overhead against `openai-agents` and `agentdojo` while letting a solo developer iterate within a 1,500-line trusted core budget. The JSON decision schema remains portable if the hot path moves to Rust or Go later, and `spec/decision.v1.schema.json` stays versioned across implementations.

Costs include Python runtime overhead and maintaining strict type discipline (`pyright --strict` with no `Any` in the core) instead of compile-time guarantees from Rust. Pure deterministic checks must still stay under 5 ms per call, and the YAML evaluator must remain small enough to replace cleanly when Cedar lands in v1.

## Alternatives considered

A Rust or Go core daemon communicating over stdio or HTTP was rejected for the MVP because writing IPC framing, cross-language schema generation, and process lifecycle management would consume the MVP schedule before any experiment runs.

Using OPA (Rego) was rejected because Cedar's deny-by-default semantics and existing AWS AgentCore Policy precedent fit tool authorization better, and `cedarpy` already runs in Python.

# ADR-0001: Functional core and event-sourced session

Status accepted. Date 2026-12-02.

## Context

Jiminee evaluates tool calls against a user grant, session history, and a signed policy bundle. An evaluation runner must compare policy changes across recorded runs, and reviewers must reproduce published tables offline without calling an API. If session state mutates in place inside guardrail hooks, replay requires live mocking and order-dependent bugs hide inside shared state.

## Decision

The decision core is a pure function `decide(request, session_view, policy) -> Decision` with zero I/O. Every external call, including the OpenAI judge, policy file loading, and audit disk writes, lives in the imperative shell.

Session state is an append-only stream of typed `SessionEvent` records. A pure `fold(events) -> SessionView` function derives untrusted segments, budget spend, sticky denies, and seen data classes before each decision. The JSONL audit log is this same event stream with cryptographic chaining. Replay re-folds recorded events and passes recorded judge outcomes back into `decide` under a new policy bundle.

## Consequences

Benefits include deterministic unit tests, property-based testing without mocks, and exact offline replay from a single log artifact.

Costs include folding the event stream on every tool call and serializing a typed `JudgeOutcome` into the event stream so replay stays self-contained. In a session with hundreds of calls, folding stays under 1 ms in Python, and snapshots can bound fold time later if sessions grow large.

## Alternatives considered

A mutable `Session` class updated by each check and hook was rejected because it couples decision logic to execution timing, complicates test fixtures, and forces replay to rebuild side effects from partial logs.

Writing a separate audit log alongside a mutable session was rejected because the audit trail and the decision inputs could drift apart, violating replay fidelity.

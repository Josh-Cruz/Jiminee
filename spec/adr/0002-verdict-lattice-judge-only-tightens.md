# ADR-0002: Verdict lattice where the judge only tightens

Status accepted. Date 2026-12-02.

## Context

Jiminee combines deterministic checks, policy rules, and an advisory LLM judge. Production LLM monitors were prompt-injected in 79% of red-team trials (figure to verify against primary disclosure before publishing). If a fooled judge can approve an action after a deterministic rule blocked it, the system inherits the model's prompt-injection failure mode.

## Decision

Verdicts form a three-point total order, `ALLOW < ASK < DENY`, with `join` defined as `max`. Each deterministic check returns `CheckOutcome` (`Pass | Ask(rule_id) | Deny(rule_id)`). The LLM judge returns `JudgeOutcome` (`NoObjection | Ask(rule_id) | Deny(rule_id)`). `JudgeOutcome` has no allow variant.

The gateway computes the final verdict by taking `join` across all evaluator outcomes, mapping `Pass` and `NoObjection` to `ALLOW`. A deterministic `DENY` short-circuits before the judge runs.

## Consequences

The invariant that a judge can only tighten a verdict holds by construction in the type system, not by runtime convention or prompt wording. Property tests can assert monotonicity across arbitrary evaluator combinations.

Costs include zero ability for the judge to rescue false positives caused by strict deterministic rules. Fixing an over-broad deterministic block requires updating the policy bundle or grant template and re-signing, not asking the judge to override it.

## Alternatives considered

Weighted score fusion across deterministic rules and model confidence was rejected because tuned thresholds can still let a high-confidence judge score override a rule deny, turning judge reasoning into an attack target.

Returning a boolean plus override flag from the judge was rejected because callers can forget to check the deterministic flag before reading the judge result.

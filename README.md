# Jiminee

Jiminee is a reference monitor that sits between an AI agent and its tools. An agent's ability to propose an action is never its authority to run it. Deterministic code checks capability grants, destination allowlists, untrusted data taint, and budgets first. An OpenAI judge model evaluates only ambiguous, high-impact calls and can only tighten a verdict, never loosen a deterministic block.

Status is design phase, with no implementation code yet.

## Documents

- [Product requirements](docs/PRD.md) defines the MVP scope, data model, research design, and acceptance criteria.
- [Combined blueprint](docs/blueprint.md) holds the source architecture notes and threat analysis.
- [ADR-0001](spec/adr/0001-functional-core-event-sourced-session.md) covers the pure decision core and event-sourced session log.
- [ADR-0002](spec/adr/0002-verdict-lattice-judge-only-tightens.md) covers the verdict lattice and tightening-only judge type.
- [ADR-0003](spec/adr/0003-python-core-with-policy-engine-protocol.md) covers Python 3.12 and the `PolicyEngine` protocol.
- [ADR-0004](spec/adr/0004-openai-only-mvp-correlated-judge.md) covers the OpenAI-only MVP and correlated-judge limitation.
- All records live under [spec/adr/](spec/adr/).

## What Jiminee does not claim

Jiminee does not solve prompt injection. It bounds what a hijacked agent can do when untrusted text steers a tool call, and it reports attack success alongside benign utility under adaptive attackers.

## Name and license

The name Jiminee nods to Jiminy Cricket and to Hendrycks et al., [What Would Jiminy Cricket Do? Towards Agents That Behave Morally](https://arxiv.org/abs/2110.13136) (NeurIPS 2021). Because `jiminy` was already taken, the project uses Jiminee. That paper built an "artificial conscience" benchmark, and this project builds the tool-boundary enforcement side.

Planned license is Apache 2.0.

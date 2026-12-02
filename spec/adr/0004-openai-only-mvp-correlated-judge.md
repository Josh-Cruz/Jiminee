# ADR-0004: OpenAI-only MVP with correlated judge documented

Status accepted. Date 2026-12-02.

## Context

An agent and a judge from the same model family share training biases and blind spots, so an injection that fools the agent has a higher chance of fooling the judge. The stronger research setup pairs an agent with an independent judge model from different weights, such as `gpt-oss-safeguard-20b` or another provider. However, running the MVP requires only one API key and one SDK (`openai-agents`) to reach a working baseline and initial four-config ablation in three days.

## Decision

The MVP uses an OpenAI model for the agent (configured as `gpt-6.2-sol`) and a cheaper OpenAI model via the Responses API for the judge (configured as `gpt-6-luna`), with model identifiers stored only in config. The codebase defines a small `JudgeClient` protocol in the shell so v1 can swap in a local open-weight or cross-provider judge without touching `decide`.

The correlated-judge risk is treated as a first-class experimental limitation. Every MVP run logs judge-vs-agent disagreement rates and states the single-family constraint alongside the published table.

## Consequences

Setup friction drops to one `OPENAI_API_KEY` environment variable and one client dependency.

Costs include potential correlation between agent hijacks and judge false negatives in Config B and Config D. Results on Config B and Config D from the MVP must be reported as single-family baselines rather than proof of cross-model monitor robustness.

## Alternatives considered

Running a local open-weight judge (`gpt-oss-safeguard-20b`) on day 1 was rejected because local GPU or inference serving setup adds hardware variance and blocks reproducible quick starts for reviewers on laptops.

Adding an Anthropic or Gemini judge key to the MVP was rejected to keep API credentials and cost tracking single-vendor until Week 2.

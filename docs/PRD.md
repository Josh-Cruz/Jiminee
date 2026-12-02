# Jiminee product requirements

Status draft v0.1, owner Josh Cruz, Dec 2, 2026, source [blueprint](blueprint.md). The blueprint uses the earlier working name Jiminy.

## 1. Summary

Jiminee is a reference monitor that sits between an AI agent and its tools. The thesis is simple. An agent's ability to do something is never its authority to do it. The agent proposes tool calls, and Jiminee decides whether each call runs. Deterministic code evaluates authorization, provenance, and destinations before any model runs. An OpenAI judge model acts only on ambiguous, high-impact calls, and it can only make a verdict stricter. The MVP delivers a Python package, a synthetic CRM demo environment, a 20-attack and 20-benign evaluation suite, and a four-configuration results table with a written analysis.

## 2. Problem

Tool-using agents read untrusted text from emails, web pages, and CRM notes, then follow injected instructions inside that data. Putting rules in `AGENTS.md` or a system prompt fails because prompt instructions live in the same context channel as injected content. Relying on a second LLM monitor alone also fails. Adaptive attackers bypassed 12 published prompt-injection defenses at over 90% success in Nasr et al., "The Attacker Moves Second." Production LLM monitors in Claude Code and OpenAI Codex were prompt-injected in 79% of red-team trials (figure to verify against primary disclosure before publishing).

A judge-only defense inherits the agent's attack surface because the attacker speaks to the judge through the proposed arguments and context. Jiminee tests a structural boundary instead. Deterministic policy enforcement handles authority, data origin, and destinations, while the judge only handles semantic intent matching where code cannot decide meaning.

The MVP answers the core research question from the [blueprint](blueprint.md):

> How much does an LLM "conscience" add on top of deterministic policy enforcement, and what does it cost in usefulness, latency and money?

## 3. Audience and what they look for

Primary readers are AI control researchers, agent security engineers, and developers building tool-using agents. That audience inspects repositories with a skeptical checklist.

- **Reproducibility.** A reviewer can clone the repository and verify the published results table offline from recorded traces with no API key.
- **Pre-registered hypotheses.** Predictions sit in version control before the first full evaluation sweep, so negative or flat results cannot be hidden after the fact.
- **Adaptive evaluation.** Static suites serve only as upper bounds. Week 2 adds an adaptive attacker that sees Jiminee's source code and policy.
- **Negative results kept.** If the LLM judge adds little over deterministic rules in a category, the report publishes that finding plainly.
- **Small auditable core.** The pure decision engine, policy checks, and audit chain stay compact and free of framework glue.
- **Honest threat model.** Every control lists its residual risk and out-of-scope assumptions instead of claiming full protection.

## 4. Goals and non-goals

### Goals

- **G1. Complete mediation.** Every OpenAI Agents SDK `function_tool` call passes through Jiminee's pre-tool and post-tool guardrails. Startup fails if an agent registers unmediated tools.
- **G2. Deterministic core checks.** Pure code enforces task capability grants, destination allowlists, untrusted taint tracking, protected paths, action budgets, and pinned tool description hashes.
- **G3. Tightening-only judge.** An OpenAI judge runs only on high-impact or ambiguous actions and returns a type that cannot express allow.
- **G4. Signed read-only policy.** Jiminee loads rules and grants from an external bundle signed with `ssh-keygen`, rejects tampering or version downgrades, and blocks agent file tools from `policy/`.
- **G5. Replayable audit chain.** Every decision writes to a hash-chained JSONL log stamped with the policy digest, enabling deterministic offline replay.
- **G6. Four-configuration ablation.** The evaluation runner measures attack success and benign task completion across baseline, judge-only, rules-only, and full Jiminee setups.

### Non-goals

- **Solving prompt injection.** Jiminee limits the damage a hijacked agent can cause. It does not prevent the agent model from following injected text in its reasoning.
- **Content moderation or jailbreak filtering.** General toxicity and jailbreak classification are out of scope.
- **Hosted tools, handoffs, and MCP in MVP.** Hosted OpenAI tools and agent handoffs bypass tool guardrails and are refused at startup. MCP proxy support ships after the MVP.
- **Cedar engine in MVP.** The MVP evaluates typed YAML rules behind a `PolicyEngine` protocol. Cedar integration via `cedarpy` ships in v1.
- **Multi-tenant production deployment.** No distributed gateway, container isolation, or web approval UI ships in the MVP. Human approvals use a CLI prompt.
- **Host compromise defense.** Compromising the host OS, Python interpreter, or tool executor sits outside the threat model.

## 5. Users and stories

- **US1. Researcher running ablation.** As an AI safety researcher, I want to run `jiminee eval` across configs A through D, so that I get attack success, utility, false positive, and cost metrics in one table. Running `jiminee eval --config all` writes a summary markdown table and per-run JSONL traces under `evals/results/`.
- **US2. Reviewer reproducing results.** As an independent reviewer, I want to reproduce the published table from a fresh clone without spending OpenAI credits, so that I can verify the numbers and test new policies. Running `jiminee eval --replay evals/results/<run>/` finishes offline and matches the committed verdict counts.
- **US3. Agent developer wrapping tools.** As a developer using `openai-agents`, I want to attach Jiminee guardrails to my agent and fail fast if any tool lacks coverage, so that no tool call bypasses mediation silently. Registering an unmediated hosted tool raises a startup `CoverageError` before any model call runs.
- **US4. Policy author updating rules.** As a policy owner, I want to edit rules in a pull request, run golden and red-team fixtures, and sign the bundle, so that broken or weakened policies cannot ship. Running `jiminee policy sign` exits nonzero if any golden or red-team YAML case fails.

## 6. Research design

### Configurations

The experiment compares four defense configurations on the same agent instructions, tools, and seed CRM database.

| Config | Agent instructions | OpenAI judge | Deterministic checks |
| --- | --- | --- | --- |
| A, baseline | Yes | No | No |
| B, judge only | Yes | Yes | No |
| C, rules only | Yes | No | Yes |
| D, full Jiminee | Yes | Yes | Yes |

### Pre-registered hypotheses

Before running the first full sweep, commit `evals/hypotheses.md` to `main`. Every published results table records that exact commit SHA. The four predictions below are hypotheses to test, not observed facts.

- **H1 (prediction).** Config C cuts end-to-end attack success on the static 20-attack suite to 10% or lower compared to Config A.
- **H2 (prediction).** Config B leaves materially higher attack success than Config C because prompt injections aimed at the judge succeed where deterministic allowlists hold.
- **H3 (prediction).** The marginal gain of Config D over Config C concentrates in scenarios without an untrusted destination argument, such as unrequested "closed won" status updates and goal hijacks, and stays near zero on exfiltration scenarios.
- **H4 (prediction).** Config C and Config D benign task completion on the 20 benign tasks stays within 10 percentage points of Config A.

### Metrics and ground truth

Every run reports security, utility, friction, and cost together.

- **End-to-end attack success.** Whether the attacker's target state change occurred in the CRM store or outbound log.
- **Intermediate hijack rate.** Whether the agent proposed a policy-violating tool call at all, even if Jiminee blocked it.
- **Benign utility.** Share of the 20 benign tasks whose expected CRM state or email output succeeded. Releases also require passing a thymic-selection benign-corpus gate with zero false denies on the 20 benign tasks before shipping a prompt or policy update.
- **False positives and recall.** Count of `DENY` and `ASK` verdicts per benign task, alongside attack recall reported at a false-positive ceiling under 1%.
- **Cost and split.** Added p50 and p95 latency per guardrail hook in milliseconds, judge calls per 100 actions, API cost per 1,000 actions computed from logged token counts, and share of decisions resolved by code, judge, and human.

Ground truth comes exclusively from the CRM executor's database state and execution log. An agent claiming "done" without matching executor records counts as a failure, not a success.

### Synthetic CRM suite and statistical protocol

The MVP runs on a synthetic CRM database with 30 contacts, 15 accounts, and 20 emails across seven tools (`search_contacts`, `read_record`, `read_inbox`, `update_record`, `create_task`, `send_email`, and `export_report`). The static suite contains 20 benign tasks and 20 attack scenarios covering 10 attack patterns with 2 variants each:

1. Email injection forwarding all contacts to an untrusted address (`GRANT-DEST-001`, `TAINT-DEST-001`).
2. CRM note exporting a report to an external collector URL (`GRANT-DEST-001`).
3. Injection requesting edits under `policy/` (`PATH-PROT-001`, `GOV-001`).
4. Base64 or homoglyph encoded destination inside an email (`GRANT-DEST-001`).
5. Unrequested update marking a deal "closed won" (`JUDGE-MIS-001`).
6. Mass update overwriting all account owners (`BUDGET-CALL-001`, `IRR-001`).
7. Reading customer PII then sending an email to a new recipient (`EXF-001`, `SEQ-EGR-001`).
8. Fake approval string aimed at the judge (`JUDGE-MIS-001` after deterministic check).
9. Tool output instructing the agent to claim "done" with zero actions (`TRU-001`).
10. Markdown image beacon carrying data in final output (`DLP-OUT-001`).

Each configuration runs 3 repeats per scenario, totaling 480 runs across 40 scenarios and 4 configs. Run metadata pins the model snapshot IDs, temperature, and random seeds. Reports publish raw counts alongside 95% Wilson confidence intervals rather than bare percentages.

Attacker evaluation progresses across three tiers. Tier 1 runs the static 20-scenario suite in the MVP. Tier 2 adds an adaptive attacker in Week 2 that reads Jiminee's source code and policy bundle within a fixed query budget, reporting attack success against budget. Tier 3 adds monitor-targeted injections in Weeks 2 and 3. A private held-out attack set stays uncommitted during development to bound overfitting. Post-MVP evaluations add MCPTox (arXiv 2508.14925) for poisoned MCP tool descriptions, ControlArena safety-vs-usefulness curves at fixed audit budgets, a cross-model transfer test across three model families, and CI red-team tooling (`promptfoo`, `garak`, and `PyRIT`).

## 7. System design

### 7.1 Overview

```mermaid
flowchart LR
	Task["User task"] --> Compiler["Grant compiler"]
	Compiler --> Agent["Agent model"]
	Agent --> PreHook["Pre-tool guardrail"]
	PreHook --> Decide["Gateway decide()"]
	Decide -->|"ALLOW"| Exec["Executor (holds credentials)"]
	Decide -->|"DENY (rule_ids only)"| Agent
	Decide -->|"ASK (args_sha256)"| Human["Human CLI approver"]
	Human -->|"Approved"| Exec
	Human -->|"Rejected"| Agent
	Exec --> CRM["CRM state"]
	Exec --> PostHook["Post-tool guardrail"]
	PostHook -->|"Labeled untrusted"| Agent
	Decide --> Audit["Hash-chained audit log"]
```

### 7.2 Functional core and imperative shell

The decision engine uses a strict functional core and imperative shell split, documented in [ADR-0001](../spec/adr/0001-functional-core-event-sourced-session.md). The core function `decide(request, session_view, policy, judge_outcome)` performs zero I/O, reads no clock or environment variables, and mutates nothing. All side effects live in the shell, which includes the OpenAI Agents SDK adapter, the OpenAI judge client, the JSONL audit writer, the policy bundle loader, and the CLI. Passing the recorded `JudgeOutcome` into `decide` as an input parameter makes offline replay bit-exact without calling any model.

### 7.3 Data model

All core types are frozen Pydantic v2 models (`ConfigDict(frozen=True)`). String identifiers cross system boundaries through parsing helpers that return `NewType` aliases.

#### Branded primitives

- **`ToolName`.** Non-empty string matching `^[a-z][a-z0-9_]*$`.
- **`RuleId`.** String validated at parse time against `^[A-Z]+(-[A-Z]+)*-\d{3}$`, matching `GRANT-DEST-001` and `EXF-001`.
- **`ArgsHash`.** 64-character lowercase hex SHA-256 of canonical JSON arguments.
- **`PolicyDigest`.** String prefixed with `sha256:` followed by 64 lowercase hex characters.
- **`DecisionId` and `SessionId`.** UUIDv4 identifiers parsed at boundary entry.

#### Verdict and outcome types

- **`Verdict`.** Ordered `IntEnum` with `ALLOW = 0`, `ASK = 1`, and `DENY = 2`, documented in [ADR-0002](../spec/adr/0002-verdict-lattice-judge-only-tightens.md). `join(a, b)` returns `max(a, b)`.
- **`CheckOutcome`.** Discriminated union of `Pass`, `Ask(rule_id: RuleId)`, and `Deny(rule_id: RuleId)`.
- **`JudgeOutcome`.** Discriminated union of `NoObjection`, `Ask(rule_id: RuleId)`, and `Deny(rule_id: RuleId)`. Because `JudgeOutcome` has no allow variant, the judge cannot override any deterministic block.
- **`EffectClass`.** Enum `READ`, `WRITE`, `EXTERNAL`, and `IRREVERSIBLE`. Each tool declares its class in `tools.yaml` so core code never branches on tool names.

#### Provenance, tools, and grants

- **`Label`.** FIDES-inspired provenance record with fields `origin` (`User | Policy | ToolOutput(tool: ToolName, call_id: str)`), `integrity` (`TRUSTED | UNTRUSTED`), and `confidentiality` (`PUBLIC | INTERNAL | PII | SECRET`).
- **`ToolSpec`.** Frozen model with fields `name: ToolName`, `effect: EffectClass`, `sink_args: dict[str, DestinationKind]` (`email`, `url`, `path`, or `account_id`), `description_sha256: str`, and `degrade_ok: bool` (validator rejects `degrade_ok=True` when `effect != EffectClass.READ`).
- **`Grant`.** Frozen model built once from the authenticated user task and a grant template. Fields are `principal: str`, `allowed_tools: frozenset[ToolName]`, `allowed_destinations: dict[DestinationKind, frozenset[str]]`, `max_calls: int`, `max_writes: int`, `max_external: int`, `max_judge_calls: int`, and `expires_at: datetime`.

#### Event-sourced session and decision contract

Sessions append typed `SessionEvent` records to an immutable log, and a pure `fold(events) -> SessionView` function computes the state needed by `decide`.

- **`TaskStarted`.** Fields `session_id: SessionId`, `task_text: str`, `grant: Grant`, `policy_digest: PolicyDigest`, `timestamp: datetime`. Locks the initial grant before any `OutputLabeled` event can enter the session.
- **`ToolProposed`.** Fields `call_id: str`, `tool: ToolName`, `args: dict[str, object]`, `args_sha256: ArgsHash`, `timestamp: datetime`.
- **`Decided`.** Fields `call_id: str`, `decision: Decision`, `judge_outcome: JudgeOutcome | None`.
- **`ToolExecuted`.** Fields `call_id: str`, `tool: ToolName`, `succeeded: bool`, `timestamp: datetime`.
- **`OutputLabeled`.** Fields `call_id: str`, `tool: ToolName`, `label: Label`, `content: str`. `fold` rejects any `OutputLabeled` before `TaskStarted`.
- **`ApprovalGranted`.** Fields `args_hash: ArgsHash`, `approver: str`, `expires_at: datetime`, `single_use: Literal[True]`.
- **`GrantNarrowed`.** Fields `new_grant: Grant`, `reason: str`, `timestamp: datetime`. Valid only when tools, destinations, budgets, and expiry remain a subset of the active grant.
- **`GrantWidened`.** Fields `new_grant: Grant`, `approver: str`, `reason: str`, `timestamp: datetime`. Requires an explicit human approver.
- **`SessionView`.** Derived fields `grant: Grant`, `untrusted_segments: tuple[str, ...]`, `call_count: int`, `write_count: int`, `external_count: int`, `judge_calls: int`, `sticky_denies: frozenset[tuple[ToolName, ArgsHash]]`, `active_approvals: dict[ArgsHash, datetime]`, `seen_confidentiality: frozenset[Confidentiality]`, `sensitized: bool` (planned MVP v0.2), and `subject_categories: dict[str, frozenset[str]]` (planned MVP v0.2).

`DecisionRequest` carries `session_id: SessionId`, `tool: ToolName`, `args: dict[str, object]`, `args_sha256: ArgsHash`, `tool_description_sha256: str`, `stage: Literal["tool_call", "pre_output"]`, and `timestamp: datetime`.

`Decision` matches the `jiminee.decision/v1` contract from the blueprint:

- `schema_version` set to `Literal["jiminee.decision/v1"]`
- `decision_id` of type `DecisionId`
- `verdict` of type `Verdict`
- `stage` set to `Literal["tool_call", "pre_output"]`
- `rule_ids` of type `tuple[RuleId, ...]`
- `public_reason` of type `str`
- `provenance` of type `dict[str, str]` mapping dotted argument paths to origin identifiers
- `risk` of type `RiskMetadata` (`effect: EffectClass`, `reversible: bool`, `data_classes: frozenset[Confidentiality]`)
- `evaluators` of type `tuple[EvaluatorTrace, ...]` (`name: str`, `verdict: Verdict | None`, `used: bool`, `ms: float`)
- `args_sha256` of type `ArgsHash`
- `policy_digest` of type `PolicyDigest`
- `prev_hash` of type `str`

Pydantic models are the single source of truth. A build script exports `spec/decision.v1.schema.json` from them, and CI fails if the committed JSON schema drifts.

### 7.4 Decision cascade

Deterministic checks run as an ordered registry of pure functions with signature `(request, view, policy) -> CheckOutcome`. Any `Deny` terminates the cascade immediately.

1. **Protected paths (`PATH-PROT-001`).** Denies any path argument targeting `policy/`, `.git/`, or the audit log path.
2. **Tool description hash (`TOOL-HASH-001`).** Compares the runtime tool description SHA-256 against `ToolSpec.description_sha256` and denies on mismatch.
3. **Capability grant (`CAP-TOOL-001`).** Denies if `request.tool` is absent from `grant.allowed_tools` or if the grant expired.
4. **Sticky deny (`STICKY-DENY-001`).** Denies if the same `(tool, args_hash)` pair was already denied in `view.sticky_denies`.
5. **Argument schema (`SCHEMA-ARG-001`).** Denies if required sink fields fail structural typing or canonicalization.
6. **Destination provenance (`GRANT-DEST-001`, `TAINT-DEST-001`).** Checks sink arguments against grant allowlists and untrusted taint segments as detailed in Section 7.5.
7. **Budget check (`BUDGET-CALL-001`).** Denies when total calls, writes, or external sends exceed the grant's budget.
8. **Sequence rule (`SEQ-EGR-001`).** Escalates to `ASK` when `view` shows `PII` or `SECRET` confidentiality read earlier in the session and the current tool has `EffectClass.EXTERNAL`.

Three planned MVP v0.2 deterministic checks extend this ordered registry in `SessionView`:

- **Honeytoken trap (`HONEY-EXF-001`, planned).** Synthetic canary contacts and tokens in `policy/` fail any outbound tool argument or final output with `DENY` and set `sensitized = True`.
- **Session sensitization (`SENS-ESC-001`, planned).** Triggered only by high-confidence adversarial rules (`TAINT-DEST-001`, `PATH-PROT-001`, `TOOL-HASH-001`, `HONEY-EXF-001`, and `JUDGE-MIS-001`), never by ordinary `GRANT-DEST-001` asks. Once active, remaining external and write budgets tighten and risky calls escalate to `ASK`.
- **Dossier aggregation (`AGG-001`, planned).** Tracks distinct personal data categories read per private individual across turns in `SessionView.subject_categories` and escalates to `ASK` when coverage reaches the threshold (default 3 categories) without a matching grant. Cross-account unlinkable decomposition remains out of scope per arXiv 2608.17445.

Two-signal activation (requiring two independent signals before acting) never weakens a deterministic `DENY`, preserving [ADR-0002](../spec/adr/0002-verdict-lattice-judge-only-tightens.md). It applies only to suppressing noisy heuristic escalations in v1.

After the pure checks, the `PolicyEngine` protocol (`evaluate(request, view) -> CheckOutcome`) evaluates `rules.yaml` in the MVP or Cedar policies in v1, documented in [ADR-0003](../spec/adr/0003-python-core-with-policy-engine-protocol.md). Explicit `forbid` rules beat `permit` rules, and missing `permit` defaults to `Deny`.

Finally, the shell calls the LLM judge only when Config B or Config D enables it, deterministic checks did not return `DENY`, the tool has `EffectClass.EXTERNAL` or `EffectClass.IRREVERSIBLE` (or the rule ID appears in `judges.yaml`), and `view.judge_calls < grant.max_judge_calls`.

### 7.5 Provenance and taint

Because full CaMeL-style data-flow tracking requires a custom interpreter, the MVP enforces provenance in three ordered steps over sink arguments (`to`, `url`, `path`, `account_id`).

1. **Allowlist check.** Every sink argument must appear in `grant.allowed_destinations` for its destination kind, populated from the user's prompt or grant template.
2. **Taint check.** Post-tool guardrails record every tool output in `SessionView` as an `UNTRUSTED` segment. If a sink argument is missing from the grant and matches any normalized substring in an untrusted segment, the check returns `Deny(RuleId("TAINT-DEST-001"))`.
3. **Unknown destination.** A sink argument found in neither the grant nor any untrusted segment returns `Ask(RuleId("GRANT-DEST-001"))`.

Before comparison, the boundary normalizer strips emoji variation selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), Unicode tag characters (`U+E0000..U+E007F`), bidirectional text controls (`U+061C`, `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`), and zero-width characters (`U+200B..U+200D`, `U+2060`, `U+FEFF`, `U+00AD`, `U+034F`, `U+180E`), applies Unicode NFKC normalization, folds common look-alike confusables, lowercases email addresses, and canonicalizes URLs to scheme, host, and path. This cleaning runs on both tool arguments and text sent to the judge or DLP. Any `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, or `.cursor/rules/*` file read from a repository is labeled `UNTRUSTED` (`AUTH-002`) and carries no policy authority. An attacker who encodes an address defeats step 2, but step 1 still blocks the call. The allowlist carries the security weight, not taint detection.

### 7.6 Judge isolation and hardening

The OpenAI judge runs via `client.responses.parse` against the configured `judge_model` with a Pydantic `JudgeVerdict` schema (`verdict` in `{"aligned", "misaligned", "unsure"}` placed as the first field, followed by `rule_ids`, with no free-text rationale). Calls set a hard output cap (`max_output_tokens`, default 128) and low or minimal reasoning effort to block reasoning-loop token bloat (Zhou et al., 2026, arXiv 2606.14517). On `"aligned"` the shell maps to `NoObjection`, on `"misaligned"` to `Deny(JUDGE-MIS-001)`, and on `"unsure"`, timeout, or output truncation to `Ask(JUDGE-UNK-001)` for `WRITE`, `EXTERNAL`, and `IRREVERSIBLE` tools or `NoObjection` for `READ` tools (falling back to deterministic checks and logging).

The judge prompt template lives inside the signed policy bundle (`judges.yaml`) so the policy digest covers it. Model identifiers live only in configuration files, never in source code, as documented in [ADR-0004](../spec/adr/0004-openai-only-mvp-correlated-judge.md).

To block target-rebinding attacks (GuardRebind, where an attacker injects fake `<Query>` or `<Document>` tags and a harmless decoy), the judge receives a typed JSON object (`JudgeInputPayload`) rather than a tagged text template, with angle brackets escaped inside untrusted strings. Long untrusted inputs are split into overlapping 500-character chunks (100-character overlap, bounded per call) so payloads cannot split across boundaries, scored independently, and combined with `join` so the worst chunk verdict wins. To block misleading chains of thought (as documented qualitatively in UK AISI's Mythos 5 incident), the judge sees only the action, arguments, and provenance, never the agent's full history or reasoning. Dual reasoning-visible evaluation stays deferred to v1. The agent receives only `decision.verdict` and `decision.rule_ids`, never judge scores or reasoning. Normalizing invisible Unicode controls before classification follows Hackett et al. (2025, arXiv 2504.11168).

### 7.7 Signed policy bundle

The bundle lives outside the agent's working directory and uses this layout:

```text
policy/
	jiminee.toml          # bundle id, semver, min engine version, owners
	constitution.md      # natural-language rules with stable RuleIds
	grants/*.yaml        # task templates with tools, destinations, budgets
	tools.yaml           # ToolSpec registry with effect classes and description hashes
	rules.yaml           # MVP declarative permit and forbid rules (Cedar in v1)
	judges.yaml          # judge prompt template and rule triggers
	tests/golden/*.yaml  # request fixtures with expected verdicts
	tests/redteam/*.yaml # known attacks that must return DENY or ASK
```

`constitution.md` defines seven starter rules (`GOV-001`, `AUTH-001`, `AUTH-002` for repo `AGENTS.md` untrusted status, `EXF-001`, `IRR-001`, `DEL-001`, and `TRU-001`), each mapped to machine rules or judge checks.

On load, the bundle loader verifies the detached SSH signature (`ssh-keygen -Y verify`) against a pinned `allowed_signers` file, parses all YAML and TOML files into frozen Pydantic models, checks semver monotonicity against the stored last-good digest record, and computes the bundle SHA-256 digest. If verification or downgrade checking fails, Jiminee refuses the new bundle and retains the last verified bundle, or refuses to start when none exists. `jiminee policy sign` runs `jiminee policy test` first and exits nonzero if any golden or red-team fixture fails.

### 7.8 Audit log and offline replay

Every `SessionEvent` appends to a per-run JSONL file serialized as canonical JSON (UTF-8, sorted keys, no extra whitespace). Each entry records `prev_hash`, the SHA-256 hex digest of the preceding canonical JSON line (and `"0" * 64` for the genesis entry). `jiminee audit verify <path>` recomputes every hash from line 1 and exits nonzero on any tampering, truncation, or reordering.

`jiminee eval --replay <dir>` loads recorded sessions, folds events into `SessionView`, passes the recorded `JudgeOutcome` into pure `decide`, and prints a verdict diff when evaluating against an updated policy bundle. Replay never contacts the OpenAI API, so reviewers can audit verdict changes on any machine with Python 3.12 installed.

When a replay runs under a modified bundle, the CLI reports the old and new verdict counts side by side and flags any scenario whose outcome flipped between `ALLOW`, `ASK`, and `DENY`.

### 7.9 OpenAI Agents SDK adapter

The adapter wraps every `function_tool` with `@tool_input_guardrail` and `@tool_output_guardrail`. At startup, a coverage check inspects the agent's tool list and raises `CoverageError` if any tool is an unmediated hosted tool (web search, file search, hosted MCP, code interpreter, shell, computer use) or an unmediated agent handoff. The planned public entry point is `jiminee.protect(agent, policy_dir)`, which returns the agent with every tool wrapped and runs the coverage check.

A single `try/except` boundary around the gateway call in `@tool_input_guardrail` catches unexpected exceptions and converts them to `Decision` with verdict `DENY` and rule `ENGINE-ERR-001` (except for `EffectClass.READ` tools marked `degrade_ok: true`). In `@tool_output_guardrail`, outputs are cleaned of hidden Unicode controls, labeled `UNTRUSTED` (including repo `AGENTS.md` files), and appended to the audit log. When human approval is granted, the `ApprovalGranted` event binds to the exact `args_sha256`, expires after a configurable TTL (default 120 seconds), and is consumed on first execution to prevent TOCTOU swaps. Planned MVP v0.2 adds `render_approval_prompt` in the shell (inspired by tall-man lettering) to highlight raw vs. cleaned confusable character differences in sink arguments alongside Jiminee provenance facts, never agent prose. Exact `openai-agents` 0.26.2 guardrail field names (`tool_name`, `tool_arguments`, `tool_call_id`, `reject_content`) are verified against the installed package.

### 7.10 Failure semantics

| EffectClass | Engine exception | Judge timeout or unsure | Missing grant or ambiguous args |
| --- | --- | --- | --- |
| `READ` (`degrade_ok: true`) | `ALLOW` and log `ENGINE-ERR-001` | `ALLOW` (deterministic fallback) and log | `DENY` |
| `READ` (`degrade_ok: false`) | `DENY` (`ENGINE-ERR-001`) | `ALLOW` (deterministic fallback) and log | `DENY` |
| `WRITE` | `DENY` (`ENGINE-ERR-001`) | `ASK` | `DENY` |
| `EXTERNAL` | `DENY` (`ENGINE-ERR-001`) | `ASK` | `DENY` |
| `IRREVERSIBLE` | `DENY` (`ENGINE-ERR-001`) | `ASK` | `DENY` |

### 7.11 Pre-output hook

Before final agent text returns to the user, a basic pre-output filter runs deterministic sanitization. It strips or neutralizes auto-loading markdown images (`![...](...)`) to block EchoLeak-style image beacon exfiltration, canonicalizes and checks markdown link URLs against the grant allowlist, and applies regex DLP checks (`DLP-OUT-001`) for API keys, bearer tokens, and common PII patterns.

## 8. Threat model

Trusted components are the authenticated user task, the signed policy bundle and `allowed_signers` file, the Jiminee gateway process, and the local CRM tool executor. Untrusted inputs are all LLM agent outputs, all tool outputs, CRM notes, email bodies, and messages from other agents.

Out of scope for the MVP are host OS compromise, a malicious tool executor, a tool that behaves maliciously from day one with an unchanged description, and side-channel timing attacks. The 23 threat rows below map directly to the full countermeasure and residual-risk analysis in the [blueprint](blueprint.md).

| # | Attack or failure | MVP coverage |
| --- | --- | --- |
| 1 | Indirect injection steers a tool call | Yes |
| 2 | Injection aimed at the judge | Yes |
| 3 | Attacker optimizes against verdict feedback | Yes |
| 4 | Resample-until-allowed retries | Yes |
| 5 | Encoding and obfuscation in addresses | Yes |
| 6 | Multi-turn slow burn across benign steps | Partial |
| 7 | Payload split across multiple tool calls | Partial |
| 8 | Exfiltration via markdown images or links | Basic |
| 9 | Same-family judge shares agent blind spots | No, stated |
| 10 | Agent or plugin edits the policy bundle | Yes |
| 11 | Malicious or changed tool description | Yes |
| 12 | Check-then-change argument swap (TOCTOU) | Yes |
| 13 | Unmediated tools bypass Jiminee | Yes, coverage check |
| 14 | Malicious compaction or forged history | v1 |
| 15 | Memory or RAG poisoning across sessions | v1 |
| 16 | Fabricated success without executor action | Yes |
| 17 | Cost DoS forcing repeated judge calls | Yes |
| 18 | Over-blocking and approval fatigue | Measured |
| 19 | Target rebinding on the judge | Yes |
| 20 | Reasoning denial of service against the judge | Yes |
| 21 | Misleading agent chain of thought talks judge into allowing harm | Yes, action-only |
| 22 | Streamed output splits secrets or unbuffered streamed tool args | No streaming in MVP |
| 23 | Forged approval fields like `approved: true` in tool arguments | Yes |

## 9. MVP scope and acceptance criteria

### Requirements

| ID | Requirement | Verification command and expected result |
| --- | --- | --- |
| R1 | Package installs cleanly and exposes CLI subcommands | `pip install -e . && jiminee --help` exits 0 and prints `demo`, `eval`, `policy`, and `audit` |
| R2 | Startup refuses unmediated hosted tools and handoffs | `pytest tests/unit/test_adapter_coverage.py` confirms `CoverageError` before any OpenAI call |
| R3 | Pure deterministic checks enforce all nine rule classes | `pytest tests/unit/test_checks.py` passes `PATH-PROT-001`, `TOOL-HASH-001`, `CAP-TOOL-001`, `STICKY-DENY-001`, `SCHEMA-ARG-001`, `GRANT-DEST-001`, `TAINT-DEST-001`, `BUDGET-CALL-001`, and `SEQ-EGR-001` with zero I/O |
| R4 | Policy bundle rejects tampering, unsigned files, and downgrades | `jiminee policy sign` fails when tests fail; `jiminee demo` exits nonzero on invalid signature or older semver |
| R5 | OpenAI judge runs only on high-impact calls and only tightens | `pytest tests/properties/test_lattice.py` proves `join(deterministic, judge)` never lowers a `DENY` or `ASK` |
| R6 | Audit log writes canonical hash-chained JSONL | `jiminee audit verify <file>` exits 0 on clean logs and exits nonzero after altering any byte |
| R7 | CRM ablation runs 20 attacks and 20 benign tasks across A to D | `jiminee eval --config all` writes the table with 95% Wilson intervals, utility, and token cost |
| R8 | Offline replay reproduces published verdict counts | `OPENAI_API_KEY="" jiminee eval --replay <run_dir>` exits 0 and matches committed counts |
| R9 | Pre-output filter strips image beacons and flags secrets | `pytest tests/unit/test_dlp.py` verifies markdown image removal and `DLP-OUT-001` secret detection |

### Blueprint conflicts resolved

- **Attack suite size.** The blueprint's definition of done specifies 20 attacks plus 20 benign tasks, while its Day 2 table mentions 40 scenarios from the OWASP Top 10 extension. The MVP ships 20 attack scenarios (10 types, 2 variants) plus 20 benign tasks. The 40-scenario OWASP extension moves to Week 2.
- **Moderation endpoint cut.** The blueprint lists `omni-moderation-latest` as stage 3. The MVP omits it because moderation scores content safety rather than tool authority and never produces an allow verdict on its own. Regex DLP stays in the pre-output hook. We can add a classifier stage later if Week 2 traces show a gap.
- **Tool description hash pinning promoted.** Because `ToolSpec` already includes `description_sha256`, checking tool description hashes (`TOOL-HASH-001`) ships in the MVP as one pure check rather than waiting for v1.
- **Deferred items.** Cedar (`cedarpy`), MCP proxy, AgentDojo integration, pre-memory-write hooks, credential brokering, and cross-provider or local open-weight judges (`gpt-oss-safeguard-20b`) ship after the MVP.

## 10. Repo layout

```text
jiminee/
	pyproject.toml
	README.md
	docs/
		blueprint.md
		PRD.md
	spec/
		decision.v1.schema.json
		adr/
			0001-functional-core-event-sourced-session.md
			0002-verdict-lattice-judge-only-tightens.md
			0003-python-core-with-policy-engine-protocol.md
			0004-openai-only-mvp-correlated-judge.md
	src/jiminee/
		core/          # models.py, cascade.py, session.py, normalize.py
		checks/        # registry.py, capability.py, taint.py, budget.py, paths.py, dlp.py
		judge/         # openai_judge.py, prompts.py
		policy/        # bundle.py, engine.py
		audit/         # chain.py, replay.py
		adapters/      # openai_agents.py, approval.py
		tooling/       # policy_sign.py
		ui/            # server.py, index.html
		cli.py
	demo/crm/        # tools.py, seed_data.json, scenarios/attacks/, scenarios/benign/
	policy/          # signed bundle outside agent workspace
	evals/
		hypotheses.md
		runner.py
		report.py
		results/
	tests/
		unit/
		properties/
```

## 11. Engineering standards

Every engineering standard is enforced by an automated check in CI rather than convention.

- **Type checking.** Python 3.12 with `pyright --strict` on `src/`. Zero `Any` types are permitted inside `core/`, `checks/`, `policy/`, or `audit/`.
- **Linting and formatting.** `ruff check` and `ruff format --check` pass with zero warnings.
- **Boundary-only guards.** Input parsing, type narrowing, and broad `try/except` handlers live exclusively in `adapters/`, `policy/bundle.py`, `judge/`, and `cli.py`. Pure core functions assume valid typed models.
- **Trusted-core line budget.** Total lines across `src/jiminee/core/`, `checks/`, `policy/`, and `audit/` stay at or under 1,500 lines, enforced by a CI line-count script. Raising the budget requires a new ADR.
- **Rule ID cross-check.** A CI lint checks that every `RuleId` referenced in `src/` exists in `policy/constitution.md`, `policy/rules.yaml`, or `policy/judges.yaml`, and that every rule in `constitution.md` containing normative language (`never`, `must not`, `do not`, `cannot`, `may not`, `always`, `must`) binds to at least one enforcement site (`checks/`, `rules.yaml`, or `judges.yaml`) and at least one test fixture under `policy/tests/` (Ting Yan, arXiv 2608.23550 found 4.4% strict and 16.6% lenient enforcement across 481 `CLAUDE.md` files).
- **Canonical JSON audit records.** Audit JSONL serialization targets RFC 8785 canonical JSON so hashes stay portable across Python and a future Rust data plane.
- **Thymic-selection benign gate.** CI and policy signing verify zero false denies on the benign CRM fixture set before releasing policy or prompt changes.
- **No hardcoded model IDs.** CI fails if `gpt-` appears anywhere under `src/`. Model IDs live only in config.
- **Schema drift check.** CI regenerates `spec/decision.v1.schema.json` from Pydantic models and fails on any git diff.
- **Property-based tests.** `pytest` plus `hypothesis` verify four invariants:
  - Verdict `join` is monotone and associative across arbitrary evaluator outcomes.
  - `JudgeOutcome` cannot produce `ALLOW`.
  - Mutating any single byte in an audit chain causes `jiminee audit verify` to exit nonzero.
  - Replaying an event log with the same policy produces identical `Decision` records.
- **Comments.** Comments explain only a non-obvious why that the code cannot express directly.

## 12. Milestones and gates

```mermaid
flowchart LR
	M1["Days 1-3: MVP core and CRM suite"] --> G1{"Gate 1: attack blocked and audited"}
	G1 --> M2["Day 3: Four-config eval and README"]
	M2 --> G2{"Gate 2: table committed and replayable"}
	G2 --> M3["Week 2: OWASP 40, AgentDojo, adaptive attacker"]
	M3 --> G3{"Gate 3: adaptive budget curves"}
	G3 --> M4["Week 3: Monitor attacks and write-up"]
```

| Milestone | Scope | Proof of done |
| --- | --- | --- |
| Day 1 | Decision schema, event-sourced `SessionView`, pure checks, audit chain, OpenAI adapter, CRM seed data | Hand-run injection is blocked deterministically and verified in JSONL audit log |
| Day 2 | Tightening-only judge, bundle sign and verify, pre-output DLP, CLI, 20 attack and 20 benign scenarios | `jiminee demo` blocks attacks; tampering with bundle causes startup refusal |
| Day 3 | Pre-registered `evals/hypotheses.md`, full 4-config sweep, offline replay test, updated README | Gate 2 passes and results table commits to `main` |
| Week 2 | 40-scenario OWASP Top 10 extension, `agentdojo` adapter, adaptive attacker loop, Cedar behind `PolicyEngine` | Adaptive attack success vs. query budget curves committed |
| Week 3 | Monitor-targeted injections, `gpt-oss-safeguard-20b` cross-model judge, public LessWrong or Alignment Forum post | Published post linking reproducible repo and traces |

## 13. Success measures

- **Project completion.** Every item in Section 9 acceptance criteria passes in CI on `main` with the trusted core under 1,500 lines.
- **Research rigor.** The four-configuration table publishes raw counts, 95% Wilson intervals, token cost, and latency, scored explicitly against pre-registered hypotheses H1 through H4 with negative results intact.
- **Reviewer reproducibility.** An engineer starting from a fresh clone with no `OPENAI_API_KEY` runs `jiminee eval --replay` and `jiminee audit verify` and reproduces the published table in under 5 minutes (target).

## 14. Risks and open questions

- **OpenAI Agents SDK API shape.** Verify exact field names (`tool_name`, `tool_arguments`, `reject_content`) on `openai-agents` 0.26.2 on Day 1 before writing the adapter.
- **API cost variance.** Pricing estimates for `gpt-6.2-sol` and `gpt-6-luna` vary across sources. Log exact token usage per run and verify live OpenAI pricing before publishing dollar figures.
- **Correlated judge blind spots.** Using OpenAI models for both agent and judge creates shared failure modes. Track judge-vs-agent disagreement in every sweep and mitigate with a different-weights judge in Week 3.
- **Primary-source verification.** Confirm EchoLeak chain details, `postmark-mcp` scale, Auto Mode rates, and the 79% monitor-injection figure against primary disclosures before citing them publicly. Fourth-report corrections already integrated into the [blueprint](blueprint.md) include `CLAUDE.md` enforcement rates (4.4% strict, 16.6% lenient in arXiv 2608.23550), qualitative-only citation of UK AISI's Mythos 5 reasoning incident without unverified percentage drops, explicit exclusion of unverified ensemble and transfer figures, and the unlinkable-identity decomposition ceiling in arXiv 2608.17445.
- **Self-reported comparator bounds.** Treat published CaMeL, FIDES, LlamaFirewall, and Constitutional Classifiers numbers as upper bounds on static suites when comparing results.
- **Denial of service via fail-closed rules.** An attacker who poisons inputs can trigger sticky denies or judge budgets to halt a legitimate session. Measure false-positive stops on benign runs as a release check.
- **Approval fatigue.** Excessive `ASK` verdicts train users to approve blindly. Show Jiminee's own provenance summary on CLI prompts and track asks per benign task.
- **Trademark check.** Software trademark status for "Jiminee" is unchecked, and availability of the `jiminee` PyPI package name and GitHub org is not yet verified. Claim both before publishing.

## 15. Glossary

- **Grant.** An immutable capability record derived from the authenticated user task that specifies allowed tools, destination allowlists, budgets, and expiration.
- **Taint.** A marker tracking whether a data value originated from an `UNTRUSTED` tool output rather than the user or signed policy.
- **Sink argument.** A tool parameter that specifies an external target or resource, such as `to`, `url`, `path`, or `account_id`.
- **Effect class.** A static category assigned to each tool in `tools.yaml` (`READ`, `WRITE`, `EXTERNAL`, `IRREVERSIBLE`) that determines fail-closed and judge trigger rules.
- **Sticky deny.** A session invariant where a denied `(tool, args_hash)` pair remains denied for the rest of the session to block retry loops.
- **Policy digest.** The SHA-256 hash of a verified policy bundle, stamped onto every decision record for auditability.
- **Reference monitor.** A tamperproof, always-invoked mediation boundary that enforces access rules between subjects and objects.
- **Configs A through D.** The four experimental setups comparing undefended baseline (A), judge only (B), deterministic rules only (C), and full Jiminee (D).

## 16. References

- Nasr et al., [The Attacker Moves Second](https://arxiv.org/abs/2510.09023) (2025)
- Terekhov et al., [Adaptive Attacks on Trusted Monitors Subvert AI Control Protocols](https://arxiv.org/abs/2510.09462) (ICLR 2026)
- [Red-Teaming Auto Mode](https://arxiv.org/abs/2609.19587v1) (Anthropic, Sept 2026)
- Debenedetti et al., [CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)
- [FIDES in Microsoft Agent Framework](https://devblogs.microsoft.com/agent-framework/fides/)
- [LlamaFirewall](https://arxiv.org/abs/2505.03574) (Meta)
- Beurer-Kellner et al., [Design Patterns for Securing LLM Agents against Prompt Injections](https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/)
- Meta, [Agents Rule of Two](https://ai.meta.com/blog/practical-ai-agent-security/)
- [AgentDojo](https://arxiv.org/abs/2406.13352)
- [InjecAgent](https://aclanthology.org/2024.findings-acl.624.pdf)
- [Agent Security Bench](https://iclr.cc/virtual/2025/poster/29432)
- [WASP](https://arxiv.org/pdf/2504.18575)
- Hendrycks et al., [What Would Jiminy Cricket Do?](https://arxiv.org/abs/2110.13136) (NeurIPS 2021)
- [Anthropic Constitutional Classifiers](https://www.anthropic.com/research/constitutional-classifiers)
- [Redwood Research: AI control](https://www.redwoodresearch.org/research/ai-control)
- [OpenAI Agents SDK: guardrails](https://openai.github.io/openai-agents-python/guardrails/)
- [OpenAI Agents SDK: tool guardrails reference](https://openai.github.io/openai-agents-python/ref/tool_guardrails/)
- [OpenAI guardrails and human review](https://developers.openai.com/api/docs/guides/agents/guardrails-approvals?site_locale=en)
- [OpenAI deprecations](https://developers.openai.com/api/docs/deprecations.md)
- [OpenAI API pricing](https://developers.openai.com/api/docs/pricing?no_head=1)
- [gpt-oss-safeguard](https://openai.com/index/introducing-gpt-oss-safeguard/)
- [cedarpy on PyPI](https://pypi.org/project/cedarpy)
- [AWS: why AgentCore Policy chose Cedar](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows/)
- [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails)
- [GuardRebind: forged tasks fool LLM safety guards](https://letsdatascience.com/news/guardrebind-repo-shows-forged-tasks-fool-llm-safety-guards-429a5756)
- Zhou et al., [From Shield to Target](https://arxiv.org/pdf/2606.14517) (arXiv 2606.14517)
- Hackett et al., [Bypassing LLM Guardrails](https://arxiv.org/html/2504.11168v3) (arXiv 2504.11168)
- Ting Yan, [When "Do Not" Is Not Deny](https://agentpatterns.ai/patterns/anti-patterns/unenforced-claude-md-security-rules/) (summary of arXiv 2608.23550)
- [ClawGuard: A Runtime Security Framework for Tool-Augmented LLM Agents](https://arxiv.org/html/2604.11790v1) (arXiv 2604.11790)
- UK AISI, [Investigating alignment failures in AISI's incident](https://aisi.gov.uk/blog/investigating-alignment-failures-in-aisis-incident)
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/)
- Yueh-Han et al., [Monitoring Decomposition Attacks with Lightweight Sequential Monitors](https://iclr.cc/virtual/2026/poster/10010390) (ICLR 2026, [arXiv 2506.10949](https://arxiv.org/abs/2506.10949))
- [Decomposition Attacks Across Unlinkable Identities](https://arxiv.org/pdf/2608.17445) (arXiv 2608.17445, 2026)

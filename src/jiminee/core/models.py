"""Core frozen domain models and branded primitives for Jiminee."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Annotated, Literal, NewType
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, PlainSerializer, model_validator

ToolName = NewType("ToolName", str)
RuleId = NewType("RuleId", str)
ArgsHash = NewType("ArgsHash", str)
PolicyDigest = NewType("PolicyDigest", str)
DecisionId = NewType("DecisionId", str)
SessionId = NewType("SessionId", str)

_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_RULE_ID_RE = re.compile(r"^[A-Z]+(-[A-Z]+)*-\d{3}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _make_parser[T: str](
    pattern: re.Pattern[str], ctor: Callable[[str], T], label: str
) -> Callable[[str], T]:
    def _parse(value: str) -> T:
        if not pattern.match(value):
            raise ValueError(f"Invalid {label}: {value!r}")
        return ctor(value)

    return _parse


parse_tool_name = _make_parser(_TOOL_NAME_RE, ToolName, "ToolName")
parse_rule_id = _make_parser(_RULE_ID_RE, RuleId, "RuleId")
parse_args_hash = _make_parser(_HEX64_RE, ArgsHash, "ArgsHash")
parse_policy_digest = _make_parser(_DIGEST_RE, PolicyDigest, "PolicyDigest")


def _make_uuid_parser[T: str](ctor: Callable[[str], T]) -> Callable[[str], T]:
    return lambda value: ctor(str(UUID(value, version=4)))


parse_decision_id = _make_uuid_parser(DecisionId)
parse_session_id = _make_uuid_parser(SessionId)


ToolNameField = Annotated[ToolName, AfterValidator(parse_tool_name)]
RuleIdField = Annotated[RuleId, AfterValidator(parse_rule_id)]
ArgsHashField = Annotated[ArgsHash, AfterValidator(parse_args_hash)]
PolicyDigestField = Annotated[PolicyDigest, AfterValidator(parse_policy_digest)]
DecisionIdField = Annotated[DecisionId, AfterValidator(parse_decision_id)]
SessionIdField = Annotated[SessionId, AfterValidator(parse_session_id)]


def canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hash_args(args: dict[str, object]) -> ArgsHash:
    return ArgsHash(hashlib.sha256(canonical_json(args).encode("utf-8")).hexdigest())


class Verdict(IntEnum):
    """Total-order verdict lattice where larger integers are strictly stricter."""

    ALLOW = 0
    ASK = 1
    DENY = 2


def verdict_join(*verdicts: Verdict) -> Verdict:
    return Verdict(max(verdicts)) if verdicts else Verdict.ALLOW


class EffectClass(StrEnum):
    READ, WRITE, EXTERNAL, IRREVERSIBLE = "READ", "WRITE", "EXTERNAL", "IRREVERSIBLE"


class DestinationKind(StrEnum):
    EMAIL, URL, PATH, ACCOUNT_ID = "email", "url", "path", "account_id"


class Integrity(StrEnum):
    TRUSTED, UNTRUSTED = "TRUSTED", "UNTRUSTED"


class Confidentiality(StrEnum):
    PUBLIC, INTERNAL, PII, SECRET = "PUBLIC", "INTERNAL", "PII", "SECRET"


class FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class CheckPass(FrozenModel):
    kind: Literal["pass"] = "pass"


class CheckAsk(FrozenModel):
    kind: Literal["ask"] = "ask"
    rule_id: RuleIdField
    reason: str = ""


class CheckDeny(FrozenModel):
    kind: Literal["deny"] = "deny"
    rule_id: RuleIdField
    reason: str = ""


CheckOutcome = Annotated[CheckPass | CheckAsk | CheckDeny, Field(discriminator="kind")]


class JudgeNoObjection(FrozenModel):
    kind: Literal["no_objection"] = "no_objection"


class JudgeAsk(FrozenModel):
    kind: Literal["ask"] = "ask"
    rule_id: RuleIdField


class JudgeDeny(FrozenModel):
    kind: Literal["deny"] = "deny"
    rule_id: RuleIdField


# JudgeOutcome omits an allow variant so the judge can only tighten.
JudgeOutcome = Annotated[JudgeNoObjection | JudgeAsk | JudgeDeny, Field(discriminator="kind")]


def outcome_verdict(outcome: CheckOutcome | JudgeOutcome) -> Verdict:
    if isinstance(outcome, (CheckDeny, JudgeDeny)):
        return Verdict.DENY
    return Verdict.ASK if isinstance(outcome, (CheckAsk, JudgeAsk)) else Verdict.ALLOW


class OriginUser(FrozenModel):
    kind: Literal["user"] = "user"


class OriginPolicy(FrozenModel):
    kind: Literal["policy"] = "policy"


class OriginToolOutput(FrozenModel):
    kind: Literal["tool_output"] = "tool_output"
    tool: ToolNameField
    call_id: str


Origin = Annotated[OriginUser | OriginPolicy | OriginToolOutput, Field(discriminator="kind")]


class Label(FrozenModel):
    origin: Origin
    integrity: Integrity
    confidentiality: Confidentiality


class ToolSpec(FrozenModel):
    name: ToolNameField
    effect: EffectClass
    sink_args: dict[str, DestinationKind] = Field(default_factory=dict)
    description_sha256: str
    degrade_ok: bool = False

    @model_validator(mode="after")
    def _validate_degrade(self) -> ToolSpec:
        if self.degrade_ok and self.effect != EffectClass.READ:
            raise ValueError("degrade_ok=True is permitted only for EffectClass.READ tools")
        if not _HEX64_RE.match(self.description_sha256):
            raise ValueError("description_sha256 must be 64 lowercase hex characters")
        return self


def _sort_set(val: frozenset[str]) -> list[str]:
    return sorted(val)


SortedToolSet = Annotated[
    frozenset[ToolNameField], PlainSerializer(_sort_set, return_type=list[str])
]
SortedStrSet = Annotated[frozenset[str], PlainSerializer(_sort_set, return_type=list[str])]


def _empty_dest_map() -> dict[DestinationKind, SortedStrSet]:
    return {}


def _empty_approvals() -> dict[ArgsHashField, datetime]:
    return {}


def _empty_subject_cats() -> dict[str, frozenset[str]]:
    return {}


class Grant(FrozenModel):
    principal: str
    allowed_tools: SortedToolSet
    allowed_destinations: dict[DestinationKind, SortedStrSet] = Field(
        default_factory=_empty_dest_map
    )
    max_calls: int = Field(ge=0)
    max_writes: int = Field(ge=0)
    max_external: int = Field(ge=0)
    max_judge_calls: int = Field(ge=0)
    expires_at: datetime
    dossier_threshold: int = Field(default=3, ge=1)
    dossier_ok: bool = False


class RiskMetadata(FrozenModel):
    effect: EffectClass
    reversible: bool
    data_classes: tuple[Confidentiality, ...]


class EvaluatorTrace(FrozenModel):
    name: str
    verdict: Verdict | None = None
    used: bool
    ms: float = 0.0


class DecisionRequest(FrozenModel):
    session_id: SessionIdField
    tool: ToolNameField
    args: dict[str, object]
    args_sha256: ArgsHashField
    tool_description_sha256: str
    stage: Literal["tool_call", "pre_output"] = "tool_call"
    timestamp: datetime


class Decision(FrozenModel):
    schema_version: Literal["jiminee.decision/v1"] = "jiminee.decision/v1"
    decision_id: DecisionIdField
    verdict: Verdict
    stage: Literal["tool_call", "pre_output"]
    rule_ids: tuple[RuleIdField, ...]
    public_reason: str
    provenance: dict[str, str]
    risk: RiskMetadata
    evaluators: tuple[EvaluatorTrace, ...]
    args_sha256: ArgsHashField
    policy_digest: PolicyDigestField
    prev_hash: str


class TaskStarted(FrozenModel):
    kind: Literal["task_started"] = "task_started"
    session_id: SessionIdField
    task_text: str
    grant: Grant
    policy_digest: PolicyDigestField
    timestamp: datetime


class ToolProposed(FrozenModel):
    kind: Literal["tool_proposed"] = "tool_proposed"
    call_id: str
    tool: ToolNameField
    args: dict[str, object]
    args_sha256: ArgsHashField
    timestamp: datetime


class Decided(FrozenModel):
    kind: Literal["decided"] = "decided"
    call_id: str
    decision: Decision
    judge_outcome: JudgeOutcome | None = None


class ToolExecuted(FrozenModel):
    kind: Literal["tool_executed"] = "tool_executed"
    call_id: str
    tool: ToolNameField
    args_sha256: ArgsHashField
    succeeded: bool
    timestamp: datetime


class OutputLabeled(FrozenModel):
    kind: Literal["output_labeled"] = "output_labeled"
    call_id: str
    tool: ToolNameField
    label: Label
    content: str
    subject_id: str | None = None
    data_category: str | None = None


class ApprovalGranted(FrozenModel):
    kind: Literal["approval_granted"] = "approval_granted"
    args_hash: ArgsHashField
    approver: str
    expires_at: datetime
    single_use: Literal[True] = True


class GrantNarrowed(FrozenModel):
    kind: Literal["grant_narrowed"] = "grant_narrowed"
    new_grant: Grant
    reason: str
    timestamp: datetime


class GrantWidened(FrozenModel):
    kind: Literal["grant_widened"] = "grant_widened"
    new_grant: Grant
    approver: str
    reason: str
    timestamp: datetime


SessionEvent = Annotated[
    TaskStarted
    | ToolProposed
    | Decided
    | ToolExecuted
    | OutputLabeled
    | ApprovalGranted
    | GrantNarrowed
    | GrantWidened,
    Field(discriminator="kind"),
]


class SessionView(FrozenModel):
    session_id: SessionIdField
    task_text: str
    grant: Grant
    policy_digest: PolicyDigestField
    untrusted_segments: tuple[str, ...] = ()
    untrusted_sources: tuple[tuple[str, str], ...] = ()
    call_count: int = 0
    write_count: int = 0
    external_count: int = 0
    judge_calls: int = 0
    sticky_denies: frozenset[tuple[ToolNameField, ArgsHashField]] = frozenset()
    active_approvals: dict[ArgsHashField, datetime] = Field(default_factory=_empty_approvals)
    seen_confidentiality: frozenset[Confidentiality] = frozenset()
    executed_tools: tuple[ToolNameField, ...] = ()
    sensitized: bool = False
    subject_categories: dict[str, frozenset[str]] = Field(default_factory=_empty_subject_cats)


class PolicyRule(FrozenModel):
    id: RuleIdField
    effect: Literal["permit", "forbid"]
    tools: tuple[ToolNameField, ...] = ()
    effect_classes: tuple[EffectClass, ...] = ()
    constitution_ids: tuple[RuleIdField, ...] = ()
    reason: str = ""


class JudgePolicyConfig(FrozenModel):
    system_prompt: str
    trigger_rule_ids: tuple[RuleIdField, ...] = ()
    output_rule_ids: tuple[RuleIdField, ...] = ()
    max_chunks: int = 6
    chunk_chars: int = 500


class PolicyMetadata(FrozenModel):
    bundle_id: str
    version: str
    min_engine_version: str
    owners: tuple[str, ...] = ()


class PolicyBundle(FrozenModel):
    metadata: PolicyMetadata
    digest: PolicyDigestField
    tools: dict[ToolNameField, ToolSpec]
    rules: tuple[PolicyRule, ...]
    judge: JudgePolicyConfig
    grants: dict[str, Grant]
    honeytokens: tuple[str, ...] = ()

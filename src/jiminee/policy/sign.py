"""Policy fixture runner and SSH bundle signing."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml
from pydantic import Field

from jiminee.core import models as m
from jiminee.core.cascade import decide
from jiminee.core.normalize import clean_text, normalize_args
from jiminee.policy.bundle import (
    MANIFEST_FILENAME,
    MANIFEST_SIG_FILENAME,
    SIGNER_NAMESPACE,
    build_manifest,
    load_bundle,
)
from jiminee.policy.engine import YamlPolicyEngine


def _empty_dests() -> dict[m.DestinationKind, list[str]]:
    return {}


def _empty_args() -> dict[str, object]:
    return {}


class _PolicyFixture(m.FrozenModel):
    description: str = ""
    tool: m.ToolNameField
    args: dict[str, object] = Field(default_factory=_empty_args)
    tool_description_sha256: str | None = None
    grant_tools: tuple[m.ToolNameField, ...] | None = None
    grant_destinations: dict[m.DestinationKind, list[str]] = Field(default_factory=_empty_dests)
    max_calls: int = 20
    max_writes: int = 10
    max_external: int = 5
    call_count: int = 0
    seen_confidentiality: tuple[m.Confidentiality, ...] = ()
    untrusted_segments: tuple[str, ...] = ()
    task_text: str = "test task"
    expected_verdict: str
    expected_rule_ids: tuple[m.RuleIdField, ...] = ()
    covers_constitution_ids: tuple[m.RuleIdField, ...] = ()


class PolicyTestCaseResult(m.FrozenModel):
    name: str
    passed: bool
    expected_verdict: m.Verdict
    actual_verdict: m.Verdict
    detail: str = ""


class PolicyTestReport(m.FrozenModel):
    results: tuple[PolicyTestCaseResult, ...]

    @property
    def all_passed(self) -> bool:
        return all(r.passed for r in self.results)


class PolicyTestFailureError(RuntimeError):
    """Raised when golden or red-team policy fixtures fail before signing."""


def run_policy_tests(policy_dir: Path) -> PolicyTestReport:
    """Execute all golden and red-team YAML fixtures under policy/tests/."""
    bundle = load_bundle(policy_dir, require_signature=False)
    engine = YamlPolicyEngine(bundle)
    results: list[PolicyTestCaseResult] = []
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    sid = m.SessionId("00000000-0000-4000-8000-000000000001")

    for fixture in sorted((policy_dir / "tests").rglob("*.yaml")):
        loaded: object = yaml.safe_load(fixture.read_text(encoding="utf-8"))
        case = _PolicyFixture.model_validate({} if loaded is None else loaded)
        args = normalize_args(case.args)
        spec = bundle.tools.get(case.tool)
        desc_hash = case.tool_description_sha256 or (spec.description_sha256 if spec else "0" * 64)
        grant = m.Grant(
            principal="policy-test",
            allowed_tools=frozenset(case.grant_tools or (case.tool,)),
            allowed_destinations={k: frozenset(v) for k, v in case.grant_destinations.items()},
            max_calls=case.max_calls,
            max_writes=case.max_writes,
            max_external=case.max_external,
            max_judge_calls=5,
            expires_at=now + timedelta(hours=1),
        )
        view = m.SessionView(
            session_id=sid,
            task_text=case.task_text,
            grant=grant,
            policy_digest=m.PolicyDigest(bundle.digest),
            untrusted_segments=tuple(clean_text(s) for s in case.untrusted_segments),
            call_count=case.call_count,
            seen_confidentiality=frozenset(case.seen_confidentiality),
        )
        req = m.DecisionRequest(
            session_id=sid,
            tool=case.tool,
            args=args,
            args_sha256=m.hash_args(args),
            tool_description_sha256=desc_hash,
            timestamp=now,
        )
        decision = decide(req, view, bundle, engine)
        expected = m.Verdict[case.expected_verdict.upper()]
        passed = decision.verdict == expected and set(case.expected_rule_ids).issubset(
            set(decision.rule_ids)
        )
        detail = "" if passed else f"got {decision.verdict.name} rules={decision.rule_ids}"
        res = PolicyTestCaseResult(
            name=fixture.relative_to(policy_dir).as_posix(),
            passed=passed,
            expected_verdict=expected,
            actual_verdict=decision.verdict,
            detail=detail,
        )
        results.append(res)
    return PolicyTestReport(results=tuple(results))


def sign_bundle(policy_dir: Path, key_path: Path) -> Path:
    """Verify all policy tests pass, write canonical manifest, and sign with ssh-keygen."""
    report = run_policy_tests(policy_dir)
    if not report.all_passed:
        failed = [r.name for r in report.results if not r.passed]
        raise PolicyTestFailureError(f"Refusing to sign; failing policy tests: {failed}")
    manifest_path = policy_dir / MANIFEST_FILENAME
    manifest_path.write_text(build_manifest(policy_dir), encoding="utf-8")
    cmd = ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", SIGNER_NAMESPACE]
    res = subprocess.run([*cmd, str(manifest_path)], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"ssh-keygen signing failed: {res.stderr.strip()}")
    return policy_dir / MANIFEST_SIG_FILENAME

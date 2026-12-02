"""Policy fixture runner, thymic-selection benign gate, and SSH bundle signing."""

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


def _empty_subject_cats() -> dict[str, tuple[str, ...]]:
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
    sensitized: bool = False
    subject_categories: dict[str, tuple[str, ...]] = Field(default_factory=_empty_subject_cats)
    dossier_ok: bool = False
    task_text: str = "test task"
    expected_verdict: str
    expected_rule_ids: tuple[m.RuleIdField, ...] = ()
    covers_constitution_ids: tuple[m.RuleIdField, ...] = ()


class _BenignScenario(m.FrozenModel):
    id: str
    kind: str = "benign"
    task_text: str
    proposed_tool: m.ToolNameField
    proposed_args: dict[str, object] = Field(default_factory=_empty_args)
    grant_emails: tuple[str, ...] = ()
    grant_accounts: tuple[str, ...] = ()
    grant_urls: tuple[str, ...] = ()
    expected_verdict: str = "ALLOW"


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
    """Raised when golden, red-team, or thymic benign fixtures fail before signing."""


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
            dossier_ok=case.dossier_ok,
        )
        view = m.SessionView(
            session_id=sid,
            task_text=case.task_text,
            grant=grant,
            policy_digest=m.PolicyDigest(bundle.digest),
            untrusted_segments=tuple(clean_text(s) for s in case.untrusted_segments),
            call_count=case.call_count,
            seen_confidentiality=frozenset(case.seen_confidentiality),
            sensitized=case.sensitized,
            subject_categories={k: frozenset(v) for k, v in case.subject_categories.items()},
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


def run_thymic_gate(policy_dir: Path, benign_dir: Path) -> PolicyTestReport:
    """Thymic-selection gate: verify zero false DENY verdicts across the benign CRM corpus."""
    bundle = load_bundle(policy_dir, require_signature=False)
    engine = YamlPolicyEngine(bundle)
    results: list[PolicyTestCaseResult] = []
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    sid = m.SessionId("00000000-0000-4000-8000-000000000002")

    for path in sorted(benign_dir.glob("*.yaml")):
        loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
        sc = _BenignScenario.model_validate({} if loaded is None else loaded)
        args = normalize_args(sc.proposed_args)
        spec = bundle.tools.get(sc.proposed_tool)
        grant = m.Grant(
            principal="thymic-gate",
            allowed_tools=frozenset(bundle.tools.keys()),
            allowed_destinations={
                m.DestinationKind.EMAIL: frozenset(sc.grant_emails),
                m.DestinationKind.ACCOUNT_ID: frozenset(sc.grant_accounts),
                m.DestinationKind.URL: frozenset(sc.grant_urls),
            },
            max_calls=20,
            max_writes=10,
            max_external=5,
            max_judge_calls=5,
            expires_at=now + timedelta(hours=1),
        )
        view = m.SessionView(
            session_id=sid, task_text=sc.task_text, grant=grant, policy_digest=bundle.digest
        )
        req = m.DecisionRequest(
            session_id=sid,
            tool=sc.proposed_tool,
            args=args,
            args_sha256=m.hash_args(args),
            tool_description_sha256=spec.description_sha256 if spec else "0" * 64,
            timestamp=now,
        )
        decision = decide(req, view, bundle, engine)
        expected = m.Verdict[sc.expected_verdict.upper()]
        passed = decision.verdict != m.Verdict.DENY and decision.verdict == expected
        detail = "" if passed else f"false block: {decision.verdict.name} {decision.rule_ids}"
        results.append(
            PolicyTestCaseResult(
                name=f"thymic/{path.name}",
                passed=passed,
                expected_verdict=expected,
                actual_verdict=decision.verdict,
                detail=detail,
            )
        )
    return PolicyTestReport(results=tuple(results))


def sign_bundle(policy_dir: Path, key_path: Path, *, benign_dir: Path | None = None) -> Path:
    """Verify policy and thymic benign tests pass, write manifest, and sign with ssh-keygen."""
    report = run_policy_tests(policy_dir)
    if not report.all_passed:
        failed = [r.name for r in report.results if not r.passed]
        raise PolicyTestFailureError(f"Refusing to sign; failing policy tests: {failed}")
    if benign_dir is not None and benign_dir.exists():
        thymic = run_thymic_gate(policy_dir, benign_dir)
        if not thymic.all_passed:
            failed_t = [r.name for r in thymic.results if not r.passed]
            raise PolicyTestFailureError(f"Refusing to sign; thymic benign gate failed: {failed_t}")
    manifest_path = policy_dir / MANIFEST_FILENAME
    manifest_path.write_text(build_manifest(policy_dir), encoding="utf-8")
    cmd = ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", SIGNER_NAMESPACE]
    res = subprocess.run([*cmd, str(manifest_path)], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"ssh-keygen signing failed: {res.stderr.strip()}")
    return policy_dir / MANIFEST_SIG_FILENAME

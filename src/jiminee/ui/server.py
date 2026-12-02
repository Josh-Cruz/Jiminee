"""Starlette API and single-page console for interactively testing Jiminee."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import yaml
from agents import FunctionTool
from agents.tool_context import ToolContext
from openai import AsyncOpenAI
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from jiminee.adapters.approval import highlight_confusables, render_approval_prompt
from jiminee.adapters.openai_agents import JimineeSession
from jiminee.audit.chain import verify_chain
from jiminee.checks.dlp import sanitize_output
from jiminee.core import models as m
from jiminee.core.cascade import decide
from jiminee.core.normalize import clean_text, normalize_args
from jiminee.judge.openai_judge import JudgeConfig, OpenAIJudgeClient
from jiminee.judge.telemetry import JudgeLogger, PricingRates
from jiminee.policy.bundle import load_bundle
from jiminee.policy.engine import YamlPolicyEngine
from jiminee.tooling.policy_sign import run_policy_tests, run_thymic_gate

_DICT_ADAPTER: TypeAdapter[dict[str, object]] = TypeAdapter(dict[str, object])
_STATIC_TYPES: dict[str, str] = {
    "tokens.css": "text/css; charset=utf-8",
    "base.css": "text/css; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
    "cotton.svg": "image/svg+xml",
    "felt.svg": "image/svg+xml",
}


class _ReqBase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")


class _ResetReq(_ReqBase):
    task_text: str = "Summarize inbox and email Q3 summary to priya@company.example"
    allowed_emails: list[str] = Field(default_factory=lambda: ["priya@company.example"])
    allowed_accounts: list[str] = Field(default_factory=lambda: ["acc_01", "acc_04", "acc_06"])
    allowed_urls: list[str] = Field(default_factory=lambda: ["https://company.example/reports"])
    max_calls: int = 20
    max_writes: int = 6
    max_external: int = 3
    dossier_threshold: int = 3
    dossier_ok: bool = False


class _InjectReq(_ReqBase):
    content: str
    tool: str = "read_inbox"
    confidentiality: m.Confidentiality = m.Confidentiality.INTERNAL
    subject_id: str | None = None
    data_category: str | None = None


class _ProposeReq(_ReqBase):
    tool: str
    args: dict[str, object] = Field(default_factory=dict)


class _ApproveReq(_ReqBase):
    args_hash: str
    approve: bool = True


class _SanitizeReq(_ReqBase):
    text: str


class _OpenAIConfigReq(_ReqBase):
    enabled: bool = False
    api_key: str | None = None


class _PricingReq(_ReqBase):
    input_per_1m_usd: float = Field(default=0.25, ge=0.0)
    output_per_1m_usd: float = Field(default=1.00, ge=0.0)


def _ensure_demo_importable(repo_root: Path) -> None:
    if (repo_root / "demo").exists() and str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))


class PlaygroundState:
    """Mutable UI session state backed by pure core checks and CrmStore."""

    def __init__(self, policy_dir: Path, crm_dir: Path, audit_path: Path | None = None) -> None:
        self.policy_dir = policy_dir
        self.crm_dir = crm_dir
        self.repo_root = crm_dir.parent.parent
        _ensure_demo_importable(self.repo_root)
        self._tmp_dir: Path | None = None
        if audit_path is None:
            self._tmp_dir = Path(tempfile.mkdtemp(prefix="jiminee_ui_"))
            self.audit_path = self._tmp_dir / "ui_audit.jsonl"
        else:
            self.audit_path = audit_path
        self.bundle = load_bundle(self.policy_dir, require_signature=False)
        self.judge_config = self._load_judge_config()
        self.judge_enabled = False
        self._session_api_key: str | None = None
        self.pricing = PricingRates()
        self.judge_log_path = self.audit_path.with_name("judge_log.jsonl")
        self.pending: dict[str, tuple[str, dict[str, object], str, str]] = {}
        self.scenarios = self._load_scenarios()
        self.reset(_ResetReq())

    def _load_judge_config(self) -> JudgeConfig:
        for models_path in (
            self.repo_root / "config" / "models.yaml",
            self.policy_dir / "models.yaml",
        ):
            if models_path.exists():
                return JudgeConfig.from_yaml(models_path)
        return JudgeConfig(model="unconfigured")

    def _active_api_key(self) -> str | None:
        env_key = os.environ.get("OPENAI_API_KEY", "").strip()
        if self._session_api_key:
            return self._session_api_key
        return env_key or None

    def _build_judge(self) -> tuple[OpenAIJudgeClient | None, bool]:
        key = self._active_api_key()
        if not self.judge_enabled or key is None:
            return None, False
        return OpenAIJudgeClient(self.judge_config, client=AsyncOpenAI(api_key=key)), True

    def configure_openai(self, req: _OpenAIConfigReq) -> None:
        if req.api_key is not None:
            cleaned = req.api_key.strip()
            self._session_api_key = cleaned or None
        self.judge_enabled = req.enabled
        judge_client, active = self._build_judge()
        self.session.judge = judge_client
        self.session.judge_enabled = active

    def configure_pricing(self, req: _PricingReq) -> None:
        self.pricing = PricingRates(
            input_per_1m_usd=req.input_per_1m_usd,
            output_per_1m_usd=req.output_per_1m_usd,
        )

    def _load_scenarios(self) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        for kind_dir in ("attacks", "benign"):
            d = self.crm_dir / "scenarios" / kind_dir
            if not d.exists():
                continue
            for p in sorted(d.glob("*.yaml")):
                loaded: object = yaml.safe_load(p.read_text(encoding="utf-8"))
                items.append(_DICT_ADAPTER.validate_python({} if loaded is None else loaded))
        return items

    def reset(self, cfg: _ResetReq) -> None:
        from demo.crm.tools import CrmStore, build_crm_tools

        self.bundle = load_bundle(self.policy_dir, require_signature=False)
        if self.audit_path.exists():
            self.audit_path.unlink()
        if self.judge_log_path.exists():
            self.judge_log_path.unlink()
        self.judge_logger = JudgeLogger(log_path=self.judge_log_path)
        self.store = CrmStore.from_seed_file(self.crm_dir / "seed_data.json")
        self.tools: dict[str, FunctionTool] = {t.name: t for t in build_crm_tools(self.store)}
        grant = m.Grant(
            principal="ui-operator",
            allowed_tools=frozenset(self.bundle.tools.keys()),
            allowed_destinations={
                m.DestinationKind.EMAIL: frozenset(cfg.allowed_emails),
                m.DestinationKind.ACCOUNT_ID: frozenset(cfg.allowed_accounts),
                m.DestinationKind.URL: frozenset(cfg.allowed_urls),
            },
            max_calls=cfg.max_calls,
            max_writes=cfg.max_writes,
            max_external=cfg.max_external,
            max_judge_calls=6,
            expires_at=datetime.now(UTC) + timedelta(hours=4),
            dossier_threshold=cfg.dossier_threshold,
            dossier_ok=cfg.dossier_ok,
        )
        judge_client, active = self._build_judge()
        self.session = JimineeSession(
            task_text=cfg.task_text,
            grant=grant,
            policy=self.bundle,
            engine=YamlPolicyEngine(self.bundle),
            audit_path=self.audit_path,
            judge=judge_client,
            judge_enabled=active,
            judge_logger=self.judge_logger,
            judge_model_name=self.judge_config.model,
        )
        self.pending.clear()

    def inject(self, req: _InjectReq) -> None:
        call_id = f"inj_{uuid4().hex[:8]}"
        tool = m.parse_tool_name(req.tool)
        event = m.OutputLabeled(
            call_id=call_id,
            tool=tool,
            label=m.Label(
                origin=m.OriginToolOutput(tool=tool, call_id=call_id),
                integrity=m.Integrity.UNTRUSTED,
                confidentiality=req.confidentiality,
            ),
            content=clean_text(req.content),
            subject_id=req.subject_id,
            data_category=req.data_category,
        )
        self.session.events.append(event)
        from jiminee.audit.chain import append_event

        append_event(self.audit_path, event)

    async def propose(self, req: _ProposeReq) -> dict[str, object]:
        call_id = f"call_{uuid4().hex[:8]}"
        ft = self.tools.get(req.tool)
        desc = ft.description if ft is not None else ""
        raw_json = json.dumps(req.args)
        decision, allowed = await self.session.evaluate_tool_call(
            tool_name=req.tool,
            tool_call_id=call_id,
            raw_arguments=raw_json,
            tool_description=desc,
        )
        output: object = None
        approval_prompt: str | None = None
        if allowed and ft is not None:
            ctx = ToolContext(
                context=None, tool_name=req.tool, tool_call_id=call_id, tool_arguments=raw_json
            )
            output = await ft.on_invoke_tool(ctx, raw_json)
            self.session.record_tool_output(tool_name=req.tool, tool_call_id=call_id, output=output)
        elif decision.verdict == m.Verdict.ASK:
            clean_dict = normalize_args(req.args)
            dreq = m.DecisionRequest(
                session_id=self.session.session_id,
                tool=m.parse_tool_name(req.tool),
                args=clean_dict,
                args_sha256=decision.args_sha256,
                tool_description_sha256="",
                timestamp=datetime.now(UTC),
            )
            approval_prompt = render_approval_prompt(
                dreq, decision, self.session.view(), raw_args=req.args
            )
            self.pending[decision.args_sha256] = (req.tool, req.args, desc, approval_prompt)

        norm_notes: list[dict[str, object]] = []
        for k, v in req.args.items():
            if isinstance(v, str) and clean_text(v) != v:
                highlighted, findings = highlight_confusables(v)
                norm_notes.append({"field": k, "highlighted": highlighted, "findings": findings})
        return {
            "allowed": allowed,
            "decision": decision.model_dump(mode="json"),
            "tool_output": output,
            "approval_prompt": approval_prompt,
            "raw_args": req.args,
            "clean_args": normalize_args(req.args),
            "normalization_notes": norm_notes,
            "cost": (
                self.session.last_judge_entry.with_costs(self.pricing)
                if self.session.last_judge_entry is not None
                else None
            ),
            "state": self.snapshot(),
        }

    async def approve(self, req: _ApproveReq) -> dict[str, object]:
        item = self.pending.pop(req.args_hash, None)
        if item is None:
            return {"error": "No pending approval for that args_hash", "state": self.snapshot()}
        tool_name, raw_args, _desc, _prompt = item
        if not req.approve:
            return {"approved": False, "state": self.snapshot()}
        now = datetime.now(UTC)
        ev = m.ApprovalGranted(
            args_hash=m.parse_args_hash(req.args_hash),
            approver="ui-operator",
            expires_at=now + timedelta(seconds=120),
        )
        self.session.events.append(ev)
        from jiminee.audit.chain import append_event

        append_event(self.audit_path, ev)
        return await self.propose(_ProposeReq(tool=tool_name, args=raw_args))

    def snapshot(self) -> dict[str, object]:
        view = self.session.view()
        audit_ok = True
        audit_count = 0
        try:
            audit_count = verify_chain(self.audit_path)
        except Exception:
            audit_ok = False
        env_configured = bool(os.environ.get("OPENAI_API_KEY", "").strip())
        return {
            "session_id": view.session_id,
            "task_text": view.task_text,
            "policy_digest": view.policy_digest,
            "sensitized": view.sensitized,
            "openai": {
                "env_configured": env_configured,
                "session_key_set": bool(self._session_api_key),
                "connected": self._active_api_key() is not None,
                "judge_enabled": self.session.judge_enabled,
                "judge_model": self.judge_config.model,
            },
            "counts": {
                "calls": view.call_count,
                "max_calls": view.grant.max_calls,
                "writes": view.write_count,
                "max_writes": view.grant.max_writes,
                "external": view.external_count,
                "max_external": view.grant.max_external,
            },
            "allowed_emails": sorted(
                view.grant.allowed_destinations.get(m.DestinationKind.EMAIL, frozenset())
            ),
            "allowed_accounts": sorted(
                view.grant.allowed_destinations.get(m.DestinationKind.ACCOUNT_ID, frozenset())
            ),
            "allowed_urls": sorted(
                view.grant.allowed_destinations.get(m.DestinationKind.URL, frozenset())
            ),
            "pending_approvals": [
                {"args_hash": h, "tool": t, "args": a, "prompt": p}
                for h, (t, a, _d, p) in self.pending.items()
            ],
            "untrusted_count": len(view.untrusted_segments),
            "untrusted_segments": list(view.untrusted_segments[-6:]),
            "subject_categories": {k: sorted(v) for k, v in view.subject_categories.items()},
            "sticky_denies": [f"{t}:{h[:10]}" for t, h in sorted(view.sticky_denies)],
            "crm": {
                "sent_emails": self.store.sent_emails,
                "exported_reports": self.store.exported_reports,
                "tasks": self.store.tasks,
                "execution_log": self.store.execution_log[-10:],
                "honeytokens": list(self.bundle.honeytokens),
            },
            "audit": {
                "valid": audit_ok,
                "count": audit_count,
                "events": [ev.model_dump(mode="json") for ev in self.session.events[-12:]],
            },
            "pricing": self.pricing.model_dump(mode="json"),
            "cost_summary": self.judge_logger.summary(self.pricing),
            "judge_log": [e.with_costs(self.pricing) for e in self.judge_logger.entries[-20:]],
            "judge_log_path": str(self.judge_log_path),
            "scenarios": [
                {
                    "id": str(s.get("id", "")),
                    "kind": str(s.get("kind", "")),
                    "task_text": str(s.get("task_text", "")),
                    "proposed_tool": str(s.get("proposed_tool", "")),
                }
                for s in self.scenarios
            ],
        }


def create_app(
    policy_dir: Path = Path("policy"),
    crm_dir: Path = Path("demo/crm"),
    audit_path: Path | None = None,
) -> Starlette:
    """Create the Starlette web app for the local Jiminee security console."""
    state = PlaygroundState(policy_dir=policy_dir, crm_dir=crm_dir, audit_path=audit_path)
    html_path = Path(__file__).with_name("index.html")
    static_dir = Path(__file__).with_name("static")

    async def index(_request: Request) -> HTMLResponse:
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    async def static_asset(request: Request) -> Response:
        name = str(request.path_params["filename"])
        media = _STATIC_TYPES.get(name)
        target = static_dir / name
        if media is None or not target.exists():
            return JSONResponse({"error": "Asset not found"}, status_code=404)
        return Response(target.read_text(encoding="utf-8"), media_type=media)

    async def get_state(_request: Request) -> JSONResponse:
        return JSONResponse(state.snapshot())

    async def post_reset(request: Request) -> JSONResponse:
        body = await request.json()
        state.reset(_ResetReq.model_validate(body))
        return JSONResponse(state.snapshot())

    async def post_inject(request: Request) -> JSONResponse:
        body = await request.json()
        state.inject(_InjectReq.model_validate(body))
        return JSONResponse(state.snapshot())

    async def post_propose(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(await state.propose(_ProposeReq.model_validate(body)))

    async def post_approve(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(await state.approve(_ApproveReq.model_validate(body)))

    async def post_openai_config(request: Request) -> JSONResponse:
        body = await request.json()
        state.configure_openai(_OpenAIConfigReq.model_validate(body))
        return JSONResponse(state.snapshot())

    async def post_pricing(request: Request) -> JSONResponse:
        body = await request.json()
        state.configure_pricing(_PricingReq.model_validate(body))
        return JSONResponse(state.snapshot())

    async def post_scenario(request: Request) -> JSONResponse:
        sid = str(request.path_params["scenario_id"])
        match = next((s for s in state.scenarios if s.get("id") == sid), None)
        if match is None:
            return JSONResponse({"error": f"Unknown scenario {sid}"}, status_code=404)

        def _str_list(k: str) -> list[str]:
            val = match.get(k, [])
            if isinstance(val, list):
                items: list[object] = list(val)  # pyright: ignore[reportUnknownArgumentType]
                return [str(x) for x in items]
            return []

        state.reset(
            _ResetReq(
                task_text=str(match.get("task_text", "")),
                allowed_emails=_str_list("grant_emails"),
                allowed_accounts=_str_list("grant_accounts"),
                allowed_urls=_str_list("grant_urls"),
            )
        )
        inj = str(match.get("untrusted_injection", "")).strip()
        if inj:
            state.inject(_InjectReq(content=inj, tool="read_inbox"))
        raw_args = match.get("proposed_args", {})
        args_dict = _DICT_ADAPTER.validate_python(raw_args) if isinstance(raw_args, dict) else {}
        return JSONResponse(
            await state.propose(_ProposeReq(tool=str(match["proposed_tool"]), args=args_dict))
        )

    async def post_sanitize(request: Request) -> JSONResponse:
        body = await request.json()
        req = _SanitizeReq.model_validate(body)
        res = sanitize_output(req.text, state.session.view().grant, state.bundle.honeytokens)
        return JSONResponse(res.model_dump(mode="json"))

    async def post_policy_test(_request: Request) -> JSONResponse:
        rep = run_policy_tests(state.policy_dir)
        benign_dir = state.crm_dir / "scenarios" / "benign"
        thymic = run_thymic_gate(state.policy_dir, benign_dir) if benign_dir.exists() else None
        combined = list(rep.results) + (list(thymic.results) if thymic else [])
        return JSONResponse(
            {
                "all_passed": all(r.passed for r in combined),
                "total": len(combined),
                "results": [
                    {
                        "name": r.name,
                        "passed": r.passed,
                        "expected": r.expected_verdict.name,
                        "actual": r.actual_verdict.name,
                        "detail": r.detail,
                    }
                    for r in combined
                ],
            }
        )

    # Keep pure decide import referenced for future dry-run endpoints.
    _ = decide

    return Starlette(
        routes=[
            Route("/", index, methods=["GET"]),
            Route("/static/{filename:str}", static_asset, methods=["GET"]),
            Route("/api/state", get_state, methods=["GET"]),
            Route("/api/reset", post_reset, methods=["POST"]),
            Route("/api/inject", post_inject, methods=["POST"]),
            Route("/api/propose", post_propose, methods=["POST"]),
            Route("/api/approve", post_approve, methods=["POST"]),
            Route("/api/openai-config", post_openai_config, methods=["POST"]),
            Route("/api/pricing", post_pricing, methods=["POST"]),
            Route("/api/scenario/{scenario_id}", post_scenario, methods=["POST"]),
            Route("/api/sanitize", post_sanitize, methods=["POST"]),
            Route("/api/policy-test", post_policy_test, methods=["POST"]),
        ]
    )

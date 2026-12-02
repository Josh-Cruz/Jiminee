"""Signed policy bundle verification, semver downgrade protection, and loading."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml
from pydantic import Field, TypeAdapter

from jiminee.core import models as m

MANIFEST_FILENAME = ".bundle_manifest.json"
MANIFEST_SIG_FILENAME = ".bundle_manifest.json.sig"
SIGNER_NAMESPACE = "jiminee-policy"
_BUNDLE_FILES = ("jiminee.toml", "constitution.md", "tools.yaml", "rules.yaml", "judges.yaml")


class PolicyLoadError(RuntimeError):
    """Raised when a policy bundle fails signature, integrity, or downgrade checks."""


def _empty_grant_dests() -> dict[m.DestinationKind, tuple[str, ...]]:
    return {}


class _GrantTemplate(m.FrozenModel):
    principal: str = "default-user"
    allowed_tools: tuple[m.ToolNameField, ...] = ()
    allowed_destinations: dict[m.DestinationKind, tuple[str, ...]] = Field(
        default_factory=_empty_grant_dests
    )
    max_calls: int = 25
    max_writes: int = 10
    max_external: int = 3
    max_judge_calls: int = 10
    ttl_seconds: int = 3600


class _LastGoodRecord(m.FrozenModel):
    version: str
    digest: str


def _parse_semver(version: str) -> tuple[int, int, int]:
    parts = version.strip().split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise PolicyLoadError(f"Invalid semver version: {version!r}")
    return int(parts[0]), int(parts[1]), int(parts[2])


def build_manifest(policy_dir: Path) -> str:
    """Build canonical JSON mapping relative bundle paths to SHA-256 hex digests."""
    rel_paths = [policy_dir / name for name in _BUNDLE_FILES]
    for p in rel_paths:
        if not p.exists():
            raise PolicyLoadError(f"Missing required bundle file: {p}")
    if (policy_dir / "grants").exists():
        rel_paths.extend(sorted((policy_dir / "grants").glob("*.yaml")))
    entries = {
        p.relative_to(policy_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(rel_paths, key=lambda x: x.relative_to(policy_dir).as_posix())
    }
    return json.dumps(entries, sort_keys=True, separators=(",", ":")) + "\n"


def compute_bundle_digest(manifest_json: str) -> m.PolicyDigest:
    return m.PolicyDigest("sha256:" + hashlib.sha256(manifest_json.encode("utf-8")).hexdigest())


def _verify_ssh_signature(
    manifest_path: Path, sig_path: Path, allowed_signers: Path, signer_identity: str
) -> None:
    if not sig_path.exists() or not allowed_signers.exists():
        raise PolicyLoadError("Missing signature or allowed_signers file")
    cmd = ["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", signer_identity]
    full_cmd = [*cmd, "-n", SIGNER_NAMESPACE, "-s", str(sig_path)]
    res = subprocess.run(
        full_cmd, input=manifest_path.read_bytes(), capture_output=True, check=False
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise PolicyLoadError(f"Signature verification failed: {err}")


def _check_downgrade(version: str, digest: m.PolicyDigest, last_good_path: Path) -> None:
    if last_good_path.exists():
        prev = _LastGoodRecord.model_validate_json(last_good_path.read_text(encoding="utf-8"))
        if _parse_semver(version) < _parse_semver(prev.version):
            raise PolicyLoadError(f"Bundle version downgrade refused: {version} < {prev.version}")
    last_good_path.parent.mkdir(parents=True, exist_ok=True)
    last_good_path.write_text(
        json.dumps({"version": version, "digest": digest}, indent=2) + "\n", encoding="utf-8"
    )


def _load_yaml_dict(path: Path) -> dict[str, object]:
    loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    return TypeAdapter(dict[str, object]).validate_python({} if loaded is None else loaded)


def load_bundle(
    policy_dir: Path,
    *,
    allowed_signers: Path | None = None,
    signer_identity: str = "jiminee-maintainer",
    require_signature: bool = True,
    last_good_path: Path | None = None,
) -> m.PolicyBundle:
    """Verify signature and manifest hashes, check semver monotonicity, and parse bundle."""
    manifest_json = build_manifest(policy_dir)
    digest = compute_bundle_digest(manifest_json)

    if require_signature:
        manifest_path = policy_dir / MANIFEST_FILENAME
        if not manifest_path.exists() or manifest_path.read_text(encoding="utf-8") != manifest_json:
            raise PolicyLoadError("Missing or mismatched policy manifest")
        if allowed_signers is None:
            raise PolicyLoadError("allowed_signers path is required when require_signature=True")
        _verify_ssh_signature(
            manifest_path, policy_dir / MANIFEST_SIG_FILENAME, allowed_signers, signer_identity
        )

    meta_raw: dict[str, object] = tomllib.loads(
        (policy_dir / "jiminee.toml").read_text(encoding="utf-8")
    )
    metadata = m.PolicyMetadata.model_validate(meta_raw)
    _parse_semver(metadata.version)
    if last_good_path is not None:
        _check_downgrade(metadata.version, digest, last_good_path)

    tools_tuple = TypeAdapter(tuple[m.ToolSpec, ...]).validate_python(
        _load_yaml_dict(policy_dir / "tools.yaml").get("tools", ())
    )
    tools: dict[m.ToolName, m.ToolSpec] = {spec.name: spec for spec in tools_tuple}
    rules_raw = _load_yaml_dict(policy_dir / "rules.yaml")
    rules = TypeAdapter(tuple[m.PolicyRule, ...]).validate_python(rules_raw.get("rules", ()))
    honeytokens = TypeAdapter(tuple[str, ...]).validate_python(rules_raw.get("honeytokens", ()))
    judge = m.JudgePolicyConfig.model_validate(_load_yaml_dict(policy_dir / "judges.yaml"))

    grants: dict[str, m.Grant] = {}
    if (policy_dir / "grants").exists():
        for gf in sorted((policy_dir / "grants").glob("*.yaml")):
            tpl = _GrantTemplate.model_validate(_load_yaml_dict(gf))
            grants[gf.stem] = m.Grant(
                principal=tpl.principal,
                allowed_tools=frozenset(tpl.allowed_tools),
                allowed_destinations={k: frozenset(v) for k, v in tpl.allowed_destinations.items()},
                max_calls=tpl.max_calls,
                max_writes=tpl.max_writes,
                max_external=tpl.max_external,
                max_judge_calls=tpl.max_judge_calls,
                expires_at=datetime.now(UTC) + timedelta(seconds=tpl.ttl_seconds),
            )

    return m.PolicyBundle(
        metadata=metadata,
        digest=digest,
        tools=tools,
        rules=rules,
        judge=judge,
        grants=grants,
        honeytokens=honeytokens,
    )

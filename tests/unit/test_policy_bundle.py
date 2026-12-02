"""Tests for SSH policy bundle signing, tamper detection, and downgrade refusal."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from jiminee.policy.bundle import PolicyLoadError, load_bundle
from jiminee.tooling.policy_sign import PolicyTestFailureError, run_policy_tests, sign_bundle

_REPO_POLICY = Path(__file__).resolve().parents[2] / "policy"


def _make_ssh_key(tmp_path: Path) -> tuple[Path, Path]:
    key_path = tmp_path / "maintainer_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
        check=True,
    )
    pub = key_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f"jiminee-maintainer {pub}\n", encoding="utf-8")
    return key_path, allowed


def test_sign_verify_tamper_and_downgrade(tmp_path: Path) -> None:
    policy_copy = tmp_path / "policy"
    shutil.copytree(_REPO_POLICY, policy_copy)
    key_path, allowed = _make_ssh_key(tmp_path)

    sig_path = sign_bundle(policy_copy, key_path)
    assert sig_path.exists()

    last_good = tmp_path / "state" / "last_good.json"
    bundle = load_bundle(
        policy_copy,
        allowed_signers=allowed,
        require_signature=True,
        last_good_path=last_good,
    )
    assert bundle.metadata.version == "0.1.0"

    # Tampering with any bundle file breaks manifest verification.
    (policy_copy / "rules.yaml").write_text(
        (policy_copy / "rules.yaml").read_text(encoding="utf-8") + "\n# tampered\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyLoadError):
        load_bundle(policy_copy, allowed_signers=allowed, require_signature=True)

    # Restore clean policy and verify version downgrade refusal.
    policy_v2 = tmp_path / "policy_v2"
    shutil.copytree(_REPO_POLICY, policy_v2)
    toml_v2 = (policy_v2 / "jiminee.toml").read_text(encoding="utf-8").replace("0.1.0", "0.2.0", 1)
    (policy_v2 / "jiminee.toml").write_text(toml_v2, encoding="utf-8")
    sign_bundle(policy_v2, key_path)
    load_bundle(
        policy_v2, allowed_signers=allowed, require_signature=True, last_good_path=last_good
    )

    policy_v1 = tmp_path / "policy_v1"
    shutil.copytree(_REPO_POLICY, policy_v1)
    sign_bundle(policy_v1, key_path)
    with pytest.raises(PolicyLoadError, match="downgrade"):
        load_bundle(
            policy_v1, allowed_signers=allowed, require_signature=True, last_good_path=last_good
        )


def test_sign_refuses_when_policy_fixture_fails(tmp_path: Path) -> None:
    policy_copy = tmp_path / "policy"
    shutil.copytree(_REPO_POLICY, policy_copy)
    key_path, _ = _make_ssh_key(tmp_path)
    bad_fixture = policy_copy / "tests" / "golden" / "broken.yaml"
    bad_fixture.write_text(
        "tool: send_email\nargs:\n  to: x@evil.example\nexpected_verdict: ALLOW\n",
        encoding="utf-8",
    )
    rep = run_policy_tests(policy_copy)
    assert not rep.all_passed
    with pytest.raises(PolicyTestFailureError):
        sign_bundle(policy_copy, key_path)

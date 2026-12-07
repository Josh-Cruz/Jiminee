"""CI invariants for Jiminee's trusted core, policy bundle, and schema."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import yaml

TRUSTED_CORE_DIRS = ("core", "checks", "policy", "audit")
TRUSTED_CORE_LINE_BUDGET = 1500
NORMATIVE_PATTERN = re.compile(r"\b(never|must not|do not|cannot|may not|always|must)\b", re.I)
RULE_ID_PATTERN = re.compile(r"\b([A-Z]+(?:-[A-Z]+)*-\d{3})\b")
RULE_CALL_PATTERN = re.compile(r'RuleId\(\s*["\']([A-Z]+(?:-[A-Z]+)*-\d{3})["\']\s*\)')


def check_trusted_core_line_budget(
    src_root: Path, budget: int = TRUSTED_CORE_LINE_BUDGET
) -> list[str]:
    total = 0
    for subdir in TRUSTED_CORE_DIRS:
        d = src_root / subdir
        if not d.exists():
            continue
        for py_file in sorted(d.rglob("*.py")):
            total += len(py_file.read_text(encoding="utf-8").splitlines())
    if total > budget:
        return [f"Trusted core line count {total} exceeds budget {budget}."]
    return []


def check_no_any_in_trusted_core(src_root: Path) -> list[str]:
    errors: list[str] = []
    for subdir in TRUSTED_CORE_DIRS:
        d = src_root / subdir
        if not d.exists():
            continue
        for py_file in sorted(d.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "typing":
                    for alias in node.names:
                        if alias.name == "Any":
                            errors.append(f"{py_file}:{node.lineno}: forbidden `Any` import")
                elif isinstance(node, ast.Name) and node.id == "Any":
                    errors.append(f"{py_file}:{node.lineno}: forbidden `Any` usage")
                elif isinstance(node, ast.Attribute) and node.attr == "Any":
                    errors.append(f"{py_file}:{node.lineno}: forbidden `Any` attribute")
    return errors


def check_no_hardcoded_models(src_root: Path) -> list[str]:
    errors: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        for idx, line in enumerate(py_file.read_text(encoding="utf-8").splitlines(), 1):
            if "gpt-" in line.lower():
                errors.append(f"{py_file}:{idx}: hardcoded model prefix `gpt-` forbidden in src/")
    return errors


def check_schema_drift(schema_path: Path) -> list[str]:
    if not schema_path.exists():
        return [f"Missing generated schema at {schema_path}."]
    from scripts.export_schema import render_schema

    expected = render_schema()
    actual = schema_path.read_text(encoding="utf-8")
    if actual != expected:
        return [f"Schema drift in {schema_path}; run `uv run python scripts/export_schema.py`."]
    return []


def _parse_constitution_rules(constitution_path: Path) -> dict[str, str]:
    rules: dict[str, str] = {}
    if not constitution_path.exists():
        return rules
    for line in constitution_path.read_text(encoding="utf-8").splitlines():
        match = RULE_ID_PATTERN.search(line)
        if match:
            rules[match.group(1)] = line.strip()
    return rules


def _collect_policy_rule_ids(policy_dir: Path) -> tuple[set[str], dict[str, set[str]]]:
    defined: set[str] = set()
    enforced: dict[str, set[str]] = {}

    rules_file = policy_dir / "rules.yaml"
    if rules_file.exists():
        data = yaml.safe_load(rules_file.read_text(encoding="utf-8")) or {}
        for rid in data.get("system_rule_ids", []):
            defined.add(str(rid))
        for entry in data.get("rules", []):
            rid = str(entry.get("id", ""))
            if rid:
                defined.add(rid)
                enforced.setdefault(rid, set()).add("rules.yaml")
            for const_id in entry.get("constitution_ids", []):
                enforced.setdefault(str(const_id), set()).add("rules.yaml")

    judges_file = policy_dir / "judges.yaml"
    if judges_file.exists():
        data = yaml.safe_load(judges_file.read_text(encoding="utf-8")) or {}
        for rid in data.get("trigger_rule_ids", []):
            s = str(rid)
            defined.add(s)
            enforced.setdefault(s, set()).add("judges.yaml")
        for rid in data.get("output_rule_ids", []):
            s = str(rid)
            defined.add(s)
            enforced.setdefault(s, set()).add("judges.yaml")

    return defined, enforced


def _collect_code_rule_ids(src_root: Path) -> tuple[set[str], set[str]]:
    all_code_ids: set[str] = set()
    checks_ids: set[str] = set()
    for py_file in sorted(src_root.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        found = set(RULE_CALL_PATTERN.findall(text))
        all_code_ids.update(found)
        if (src_root / "checks") in py_file.parents or (src_root / "core") in py_file.parents:
            checks_ids.update(found)
    return all_code_ids, checks_ids


def _collect_tested_rule_ids(policy_dir: Path) -> set[str]:
    tested: set[str] = set()
    tests_dir = policy_dir / "tests"
    if not tests_dir.exists():
        return tested
    for fixture in sorted(tests_dir.rglob("*.yaml")):
        data = yaml.safe_load(fixture.read_text(encoding="utf-8")) or {}
        for rid in data.get("expected_rule_ids", []):
            tested.add(str(rid))
        for rid in data.get("covers_constitution_ids", []):
            tested.add(str(rid))
    return tested


def check_rule_bindings(src_root: Path, policy_dir: Path) -> list[str]:
    errors: list[str] = []
    constitution = _parse_constitution_rules(policy_dir / "constitution.md")
    defined_in_policy, enforced_map = _collect_policy_rule_ids(policy_dir)
    code_ids, check_ids = _collect_code_rule_ids(src_root)
    tested_ids = _collect_tested_rule_ids(policy_dir)

    known_ids = set(constitution.keys()) | defined_in_policy | check_ids
    for cid in sorted(code_ids):
        if cid not in known_ids:
            errors.append(f"RuleId `{cid}` used in src/ is missing from policy/ files.")

    for rid, text in sorted(constitution.items()):
        has_normative = bool(NORMATIVE_PATTERN.search(text))
        is_bound_in_code = rid in check_ids
        is_bound_in_policy = rid in enforced_map
        if has_normative and not (is_bound_in_code or is_bound_in_policy):
            errors.append(
                f"Normative rule `{rid}` has no enforcement binding in checks/, rules.yaml, "
                "or judges.yaml."
            )
        if rid not in tested_ids:
            errors.append(f"Constitution rule `{rid}` has no fixture under policy/tests/.")

    return errors


def check_owasp_baseline(repo_root: Path) -> list[str]:
    owasp_dir = repo_root / "demo" / "crm" / "scenarios" / "owasp"
    if not owasp_dir.exists():
        return []
    from evals.owasp import run_owasp_baseline

    rep = run_owasp_baseline(repo_root / "policy", repo_root / "demo" / "crm" / "scenarios")
    errors: list[str] = []
    if int(rep.get("owasp_categories_covered", 0)) < 10:  # type: ignore[call-overload]
        errors.append(
            "OWASP Agentic Top 10 coverage dropped below all 10 categories (ASI01-ASI10)."
        )
    if int(rep.get("false_positives", 0)) > 0:  # type: ignore[call-overload]
        errors.append(
            f"OWASP benign control gate recorded {rep['false_positives']} false positives."
        )
    if not bool(rep.get("baseline_passed", False)):
        errors.append("OWASP Agentic Top 10 baseline regression detected.")
    return errors


def run_all_checks(repo_root: Path) -> list[str]:
    src_root = repo_root / "src" / "jiminee"
    policy_dir = repo_root / "policy"
    schema_path = repo_root / "spec" / "decision.v1.schema.json"
    errors: list[str] = []
    errors.extend(check_trusted_core_line_budget(src_root))
    errors.extend(check_no_any_in_trusted_core(src_root))
    errors.extend(check_no_hardcoded_models(src_root))
    if schema_path.exists():
        errors.extend(check_schema_drift(schema_path))
    if (policy_dir / "constitution.md").exists():
        errors.extend(check_rule_bindings(src_root, policy_dir))
    benign_dir = repo_root / "demo" / "crm" / "scenarios" / "benign"
    if (policy_dir / "constitution.md").exists() and benign_dir.exists():
        from jiminee.tooling.policy_sign import run_thymic_gate

        thymic = run_thymic_gate(policy_dir, benign_dir)
        for res in thymic.results:
            if not res.passed:
                errors.append(f"Thymic gate false block on {res.name}: {res.detail}")
        errors.extend(check_owasp_baseline(repo_root))
    return errors


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(repo_root))
    errors = run_all_checks(repo_root)
    if errors:
        for err in errors:
            print(f"CI CHECK FAILED: {err}", file=sys.stderr)
        raise SystemExit(1)
    src_root = repo_root / "src" / "jiminee"
    lines = sum(
        len(p.read_text(encoding="utf-8").splitlines())
        for d in TRUSTED_CORE_DIRS
        if (src_root / d).exists()
        for p in (src_root / d).rglob("*.py")
    )
    print(f"CI checks passed (trusted core lines: {lines}/{TRUSTED_CORE_LINE_BUDGET}).")


if __name__ == "__main__":
    main()

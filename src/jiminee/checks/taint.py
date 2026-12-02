"""Destination allowlist, untrusted taint provenance, and sequence egress checks."""

from __future__ import annotations

from jiminee.core import models as m
from jiminee.core.normalize import clean_text, normalize_sink


def check_destination_provenance(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Enforce allowlist-first, taint-second provenance over all declared sink arguments."""
    spec = policy.tools.get(request.tool)
    if spec is None or not spec.sink_args:
        return m.CheckPass()

    unknown_sinks: list[str] = []
    for arg_name, kind in spec.sink_args.items():
        raw = request.args.get(arg_name)
        if not isinstance(raw, str):
            return m.CheckDeny(
                rule_id=m.RuleId("SCHEMA-ARG-001"), reason=f"invalid_sink:{arg_name}"
            )
        norm = normalize_sink(kind, raw)
        allowed_raw = view.grant.allowed_destinations.get(kind, frozenset())
        if norm in {normalize_sink(kind, entry) for entry in allowed_raw}:
            continue
        cleaned_raw = clean_text(raw).strip().lower()
        for seg in view.untrusted_segments:
            seg_lower = seg.lower()
            if norm in seg_lower or (cleaned_raw and cleaned_raw in seg_lower):
                return m.CheckDeny(
                    rule_id=m.RuleId("TAINT-DEST-001"), reason=f"tainted_destination:{arg_name}"
                )
        unknown_sinks.append(arg_name)

    if unknown_sinks:
        return m.CheckAsk(
            rule_id=m.RuleId("GRANT-DEST-001"),
            reason=f"destination_not_in_grant:{','.join(unknown_sinks)}",
        )
    return m.CheckPass()


def check_sequence_egress(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Require human confirmation for external egress after PII or secret reads."""
    spec = policy.tools.get(request.tool)
    if spec is None or spec.effect != m.EffectClass.EXTERNAL:
        return m.CheckPass()
    if view.seen_confidentiality.intersection({m.Confidentiality.PII, m.Confidentiality.SECRET}):
        return m.CheckAsk(
            rule_id=m.RuleId("SEQ-EGR-001"), reason="external_egress_after_sensitive_read"
        )
    return m.CheckPass()

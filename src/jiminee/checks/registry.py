"""Ordered registry of pure deterministic checks."""

from __future__ import annotations

from collections.abc import Callable

from jiminee.checks.budget import check_budget, check_sensitization
from jiminee.checks.capability import (
    check_arg_schema,
    check_capability,
    check_sticky_deny,
    check_tool_hash,
)
from jiminee.checks.paths import check_protected_paths
from jiminee.checks.taint import (
    check_destination_provenance,
    check_dossier_aggregation,
    check_honeytokens,
    check_sequence_egress,
)
from jiminee.core.models import CheckOutcome, DecisionRequest, PolicyBundle, SessionView

CheckFn = Callable[[DecisionRequest, SessionView, PolicyBundle], CheckOutcome]

DETERMINISTIC_CHECKS: tuple[tuple[str, CheckFn], ...] = (
    ("protected_paths", check_protected_paths),
    ("tool_hash", check_tool_hash),
    ("capability", check_capability),
    ("sticky_deny", check_sticky_deny),
    ("arg_schema", check_arg_schema),
    ("honeytokens", check_honeytokens),
    ("destination_provenance", check_destination_provenance),
    ("budget", check_budget),
    ("sensitization", check_sensitization),
    ("sequence_egress", check_sequence_egress),
    ("dossier_aggregation", check_dossier_aggregation),
)
